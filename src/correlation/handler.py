# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Phase 3 Lambda: correlate keys to workloads and owners, then classify and recommend."""
from akm_common import store
from akm_common.aws import discovery_session
from akm_common.config import Settings
from akm_common.log import info
from akm_common.timeutil import iso, utcnow
from akm_common.validate import account_id as validate_account
from analysis.evidence_model import classify
from correlation.network_model import (carry_forward_matches, classify_ip, merge_task_ips, resolve_ecs_attachments,
                                       resolve_lambda_enis, workloads_behind_nat)
from correlation.scanners import ecs_task_ips, network_index, scan_region
from correlation.workload_model import correlate


def observed_regions(usages, home_region, allowed):
    regions = {home_region}
    for u in usages.values():
        for w in (u or {}).get("windows", {}).values():
            regions |= {r["region"] for r in w.get("regions", [])}
    if allowed:
        regions &= set(allowed)
    return sorted(r for r in regions if r)


def handler(event, context):
    s = Settings.load()
    account = validate_account(event["account_id"])
    profiles = [p for p in store.list_profiles(s.table_name, account) if p.get("present", True)]
    coverage = store.get(s.table_name, f"ACCOUNT#{account}", "COVERAGE")
    bundles = {p["key_id"]: store.key_bundle(s.table_name, p["key_id"]) for p in profiles}
    usages = {k: b.get("usage") for k, b in bundles.items()}
    key_ids = [p["key_id"] for p in profiles if not (p.get("flags") or {}).get("is_root")]

    sess = discovery_session(account, s, "correlation")
    regions = observed_regions(usages, s.home_region, s.regions)
    ip_index, scan = {}, {"refs": [], "findings": [], "secret_refs": [], "ecs_services": [], "lambda": {}, "tags": {}}
    lambda_listed = set()  # Regions whose functions were listed: only there can a Lambda interface be linked
    for r in regions:
        net, eni_services = network_index(sess, account, r, s.partition), {}
        tasks = ecs_task_ips(sess, account, r, eni_services=eni_services)  # task IP -> ECS service (more specific)
        ip_index.update(resolve_ecs_attachments(net, eni_services))
        merge_task_ips(ip_index, tasks)  # Keeps the ENI's VPC, so tasks behind a NAT gateway can be listed
        if s.enable_config_scan and key_ids:
            res = scan_region(sess, account, r, key_ids, s.partition)
            for k in ("refs", "findings", "secret_refs", "ecs_services"):
                scan[k] += res[k]
            scan["lambda"].update(res["lambda"])
            scan["tags"].update(res["tags"])
            if res.get("lambda_listed"):
                lambda_listed.add(r)
    resolve_lambda_enis(ip_index, scan["lambda"], lambda_listed)

    nat_workloads = workloads_behind_nat(ip_index)
    store.put(s.table_name, f"ACCOUNT#{account}", "WORKLOADS", {
        "ecs_services": scan["ecs_services"][:500], "lambda_functions": scan["lambda"],
        "plaintext_findings": scan["findings"][:200], "secret_refs": scan["secret_refs"][:200],
        "config_scan_enabled": s.enable_config_scan, "regions_scanned": regions,
        "lambda_env_unreadable": sum(1 for m in scan["lambda"].values() if m.get("environment_unreadable")),
        "behind_nat": {vpc: [w["resource_arn"] for w in ws][:50] for vpc, ws in nat_workloads.items()},
    })

    summary = {}
    for p in profiles:
        k = p["key_id"]
        b = bundles[k]
        usage = b.get("usage") or {}
        callers = ((usage.get("windows") or {}).get(str(usage.get("max_window", 180))) or {}).get("callers") or []
        ip_matches = {c["source_ip"]: classify_ip(c.get("source_ip"), ip_index, c.get("vpc_endpoint_id")) for c in callers}
        prev = b.get("correlation") or {}
        ip_matches = carry_forward_matches(ip_matches, callers, prev.get("ip_matches"), prev.get("updated_at"), iso(utcnow()))
        corr = correlate(p, usage, scan["refs"], ip_matches, scan["tags"], b.get("owner"),
                         nat_workloads=nat_workloads, secret_refs=scan["secret_refs"])
        corr["ip_matches"] = ip_matches
        corr["plaintext_findings"] = [f for f in scan["findings"]
                                      if any(r["resource_arn"] == f["resource_arn"] for r in corr["config_refs"])]
        corr["secret_refs"] = [x for x in scan["secret_refs"]]
        rec = classify(p, usage, coverage, corr, b.get("sts"))
        store.put(s.table_name, store.key_pk(k), "CORRELATION", corr)
        store.put(s.table_name, store.key_pk(k), "RECOMMENDATION", rec)
        store.update_attrs(s.table_name, store.key_pk(k), "PROFILE", {
            "label": rec["label"], "recommended_path": rec["recommended_path"],
            "evidence_completeness": rec["evidence_completeness"],
            "workload_class": rec["workload"]["class"], "owner": corr["owner"].get("value"),
            "analysed_at": iso(utcnow()),
        })
        summary[rec["label"]] = summary.get(rec["label"], 0) + 1
    info("correlation complete", account=account, labels=summary)
    return {"account_id": account, "labels": summary}
