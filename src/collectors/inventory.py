# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Phase 1 collector: IAM users, access keys, last-used, credential report, Access Analyzer.

Runs per account with the customer-owned, read-only AccessKeyMigrationDiscoveryRole.
"""
import time

from botocore.exceptions import ClientError

from akm_common import store
from akm_common.aws import discovery_session, client, local_client, paginate
from akm_common.config import Settings
from akm_common.log import info, warn
from akm_common.timeutil import utcnow
from akm_common.validate import account_id as validate_account
from collectors.inventory_model import (
    CREDENTIAL_REPORT_ROOT, build_key_profile, carry_forward_analysis, mark_missing, parse_credential_report,
    root_key_profiles, summarize_unused_finding,
)


def fetch_credential_report(iam, timeout_s=90):
    deadline = time.time() + timeout_s
    while True:
        try:
            state = iam.generate_credential_report()["State"]
        except ClientError as e:
            if e.response["Error"]["Code"] not in ("LimitExceeded", "Throttling"):
                raise
            state = "INPROGRESS"
        if state == "COMPLETE":
            break
        if time.time() > deadline:
            warn("credential report not ready; continuing without it")
            return {}
        time.sleep(3)
    content = iam.get_credential_report()["Content"]
    if isinstance(content, bytes):
        content = content.decode("utf-8")
    return parse_credential_report(content)


def _aa_list(aa, op, key, **kw):
    token = None
    while True:
        params = dict(kw)
        if token:
            params["nextToken"] = token
        r = getattr(aa, op)(**params)
        for item in r.get(key, []):
            yield item
        token = r.get("nextToken")
        if not token:
            return


def fetch_unused_key_findings(session, settings, account):
    """Unused IAM user access key findings from an account- or organization-level analyzer."""
    try:
        if settings.org_unused_analyzer_arn:
            aa = local_client("accessanalyzer", settings.home_region)
            arn = settings.org_unused_analyzer_arn
            flt = {"findingType": {"eq": ["UnusedIAMUserAccessKey"]}, "resourceOwnerAccount": {"eq": [account]}}
        else:
            aa = client(session, "accessanalyzer", settings.home_region)
            analyzers = list(_aa_list(aa, "list_analyzers", "analyzers", type="ACCOUNT_UNUSED_ACCESS"))
            if not analyzers:
                return {"available": False, "findings": {}}
            arn = analyzers[0]["arn"]
            flt = {"findingType": {"eq": ["UnusedIAMUserAccessKey"]}}
        findings = {}
        for f in _aa_list(aa, "list_findings_v2", "findings", analyzerArn=arn, filter=flt):
            detail = aa.get_finding_v2(analyzerArn=arn, id=f["id"])
            findings.update(summarize_unused_finding(detail, arn))
        return {"available": True, "analyzer_arn": arn, "findings": findings}
    except ClientError as e:
        warn("access analyzer unavailable", account=account, error=e.response["Error"]["Code"])
        return {"available": False, "findings": {}, "error": e.response["Error"]["Code"]}


def collect_account(account, settings, now=None):
    now = now or utcnow()
    sess = discovery_session(account, settings, "inventory")
    iam = client(sess, "iam")
    report = fetch_credential_report(iam)
    aa = fetch_unused_key_findings(sess, settings, account)
    profiles = []
    for user in paginate(iam, "list_users", "Users"):
        name = user["UserName"]
        keys = iam.list_access_keys(UserName=name).get("AccessKeyMetadata", [])
        if not keys:
            continue
        detail = iam.get_user(UserName=name)["User"]
        attached = [p["PolicyArn"] for p in paginate(iam, "list_attached_user_policies", "AttachedPolicies", UserName=name)]
        inline = list(paginate(iam, "list_user_policies", "PolicyNames", UserName=name))
        groups = [g["GroupName"] for g in paginate(iam, "list_groups_for_user", "Groups", UserName=name)]
        for k in keys:
            last_used = iam.get_access_key_last_used(AccessKeyId=k["AccessKeyId"]).get("AccessKeyLastUsed", {})
            prof = build_key_profile(account, detail, k, last_used, report.get(name), aa,
                                     attached, inline, groups, now)
            prof["flags"]["second_key_present"] = len(keys) > 1
            prof["sibling_key_ids"] = [x["AccessKeyId"] for x in keys if x["AccessKeyId"] != k["AccessKeyId"]]
            profiles.append(prof)
    root_row = report.get(CREDENTIAL_REPORT_ROOT)
    if root_row:
        profiles += root_key_profiles(account, root_row, now)
    return profiles


def handler(event, context):
    settings = Settings.load()
    account = validate_account(event["account_id"])
    profiles = collect_account(account, settings)
    previous = store.list_profiles(settings.table_name, account)
    # Keep the last analysis until the correlation step of this scan replaces it.
    carry_forward_analysis(profiles, previous)
    seen = {p["key_id"] for p in profiles}
    present = len(profiles)  # keys that exist now; deleted keys are appended below (counted apart)
    # Mark keys that disappeared since the previous run (deleted outside Access Key Migration Assistant).
    profiles += mark_missing(previous, seen, utcnow())
    store.put_profiles(settings.table_name, profiles)
    active = sum(1 for p in profiles if p.get("status") == "Active")
    info("inventory complete", account=account, keys=len(profiles), active=active)
    return {"account_id": account, "key_count": len(profiles), "present_keys": present, "active_keys": active}
