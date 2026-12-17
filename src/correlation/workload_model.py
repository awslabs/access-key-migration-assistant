# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Correlate signals into ranked workload candidates and an owner, with confidence labels."""
from akm_common.labels import CONF_HIGH, CONF_MEDIUM, CONF_LOW, CONF_UNKNOWN
from correlation.config_scan_model import unverified_refs, verified_refs
from correlation.network_model import secret_matches_user

UA_CLASSES = ("LAMBDA", "ECS_FARGATE", "ECS_EC2", "ECS", "CODEBUILD", "CLOUDSHELL", "TERRAFORM")


def family(cls):
    if cls and cls.startswith("ECS"):
        return "ECS"
    return cls


def confidence(score):
    if score >= 0.8:
        return CONF_HIGH
    if score >= 0.45:
        return CONF_MEDIUM
    return CONF_LOW


def _owner_tag(tags):
    for k in ("Owner", "owner", "Team", "team", "OwnerEmail"):
        if (tags or {}).get(k):
            return tags[k], k
    return None, None


def correlate(profile, usage, config_refs=None, ip_matches=None, resource_tags=None, confirmed=None,
              nat_workloads=None, secret_refs=None):
    """Rank the workloads that may use this key.

    Nat_workloads ({vpc_id: [workload]}, network_model.workloads_behind_nat) resolves a caller whose address
    is a NAT gateway to the workload behind it when only one fits; secret_refs (ECS task definitions that read AWS
    credentials from Secrets Manager, with the secret's name and tags) links a key to the services reading it."""
    config_refs = config_refs or []
    ip_matches = ip_matches or {}
    resource_tags = resource_tags or {}
    nat_workloads = nat_workloads or {}
    windows = (usage or {}).get("windows") or {}
    maxw = str((usage or {}).get("max_window") or (max(int(k) for k in windows) if windows else 180))
    callers = (windows.get(maxw) or {}).get("callers") or []
    total = sum(c.get("count", 0) for c in callers) or 1
    cands = {}

    def add(key, cls, arn, stype, detail, weight, caller_idx=None, vouches=True):
        """`vouches`: the signal itself ties the resource to the key. Self-declared links (secret tags and names)
        and a NAT egress that only they picked do not."""
        c = cands.setdefault(key, {"workload_class": cls, "resource_arn": arn, "score": 0.0,
                                   "signals": [], "_callers": set(), "_vouched": False})
        c["_vouched"] = c["_vouched"] or vouches
        if cls and not c["workload_class"]:
            c["workload_class"] = cls
        c["score"] += weight
        c["signals"].append({"type": stype, "detail": detail, "weight": round(weight, 2)})
        if caller_idx is not None:
            c["_callers"].add(caller_idx)

    for ref in config_refs:
        if ref.get("key_id") != profile.get("key_id"):
            continue
        if ref.get("verified", True):
            add(ref["resource_arn"], ref.get("workload_class"), ref["resource_arn"], "CONFIG_REFERENCE",
                f"Key ID found in {ref['resource_type']} {ref['location']}", 0.6)
        else:
            # The key ID only appears in text (EC2 user data outside a credential assignment): anyone who can edit
            # the instance can write it there. Listed, low weight, never enough on its own.
            add(ref["resource_arn"], ref.get("workload_class"), ref["resource_arn"], "CONFIG_REFERENCE_UNVERIFIED",
                f"Key ID appears in {ref['resource_type']} {ref['location']}; unverified", 0.2, vouches=False)

    # An ECS service whose task definition reads AWS credentials from a secret linked to this IAM user.
    secret_links = {}
    for sref in secret_refs or []:
        how = secret_matches_user(sref, profile.get("user_name"), profile.get("key_id"))
        for svc in (sref.get("services") or []) if how else []:
            if svc and ":service/" in svc and svc not in secret_links:
                secret_links[svc] = (how, sref)
    # The secret's tags and name are self-declared: anyone who can tag or create secrets in the account sets them.
    # They help rank the services, below a direct signal, and never on their own make a caller count as explained.
    for svc, (how, sref) in sorted(secret_links.items()):
        add(svc, "ECS", svc, "SECRET_REFERENCE",
            f"Task definition sets {sref.get('env_name')} from secret {sref.get('secret_name') or sref.get('value_from')}"
            + (" (tagged access-key-migration:access-key-user for this user" if how == "TAG" else " (named after this IAM user")
            + "; self-declared, unverified)",
            0.3 if how == "TAG" else 0.15, vouches=False)
    # When nothing at all identifies the workload, the dashboard says which NAT gateway the calls came through and
    # what is behind it.
    nat_notes = {}

    for i, c in enumerate(callers):
        share = c.get("count", 0) / total
        factor = 0.5 + 0.5 * share
        ua = c.get("ua") or {}
        cls = ua.get("workload_class")
        if cls in UA_CLASSES:
            detail = (f"userAgent exec-env/{ua.get('exec_env')}" if ua.get("exec_env") else f"userAgent tool {ua.get('tool')}")
            add(f"class:{family(cls)}", cls, None, "USER_AGENT", f"{detail} on {share:.0%} of events", 0.3 * factor, i)
        m = ip_matches.get(c.get("source_ip")) or {}
        if m.get("class") in ("KNOWN_PRIVATE", "KNOWN_PUBLIC") and m.get("resource_arn"):
            w = 0.3 if m["class"] == "KNOWN_PRIVATE" else 0.25
            add(m["resource_arn"], m.get("workload_class"), m["resource_arn"], "NETWORK_SOURCE",
                f"sourceIPAddress {c.get('source_ip')} belongs to {m.get('resource_type')} {m.get('eni_id') or ''}".strip(),
                w * factor, i)
        elif m.get("resource_type") == "NAT_GATEWAY":
            vpc, nat = m.get("vpc_id"), m.get("nat_gateway_id")
            behind = nat_workloads.get(vpc) or []
            fam = family(cls) if cls in ("LAMBDA", "ECS_FARGATE", "ECS_EC2", "ECS") else None
            fitting = [w for w in behind if not fam or family(w["workload_class"]) == fam]
            linked = [w for w in fitting if w["resource_arn"] in secret_links]
            pick = linked[0] if len(linked) == 1 else (fitting[0] if len(fitting) == 1 else None)
            # The caller counts as explained only when the user agent names the workload type and exactly one
            # workload of that type is behind the NAT gateway. A secret link (self-declared) may pick one of several,
            # and a lone workload in the VPC is listed, but neither is assumed: an operator confirms it.
            strong = pick is not None and bool(fam) and len(fitting) == 1
            if pick:
                why = ("the only one of them that reads this user's key from Secrets Manager" if pick in linked else
                       f"the only {fam + ' ' if fam else ''}workload in {vpc} without a public address")
                add(pick["resource_arn"], pick["workload_class"], pick["resource_arn"], "NAT_EGRESS",
                    f"sourceIPAddress {c.get('source_ip')} is NAT gateway {nat}; {pick['resource_arn']} is {why}",
                    (0.25 if strong else 0.1) * factor, i if strong else None, vouches=strong)
            if not strong:
                add(f"vpc:{vpc}", None, None, "NETWORK_SOURCE",
                    f"Egress via NAT gateway {nat} in {vpc}: {len(fitting)} "
                    f"{(fam + ' ') if fam else ''}workload(s) without a public address in that VPC", 0.15 * factor, i)
                cands[f"vpc:{vpc}"]["behind_nat"] = [w["resource_arn"] for w in fitting][:10]
                nat_notes[c.get("source_ip")] = {
                    "source_type": "NAT_GATEWAY", "nat_gateway_id": nat, "vpc_id": vpc,
                    "workloads_behind": [w["resource_arn"] for w in fitting][:10],
                    "note": (f"NAT gateway {nat} in {vpc}. " + (
                        f"{len(fitting)} workload(s) without a public address are in that VPC: confirm which one "
                        "uses the key (These calls are from this workload)." if fitting else
                        "No workload without a public address was found in that VPC by this scan."))}
        elif m.get("class") == "PUBLIC_UNMAPPED" and (ua.get("kind") == "SDK_OR_CLI") and not ua.get("exec_env"):
            add("class:EXTERNAL", "EXTERNAL", None, "PUBLIC_SOURCE_IP",
                f"Public IP {c.get('source_ip')} not owned by this account ({ua.get('tool')})", 0.25 * factor, i)

    # Merge class-only candidates into concrete resources of the same family.
    for key in [k for k in cands if k.startswith("class:")]:
        cls_fam = key.split(":", 1)[1]
        targets = [v for k, v in cands.items() if not k.startswith(("class:", "vpc:")) and family(v["workload_class"]) == cls_fam]
        if targets:
            src = cands.pop(key)
            for t in targets:
                # A resource known only from a self-declared secret link does not take over the callers: the user
                # agent says what kind of workload called, not which one.
                t["score"] += src["score"]
                t["signals"] += src["signals"]
                if t.get("_vouched"):
                    t["_callers"] |= src["_callers"]

    app = ((profile.get("application_hint") or {}).get("value") or "").lower()
    for c in cands.values():
        tags = resource_tags.get(c.get("resource_arn")) or {}
        if app and app in {str(v).lower() for v in tags.values()}:
            c["score"] += 0.15
            c["signals"].append({"type": "TAG_MATCH", "detail": f"Resource tag matches IAM user application tag '{app}'", "weight": 0.15})

    if confirmed and confirmed.get("workload_arn"):
        c = cands.setdefault(confirmed["workload_arn"], {"workload_class": confirmed.get("workload_class"),
                                                          "resource_arn": confirmed["workload_arn"], "score": 0.0,
                                                          "signals": [], "_callers": set(), "_vouched": True})
        c["score"] = max(c["score"], 1.0)
        c["signals"].append({"type": "OWNER_CONFIRMED", "detail": f"Confirmed by {confirmed.get('confirmed_by')}", "weight": 1.0})

    ranked = []
    attributed = set()
    for key, c in cands.items():
        attributed |= c["_callers"] if c.get("resource_arn") else set()
        # corroborated: something other than self-declared or unverified text ties this resource to the key. Only a
        # corroborated resource is recommended as the migration target (evidence_model.classify).
        corroborated = bool(c.get("_vouched"))
        c = {k: v for k, v in c.items() if k not in ("_callers", "_vouched")}
        c["key"] = key
        c["corroborated"] = corroborated
        c["score"] = round(min(c["score"], 1.0), 2)
        c["confidence"] = confidence(c["score"])
        ranked.append(c)
    ranked.sort(key=lambda c: (-c["score"], c["key"]))
    unattributed = [{"source_ip": callers[i].get("source_ip"), "user_agent": callers[i].get("user_agent"),
                     "count": callers[i].get("count"),
                     "source_type": (ip_matches.get(callers[i].get("source_ip")) or {}).get("resource_type")
                     or (ip_matches.get(callers[i].get("source_ip")) or {}).get("class"),
                     **nat_notes.get(callers[i].get("source_ip"), {})} for i in range(len(callers))
                    if i not in attributed and (callers[i].get("ua") or {}).get("kind") != "AWS_SERVICE"]
    unattributed_share = sum(u["count"] or 0 for u in unattributed) / total if callers else 0
    resource_cands = [c for c in ranked if c.get("resource_arn")]
    exec_envs = {(c.get("ua") or {}).get("exec_env") for c in callers if (c.get("ua") or {}).get("exec_env")}

    primary = ranked[0] if ranked else None
    # Owner: confirmed > tag of a corroborated primary resource > IAM user tag > unknown. Tags are self-declared
    # (anyone who can tag the resource sets them): never HIGH, and labelled unverified.
    if confirmed and confirmed.get("owner"):
        owner = {"value": confirmed["owner"], "source": f"confirmed by {confirmed.get('confirmed_by')}", "confidence": CONF_HIGH}
    else:
        val, k = _owner_tag(resource_tags.get((primary or {}).get("resource_arn"))) if (primary or {}).get("corroborated") \
            else (None, None)
        if val:
            owner = {"value": val, "source": f"workload resource tag '{k}' (self-declared, unverified)",
                     "confidence": CONF_MEDIUM, "self_declared": True}
        else:
            owner = dict(profile.get("owner_hint") or {"value": None, "source": None, "confidence": CONF_UNKNOWN})
            if owner.get("value"):
                owner["self_declared"] = True

    return {
        "candidates": ranked[:10],
        "primary": primary,
        "owner": owner,
        "config_refs": verified_refs(r for r in config_refs if r.get("key_id") == profile.get("key_id")),
        "unverified_config_refs": unverified_refs(r for r in config_refs if r.get("key_id") == profile.get("key_id")),
        "unattributed_callers": unattributed[:10],
        "unattributed_share": round(unattributed_share, 2),
        # Any caller fingerprint not explained by a concrete workload is a possible extra consumer.
        "multiple_consumers_suspected": len(resource_cands) > 1 or len(exec_envs) > 1 or bool(unattributed),
    }
