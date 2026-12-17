# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""STS evidence chains.

When an IAM user key signs AssumeRole / GetSessionToken / GetFederationToken, CloudTrail
records the issued temporary key in responseElements.credentials.accessKeyId. Downstream
calls signed by that ASIA key carry it in userIdentity.accessKeyId. Joining the two is a
*provable* link. Role ARN alone is never used to attribute activity.
"""
from akm_common.validate import account_from_role_arn

LINK_PROVEN = "PROVEN_BY_SESSION_KEY"
# The same join, from logs whose trail has log file validation off: nothing shows the records are genuine, so the
# link is reported but not as proof.
LINK_UNVERIFIED = "LINKED_BY_SESSION_KEY_UNVERIFIED_LOGS"
LINK_NONE = "ISSUED_NO_DOWNSTREAM_OBSERVED"
LINK_OUT_OF_SCOPE = "ROLE_ACCOUNT_OUT_OF_SCOPE"


def _i(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def select_sessions(session_rows, per_key_limit=2000):
    """Most recent session key IDs per key (rows arrive newest first), grouped by role account."""
    by_key, truncated = {}, set()
    for r in session_rows:
        sid = r.get("session_key_id")
        if not sid:
            continue
        lst = by_key.setdefault(r["key_id"], [])
        if len(lst) >= per_key_limit:
            truncated.add(r["key_id"])
            continue
        lst.append(r)
    return by_key, truncated


def downstream_targets(selected, issuing_account, scope_accounts):
    """{account: [session ids]} restricted to in-scope accounts."""
    targets = {}
    for rows in selected.values():
        for r in rows:
            acct = account_from_role_arn(r.get("role_arn")) if r.get("role_arn") else issuing_account
            if acct in scope_accounts:
                targets.setdefault(acct, []).append(r["session_key_id"])
    return targets


def build_sts_evidence(selected, downstream_rows, issuing_account, scope_accounts, truncated=()):
    down_by_session = {}
    for r in downstream_rows:
        down_by_session.setdefault(r["session_key_id"], []).append(r)
    out = {}
    for key_id, rows in selected.items():
        chains = {}
        for r in rows:
            api = r.get("issuing_api")
            role = r.get("role_arn")
            ck = (api, role)
            ch = chains.setdefault(ck, {
                "issuing_api": api, "role_arn": role,
                "role_account": account_from_role_arn(role) if role else issuing_account,
                "sessions_issued": 0, "last_issued": None, "_down": {}, "downstream_events": 0,
            })
            ch["sessions_issued"] += 1
            if r.get("eventtime") and (ch["last_issued"] is None or r["eventtime"] > ch["last_issued"]):
                ch["last_issued"] = r["eventtime"]
            for d in down_by_session.get(r["session_key_id"], []):
                dk = (d.get("eventsource"), d.get("eventname"), d.get("event_account"))
                ch["_down"][dk] = ch["_down"].get(dk, 0) + _i(d.get("events"))
                ch["downstream_events"] += _i(d.get("events"))
        result = []
        for ch in chains.values():
            down = sorted(ch.pop("_down").items(), key=lambda kv: -kv[1])
            ch["downstream"] = [{"service": s, "action": a, "account": acct, "events": c} for (s, a, acct), c in down[:40]]
            in_scope = ch["role_account"] in scope_accounts
            ch["in_scope"] = in_scope
            ch["link"] = LINK_OUT_OF_SCOPE if not in_scope else (LINK_PROVEN if ch["downstream_events"] else LINK_NONE)
            ch["evidence"] = "sts responseElements.credentials.accessKeyId joined to userIdentity.accessKeyId"
            result.append(ch)
        result.sort(key=lambda c: -c["sessions_issued"])
        out[key_id] = {"chains": result, "truncated": key_id in set(truncated)}
    return out


def mark_unverified_logs(sts, issuing_account, unverified_accounts):
    """Downgrade PROVEN_BY_SESSION_KEY to LINK_UNVERIFIED when the issuing account's or the role account's logs
    come from a trail without log file validation (coverage LOG_FILE_VALIDATION_DISABLED)."""
    unverified_accounts = set(unverified_accounts or ())
    for ev in (sts or {}).values():
        for ch in ev.get("chains") or []:
            if ch.get("link") != LINK_PROVEN:
                continue
            if issuing_account in unverified_accounts or ch.get("role_account") in unverified_accounts:
                ch["link"] = LINK_UNVERIFIED
                ch["caveat"] = ("CloudTrail log file validation is off for an account in this chain, so the records "
                                "it is built from are not shown to be genuine.")
        if issuing_account in unverified_accounts:
            ev["unverified_logs"] = True
    return sts
