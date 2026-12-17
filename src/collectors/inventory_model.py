# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Pure functions that normalise IAM inventory data into key profiles (Phase 1)."""
import csv
import io

from akm_common.timeutil import to_dt, iso, days_between
from akm_common.validate import mask_key_id
from akm_common.labels import CONF_MEDIUM, CONF_LOW, CONF_UNKNOWN

CREDENTIAL_REPORT_ROOT = "<root_account>"
QUARANTINE_POLICY_NAMES = {
    "AWSCompromisedKeyQuarantine",
    "AWSCompromisedKeyQuarantineV2",
    "AWSCompromisedKeyQuarantineV3",
}
OWNER_TAG_KEYS = ("Owner", "owner", "OwnerEmail", "owner-email", "Team", "team", "Contact", "contact")
APP_TAG_KEYS = ("Application", "application", "App", "app", "Service", "service", "Workload", "workload")


def parse_credential_report(content):
    """Return {user_name: row} from the credential report CSV text."""
    rows = {}
    for row in csv.DictReader(io.StringIO(content)):
        rows[row.get("user")] = row
    return rows


def _truthy(v):
    return str(v).strip().lower() == "true"


def match_report_slot(row, key_create_date):
    """Match an access key to credential-report slot 1 or 2 by creation/rotation time."""
    if not row:
        return None
    created = to_dt(key_create_date)
    for slot in (1, 2):
        rotated = to_dt(row.get(f"access_key_{slot}_last_rotated"))
        if created and rotated and abs((created - rotated).total_seconds()) <= 2:
            return slot
    return None


def report_slot_summary(row, slot):
    if not row or not slot:
        return None
    p = f"access_key_{slot}_"
    return {
        "slot": slot,
        "active": _truthy(row.get(p + "active")),
        "last_rotated": iso(row.get(p + "last_rotated")),
        "last_used_date": iso(row.get(p + "last_used_date")),
        "last_used_region": None if row.get(p + "last_used_region") in (None, "N/A") else row.get(p + "last_used_region"),
        "last_used_service": None if row.get(p + "last_used_service") in (None, "N/A") else row.get(p + "last_used_service"),
    }


def tags_to_dict(tags):
    return {t["Key"]: t["Value"] for t in (tags or []) if "Key" in t}


def owner_hint(tags):
    for k in OWNER_TAG_KEYS:
        if tags.get(k):
            # Tags are a clue, not confirmation (anyone who can tag the user sets them): high confidence only if confirmed.
            return {"value": tags[k], "source": f"IAM user tag '{k}' (self-declared, unverified)", "confidence": CONF_MEDIUM}
    return {"value": None, "source": None, "confidence": CONF_UNKNOWN}


def application_hint(tags):
    for k in APP_TAG_KEYS:
        if tags.get(k):
            return {"value": tags[k], "source": f"IAM user tag '{k}'", "confidence": CONF_LOW}
    return None


def is_quarantined(attached_policy_arns):
    return any(arn.rsplit("/", 1)[-1] in QUARANTINE_POLICY_NAMES for arn in attached_policy_arns or [])


def build_key_profile(account_id, user, key, last_used, report_row=None, aa=None,
                      attached_policies=None, inline_policies=None, groups=None, now=None):
    """Normalise one IAM user access key into an Access Key Migration Assistant key profile."""
    key_id = key["AccessKeyId"]
    created = key.get("CreateDate")
    tags = tags_to_dict(user.get("Tags"))
    lu_date = (last_used or {}).get("LastUsedDate")
    lu_service = (last_used or {}).get("ServiceName")
    lu_region = (last_used or {}).get("Region")
    never_used = lu_date is None and lu_service in (None, "N/A")
    slot = match_report_slot(report_row, created)
    aa_findings = (aa or {}).get("findings", {})
    finding = aa_findings.get(key_id)
    return {
        "key_id": key_id,
        "key_id_masked": mask_key_id(key_id),
        "account_id": account_id,
        "user_name": user.get("UserName"),
        "user_arn": user.get("Arn"),
        # Never reused: a user deleted and created again with the same name gets a new one.
        "user_id": user.get("UserId"),
        "user_path": user.get("Path", "/"),
        "user_created_at": iso(user.get("CreateDate")),
        "status": key.get("Status"),
        "created_at": iso(created),
        "age_days": days_between(created, now),
        "last_used": {
            "date": iso(lu_date),
            "service": None if lu_service in (None, "N/A") else lu_service,
            "region": None if lu_region in (None, "N/A") else lu_region,
            "source": "iam:GetAccessKeyLastUsed",
            "days_since": days_between(lu_date, now) if lu_date else None,
        },
        "never_used": never_used,
        "credential_report": report_slot_summary(report_row, slot),
        "access_analyzer": {
            "available": bool((aa or {}).get("available")),
            "analyzer_arn": (aa or {}).get("analyzer_arn"),
            "error": (aa or {}).get("error"),  # e.g. AccessDenied: not the same as "no analyzer"
            "unused_finding": finding,
        },
        "tags": tags,
        "owner_hint": owner_hint(tags),
        "application_hint": application_hint(tags),
        "policies": {
            "attached": list(attached_policies or []),
            "inline": list(inline_policies or []),
            "groups": list(groups or []),
            "permissions_boundary": (user.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn"),
        },
        "flags": {
            "is_root": False,
            "quarantined": is_quarantined(attached_policies),
            "password_enabled": _truthy((report_row or {}).get("password_enabled")),
            "mfa_active": _truthy((report_row or {}).get("mfa_active")),
            "second_key_present": False,
        },
        "present": True,
        "collected_at": iso(now),
    }


def root_key_profiles(account_id, row, now=None):
    """Root keys are reported from the credential report only and are never auto-remediated."""
    out = []
    for slot in (1, 2):
        if not _truthy(row.get(f"access_key_{slot}_active")):
            continue
        rotated = row.get(f"access_key_{slot}_last_rotated")
        out.append({
            "key_id": f"ROOT-{account_id}-{slot}",
            "key_id_masked": f"root key {slot}",
            "account_id": account_id,
            "user_name": "<root>",
            "user_arn": row.get("arn"),
            "status": "Active",
            "created_at": iso(rotated),
            "age_days": days_between(rotated, now),
            "last_used": {
                "date": iso(row.get(f"access_key_{slot}_last_used_date")),
                "service": row.get(f"access_key_{slot}_last_used_service"),
                "region": row.get(f"access_key_{slot}_last_used_region"),
                "source": "credential report",
                "days_since": days_between(row.get(f"access_key_{slot}_last_used_date"), now),
            },
            "credential_report": report_slot_summary(row, slot),
            "tags": {},
            "owner_hint": {"value": None, "source": None, "confidence": CONF_UNKNOWN},
            "flags": {"is_root": True, "quarantined": False},
            "present": True,
            "collected_at": iso(now),
        })
    return out


def summarize_unused_finding(finding_detail, analyzer_arn):
    """Extract unused-key info from an Access Analyzer GetFindingV2 response."""
    out = {}
    for d in finding_detail.get("findingDetails", []) or []:
        u = d.get("unusedIamUserAccessKeyDetails")
        if u and u.get("accessKeyId"):
            out[u["accessKeyId"]] = {
                "finding_id": finding_detail.get("id"),
                "status": finding_detail.get("status"),
                "last_accessed": iso(u.get("lastAccessed")),
                "analyzer_arn": analyzer_arn,
            }
    return out


def mark_missing(previous_profiles, seen_key_ids, now):
    """Profiles from earlier scans whose key IAM no longer lists (deleted outside Access Key Migration Assistant).

    Each is returned once, marked present=False with status NotFound and removed_at (the scan that first missed
    it). Keys already marked missing are not returned again, so removed_at keeps the first date."""
    out = []
    for old in previous_profiles or []:
        if old.get("key_id") in seen_key_ids or old.get("present", True) is False:
            continue
        p = {k: v for k, v in old.items() if k not in ("PK", "SK", "GSI1PK", "GSI1SK", "updated_at")}
        p.update({"present": False, "status": "NotFound", "status_before_removal": old.get("status"),
                  "removed_at": iso(now)})
        out.append(p)
    return out


# Written onto the profile by the correlation step. Inventory rewrites the whole profile on every scan, so these
# are carried over from the previous profile: a scan whose usage or correlation step fails then keeps the last
# analysis (with its analysed_at time) instead of showing every key as "Not analysed".
ANALYSIS_FIELDS = ("label", "recommended_path", "evidence_completeness", "workload_class", "owner", "analysed_at")


def carry_forward_analysis(profiles, previous_profiles):
    """Copy ANALYSIS_FIELDS from the previous profile of the same key onto each new profile (in place)."""
    prev = {p.get("key_id"): p for p in previous_profiles or []}
    for p in profiles:
        old = prev.get(p.get("key_id")) or {}
        for f in ANALYSIS_FIELDS:
            if f not in p and old.get(f) is not None:
                p[f] = old[f]
    return profiles
