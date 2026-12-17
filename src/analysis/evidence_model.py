# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Deterministic evidence classification and recommendation (Phases 2-3).

The model never decides this - ordinary code does. Labels describe observed
evidence in a covered window; they are never an unconditional "safe to delete".
"""
from akm_common.labels import (
    ACTIVE_DEPENDENCY_OBSERVED, LIKELY_DEPENDENCY, LOW_OBSERVED_ACTIVITY, INSUFFICIENT_TELEMETRY,
    LABEL_TEXT, PATH_ROLE_MIGRATION, PATH_ROTATION, PATH_INVESTIGATE, PATH_RETIRE_CANDIDATE,
    PATH_INCIDENT, PATH_ROOT, SUPPORTED_MIGRATION_CLASSES, TARGET_PATTERN_BY_CLASS,
    CONF_HIGH, CONF_MEDIUM, CONF_LOW,
)
from akm_common.timeutil import iso, to_dt

# IAM last-used is approximate (IAM can take hours to record it), so only a later date beyond this is a gap.
LAST_USED_TOLERANCE_HOURS = 24


def last_used_not_in_cloudtrail(last_used, windows, max_window):
    """True when IAM recorded use of the key, inside the window, that the queried CloudTrail logs do not contain:
    no matching event at all, or a last-used date clearly later than the newest matching event."""
    lu = last_used or {}
    lu_dt, lu_days = to_dt(lu.get("date")), lu.get("days_since")
    if not lu_dt or lu_days is None or lu_days > max_window:
        return False
    seen = [to_dt(w.get("last_seen")) for w in (windows or {}).values() if w.get("event_count") and w.get("last_seen")]
    seen = [s for s in seen if s]
    if not seen:
        return True
    return (lu_dt - max(seen)).total_seconds() > LAST_USED_TOLERANCE_HOURS * 3600


def completeness_score(coverage, profile, correlation, max_window, untracked_use=False):
    """0-100 score of how complete the evidence is (not how risky the key is)."""
    score, notes = 100, []
    if not coverage:
        return 10, ["Coverage has not been assessed for this account."]
    if untracked_use:
        score -= 15
        notes.append("IAM recorded use of this key that the CloudTrail logs do not contain.")
    codes = {g["code"] for g in coverage.get("gaps", [])}
    if "NO_ACTIVE_TRAIL" in codes or "TRAIL_NOT_IN_QUERY_BUCKET" in codes:
        score -= 50
        notes.append("CloudTrail activity for this account is not queryable.")
    if "REGIONS_NOT_COVERED" in codes:
        score -= 10
        notes.append("Some in-scope Regions are not covered by a trail.")
    if "READ_EVENTS_NOT_LOGGED" in codes or "MANAGEMENT_EVENTS_INCOMPLETE" in codes:
        score -= 15
        notes.append("Read management events are missing.")
    if "NO_DATA_EVENTS" in codes:
        score -= 10
        notes.append("Data events are not logged (S3 object / Lambda invoke activity is invisible).")
    covered = coverage.get("covered_days", 0)
    if covered < max_window:
        score -= 15 if covered < 90 else 5
        notes.append(f"Logs cover {covered} of {max_window} days.")
    if not (profile.get("access_analyzer") or {}).get("available"):
        score -= 5
        notes.append("No IAM Access Analyzer unused-access analyzer found.")
    owner = (correlation or {}).get("owner") or {}
    if not owner.get("value"):
        score -= 5
        notes.append("No owner metadata.")
    return max(0, min(100, score)), notes


def classify(profile, usage, coverage, correlation=None, sts=None, active_window=30):
    correlation = correlation or {}
    usage = usage or {}
    windows = usage.get("windows") or {}
    wkeys = sorted(int(k) for k in windows) or [30, 90, 180]
    max_window = wkeys[-1]
    w_short = windows.get(str(wkeys[0])) or {}
    w_max = windows.get(str(max_window)) or {}
    flags = profile.get("flags") or {}
    lu = profile.get("last_used") or {}
    lu_days = lu.get("days_since")
    never_used = bool(profile.get("never_used"))
    config_refs = correlation.get("config_refs") or []
    chains = (sts or {}).get("chains") or []
    proven_chain = any(c.get("link") == "PROVEN_BY_SESSION_KEY" for c in chains)

    reasons, caveats = [], []
    ct_short = w_short.get("event_count", 0)
    ct_max = w_max.get("event_count", 0)
    if ct_max:
        reasons.append(f"{ct_max} matching CloudTrail events in the {max_window}-day window "
                       f"({_days(w_max.get('active_days', 0))}, last seen {w_max.get('last_seen')}).")
    if lu.get("date"):
        reasons.append(f"IAM last-used: {lu.get('date')} ({lu.get('service')}, {lu.get('region')}).")
    elif never_used:
        reasons.append("IAM reports no recorded use of this key.")
    if config_refs:
        reasons.append(f"Key ID referenced in {len(config_refs)} workload configuration location(s).")
    if proven_chain:
        reasons.append("Key mints STS sessions whose downstream activity is linked by session key ID.")

    recent = ct_short > 0 or (lu_days is not None and lu_days <= active_window)
    in_window = ct_max > 0 or (lu_days is not None and lu_days <= max_window)
    critical = coverage is None or not coverage.get("sufficient", False) or coverage.get("covered_days", 0) < 30
    # Logs from a trail without log file validation are not shown to be genuine or complete.
    unverified_logs = (coverage or {}).get("log_file_validation_enabled") is False
    if unverified_logs:
        caveats.append("CloudTrail log file validation is off for a trail these logs come from, so the CloudTrail "
                       "evidence here is unverified: records could have been added or removed.")

    untracked_use = not critical and last_used_not_in_cloudtrail(lu, windows, max_window)
    if untracked_use and ct_max == 0:
        caveats.append("IAM last-used shows use inside the window that CloudTrail did not capture - "
                       "likely a data-event, Region or log-delivery gap.")
    elif untracked_use:
        newest = max((w.get("last_seen") for w in windows.values() if w.get("last_seen")), default=None)
        caveats.append(f"IAM last-used ({lu.get('date')}, {lu.get('service')}) is later than the newest matching CloudTrail "
                       f"event ({newest}). CloudTrail did not capture some use of this key - likely a data-event, "
                       "Region, service or log-delivery gap - so the observed usage is incomplete.")

    if recent:
        label = ACTIVE_DEPENDENCY_OBSERVED
    elif in_window or config_refs or proven_chain:
        label = LIKELY_DEPENDENCY
    elif critical and not never_used:
        label = INSUFFICIENT_TELEMETRY
    elif unverified_logs and not never_used:
        # "No use" would rest on CloudTrail alone (IAM shows the key was used at some point), and those logs are
        # unverified: never a retirement candidate from them.
        label = INSUFFICIENT_TELEMETRY
        caveats.append("No use was found in unverified logs; that is not enough to call the key a retirement candidate.")
    else:
        label = LOW_OBSERVED_ACTIVITY
        covered = coverage.get("covered_days", 0) if coverage else 0
        age = profile.get("age_days")
        if age is not None and age + 1 < covered:
            span = f"since the key was created {age} day(s) ago"
        else:
            span = f"in the covered window ({covered} days of logs)"
        caveats.append(f"No observed usage {span}. This is not proof that no system depends on the key.")
    caveats += (usage.get("periodicity") or {}).get("advice", [])

    score, score_notes = completeness_score(coverage, profile, correlation, max_window, untracked_use)
    primary = correlation.get("primary") or {}
    # Only a resource something real ties to the key (not just self-declared tags, a secret's name or unverified
    # user-data text) is offered as the migration target. Older correlation records have no such flag.
    corroborated = primary.get("corroborated") is not False
    if primary and not corroborated:
        caveats.append(f"The top workload candidate ({primary.get('resource_arn') or primary.get('workload_class')}) is "
                       "linked to the key only by self-declared or unverified evidence. Confirm the workload before planning.")
    wclass = primary.get("workload_class")
    wconf = primary.get("confidence") if corroborated else CONF_LOW

    automation = False
    pattern = TARGET_PATTERN_BY_CLASS.get(wclass) if wclass else None
    if flags.get("quarantined"):
        path = PATH_INCIDENT
        next_steps = ["AWS has attached a compromised-key quarantine policy. Follow your incident response runbook; do not migrate or rotate through Access Key Migration Assistant."]
    elif flags.get("is_root"):
        path = PATH_ROOT
        next_steps = ["Root user access keys are a separately governed scope and are excluded from automated remediation.",
                      "Review use with the account owner and delete root keys through the root user sign-in."]
    elif label == LOW_OBSERVED_ACTIVITY:
        path = PATH_RETIRE_CANDIDATE
        next_steps = ["Confirm with the owner that no infrequent job depends on the key.",
                      "Deactivate as a reversible test, observe for the agreed window, then delete with approval."]
    elif wclass in SUPPORTED_MIGRATION_CLASSES and wconf in (CONF_HIGH, CONF_MEDIUM):
        path = PATH_ROLE_MIGRATION
        automation = True
        next_steps = [f"Generate a {pattern} migration plan.",
                      "Confirm the workload mapping with the application owner." if wconf != CONF_HIGH else
                      "Review the generated least-privilege policy with the owner.",
                      "Approve, deploy, validate, then deactivate the old key as a reversible test."]
    elif wclass in ("EXTERNAL", "TERRAFORM"):
        path = PATH_ROTATION
        next_steps = ["The key appears to be used outside AWS compute. Plan OIDC federation or IAM Roles Anywhere.",
                      "Until then, configure consumer-aware managed rotation if the consumer reads from Secrets Manager."]
    elif wclass and wclass not in SUPPORTED_MIGRATION_CLASSES:
        path = PATH_ROLE_MIGRATION
        next_steps = [f"Target pattern: {pattern}. Automated migration is not yet supported for this workload type; generate a guided plan."]
    elif wclass:
        path = PATH_INVESTIGATE
        next_steps = [f"Evidence points to a {wclass} workload with low confidence. Confirm the workload and owner before planning.",
                      "Register the confirmed workload so Access Key Migration Assistant can generate a migration plan."]
    else:
        path = PATH_INVESTIGATE
        next_steps = ["No workload could be identified with enough confidence. Ask the owner or check CMDB, repositories and pipelines.",
                      "Register the confirmed workload so Access Key Migration Assistant can generate a migration plan."]

    return {
        "key_id": profile.get("key_id"),
        "label": label,
        "label_text": LABEL_TEXT[label],
        "evidence_completeness": score,
        "evidence_completeness_notes": score_notes,
        "reasons": reasons,
        "caveats": caveats,
        # Gaps specific to this key, shown next to the account-level coverage gaps.
        "key_gaps": [{"code": "LAST_USED_NOT_IN_CLOUDTRAIL", "severity": "HIGH",
                      "message": "IAM recorded use of this key that the queried CloudTrail logs do not contain."}]
        if untracked_use else [],
        "coverage_window": {
            "covered_days": (coverage or {}).get("covered_days"),
            "earliest_log_date": (coverage or {}).get("earliest_log_date"),
            "management_events": (coverage or {}).get("management_events"),
            "data_events": (coverage or {}).get("data_events"),
        },
        "recommended_path": path,
        "target_pattern": pattern,
        "automation_supported": automation,
        "workload": {"class": wclass, "confidence": wconf,
                     "resource_arn": primary.get("resource_arn") if corroborated else None},
        "next_steps": next_steps,
        "computed_at": iso(usage.get("computed_at")) or None,
    }


def _days(n):
    """"1 active day", "3 active days"."""
    try:
        n = int(n)
    except (TypeError, ValueError):
        n = 0
    return f"{n} active day" + ("" if n == 1 else "s")
