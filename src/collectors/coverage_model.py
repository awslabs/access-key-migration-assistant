# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Telemetry coverage assessment (Phase 2). Pure logic, unit tested.

Answers: is there a logging trail, does it cover all Regions, are *read* management
events included, which data events are captured, how far back do logs go, and are
logs in the bucket that Athena queries?
"""
from akm_common.timeutil import to_dt, iso


def _gap(code, severity, message):
    return {"code": code, "severity": severity, "message": message}


def management_mode(selectors):
    """Return ALL / WRITE_ONLY / READ_ONLY / NONE for a trail's selectors response."""
    if not selectors:
        return "UNKNOWN"
    best = "NONE"
    rank = {"NONE": 0, "READ_ONLY": 1, "WRITE_ONLY": 1, "ALL": 2}
    for s in selectors.get("EventSelectors", []) or []:
        if s.get("IncludeManagementEvents", True):
            mode = {"All": "ALL", "ReadOnly": "READ_ONLY", "WriteOnly": "WRITE_ONLY"}.get(s.get("ReadWriteType", "All"), "ALL")
            best = mode if rank[mode] > rank[best] else best
    for s in selectors.get("AdvancedEventSelectors", []) or []:
        fields = {f.get("Field"): f for f in s.get("FieldSelectors", [])}
        cat = fields.get("eventCategory", {}).get("Equals", [])
        if "Management" not in cat:
            continue
        ro = fields.get("readOnly", {}).get("Equals")
        mode = "ALL" if not ro else ("READ_ONLY" if ro == ["true"] else "WRITE_ONLY")
        best = mode if rank[mode] > rank[best] else best
    return best


def data_event_types(selectors):
    types = set()
    for s in (selectors or {}).get("EventSelectors", []) or []:
        for dr in s.get("DataResources", []) or []:
            types.add(dr.get("Type"))
    for s in (selectors or {}).get("AdvancedEventSelectors", []) or []:
        fields = {f.get("Field"): f for f in s.get("FieldSelectors", [])}
        if "Data" in fields.get("eventCategory", {}).get("Equals", []):
            for t in fields.get("resources.type", {}).get("Equals", []) or ["(all data events)"]:
                types.add(t)
    return sorted(t for t in types if t)


def _norm_prefix(p):
    return (p or "").strip("/")


def assess_coverage(account_id, trails, statuses, selectors, earliest_log_date, retention_days,
                    query_bucket, required_regions, windows, now, query_prefix=None):
    """query_prefix: the log prefix Access Key Migration Assistant queries under query_bucket. None skips the prefix comparison."""
    """Build the coverage record shown on the dashboard and used by the evidence model."""
    now = to_dt(now)
    gaps = []
    summaries = []
    logging_trails = []
    for t in trails or []:
        arn = t.get("TrailARN")
        st = (statuses or {}).get(arn) or {}
        sel = (selectors or {}).get(arn)
        is_logging = st.get("IsLogging")
        summary = {
            "arn": arn,
            "name": t.get("Name"),
            "home_region": t.get("HomeRegion"),
            "multi_region": bool(t.get("IsMultiRegionTrail")),
            "organization_trail": bool(t.get("IsOrganizationTrail")),
            "bucket": t.get("S3BucketName"),
            "prefix": t.get("S3KeyPrefix") or "",
            "is_logging": is_logging,
            "management_events": management_mode(sel),
            "data_events": data_event_types(sel),
            "latest_delivery_error": st.get("LatestDeliveryError"),
            "log_file_validation": bool(t.get("LogFileValidationEnabled")),
        }
        summaries.append(summary)
        if is_logging is not False:
            logging_trails.append(summary)
        if st.get("LatestDeliveryError"):
            gaps.append(_gap("LOG_DELIVERY_ERROR", "HIGH", f"Trail {t.get('Name')} reports delivery error: {st['LatestDeliveryError']}"))

    if not logging_trails:
        gaps.append(_gap("NO_ACTIVE_TRAIL", "CRITICAL", "No logging CloudTrail trail covers this account. Usage cannot be observed."))

    # Only trails that deliver to the bucket Access Key Migration Assistant queries contribute evidence. Another trail's Regions, event
    # types or data events are not in the queried logs, so they must not count as coverage. If no trail delivers
    # to the queried bucket, that is already a CRITICAL gap; describe the logging trails so the record stays useful.
    for s in summaries:
        s["queried"] = (bool(query_bucket) and s["bucket"] == query_bucket
                        and (query_prefix is None or _norm_prefix(s["prefix"]) == _norm_prefix(query_prefix)))
    queried = [s for s in logging_trails if s["queried"]] if query_bucket else logging_trails
    basis = queried or logging_trails

    # Log file validation (signed digest files) is what can show that the queried log objects are genuine and
    # complete. Without it, anyone who can write to the log bucket could add or remove records unnoticed. This
    # tool does not verify digests itself; a trail without validation is reported and its evidence is labelled
    # unverified (evidence_model.classify, usage.analyze_account).
    no_validation = [s["name"] for s in basis if not s["log_file_validation"]]
    if no_validation:
        gaps.append(_gap("LOG_FILE_VALIDATION_DISABLED", "HIGH",
                         f"Log file validation is off for {', '.join(n or '?' for n in no_validation)}: nothing shows the "
                         "queried logs were not changed. Usage evidence is unverified; enable log file validation on "
                         "the trail."))

    multi = any(s["multi_region"] for s in basis)
    covered_regions = sorted(set(required_regions or [])) if multi else sorted({s["home_region"] for s in basis if s["home_region"]})
    missing_regions = sorted(set(required_regions or []) - set(covered_regions))
    if logging_trails and missing_regions:
        gaps.append(_gap("REGIONS_NOT_COVERED", "HIGH", f"No trail covers: {', '.join(missing_regions)}"))

    mgmt_modes = {s["management_events"] for s in basis}
    mgmt = "ALL" if "ALL" in mgmt_modes else ("WRITE_ONLY" if "WRITE_ONLY" in mgmt_modes else
                                              ("READ_ONLY" if "READ_ONLY" in mgmt_modes else ("UNKNOWN" if "UNKNOWN" in mgmt_modes else "NONE")))
    if logging_trails and mgmt == "WRITE_ONLY":
        gaps.append(_gap("READ_EVENTS_NOT_LOGGED", "HIGH", "Only write management events are logged; read calls (List*/Get*/Describe*) made with the key are invisible."))
    if logging_trails and mgmt in ("NONE", "READ_ONLY"):
        gaps.append(_gap("MANAGEMENT_EVENTS_INCOMPLETE", "HIGH", f"Management event coverage is {mgmt}."))

    data_types = sorted({d for s in basis for d in s["data_events"]})
    if logging_trails and not data_types:
        gaps.append(_gap("NO_DATA_EVENTS", "MEDIUM", "No data events (e.g. S3 GetObject/PutObject, Lambda Invoke) are logged; data-plane use of the key is not visible."))

    queryable = bool(queried) if query_bucket else False
    if logging_trails and not queryable:
        where = query_bucket + (f"/{_norm_prefix(query_prefix)}" if query_bucket and _norm_prefix(query_prefix) else "")
        gaps.append(_gap("TRAIL_NOT_IN_QUERY_BUCKET", "CRITICAL", f"No logging trail delivers to the bucket and prefix Access Key Migration Assistant queries ({where or 'not configured'})."))

    earliest = to_dt(earliest_log_date)
    covered_days = max(0, (now - earliest).days) if earliest else 0
    windows_supported = {str(w): covered_days >= int(w) for w in windows}
    for w in windows:
        if covered_days < int(w):
            gaps.append(_gap(f"WINDOW_{w}_NOT_COVERED", "MEDIUM" if int(w) > 90 else "HIGH",
                             f"Only {covered_days} days of logs are available; the {w}-day view is partial."))
    if retention_days is not None and retention_days < max(int(w) for w in windows):
        gaps.append(_gap("RETENTION_SHORTER_THAN_WINDOW", "MEDIUM",
                         f"Bucket lifecycle expires logs after {retention_days} days."))

    return {
        "account_id": account_id,
        "trails": summaries,
        "multi_region": multi,
        "regions_covered": covered_regions,
        "regions_missing": missing_regions,
        "management_events": mgmt,
        "data_events": data_types,
        "queryable": queryable,
        # False when a trail feeding the analysis has log file validation off (None: no trail).
        "log_file_validation_enabled": (not no_validation) if basis else None,
        "earliest_log_date": iso(earliest),
        "covered_days": covered_days,
        "retention_days_configured": retention_days,
        "windows_supported": windows_supported,
        "gaps": gaps,
        "sufficient": not any(g["severity"] == "CRITICAL" for g in gaps),
        "assessed_at": iso(now),
    }


def lifecycle_expiration_days(rules, prefix):
    """Smallest enabled expiration (days) applying to the CloudTrail prefix, or None."""
    best = None
    for r in rules or []:
        if r.get("Status") != "Enabled" or "Expiration" not in r or "Days" not in r["Expiration"]:
            continue
        rp = (r.get("Filter") or {}).get("Prefix", r.get("Prefix", "")) or ""
        if prefix.startswith(rp) or rp.startswith(prefix):
            d = int(r["Expiration"]["Days"])
            best = d if best is None else min(best, d)
    return best
