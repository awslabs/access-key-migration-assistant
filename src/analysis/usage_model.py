# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Turn Athena rows into per-key usage profiles with visible evidence windows."""
from datetime import date

from akm_common.timeutil import iso, window_start, days_between
from analysis.user_agent import parse_user_agent, client_fingerprint, cli_command


def _i(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def _top(counter, n, key_names):
    items = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[:n]
    out = []
    for k, c in items:
        k = k if isinstance(k, tuple) else (k,)
        d = dict(zip(key_names, k))
        d["count"] = c
        out.append(d)
    return out


def _denied(entry, denied, total):
    """Mark an action whose every observed call (largest window) was refused: the key never had it."""
    a = (entry["service"], entry["action"])
    if denied.get(a):
        entry["denied"] = denied[a]
        entry["denied_only"] = denied[a] >= total.get(a, 0) > 0
    return entry


# Below this many days of a key's life, no usage pattern can be told apart from chance.
MIN_HISTORY_DAYS = 7


def periodicity(active_days, window_days, how_counts=None, key_age_days=None):
    """Describe recurring patterns so infrequent jobs are not mistaken for no use.

    key_age_days: the key's age. Days before it existed cannot contain its calls, so the pattern is judged over
    the key's lifetime when that is shorter than the window (window_days in the result is that period)."""
    if key_age_days is not None:
        window_days = max(1, min(int(window_days), int(key_age_days) + 1))
    days = sorted(date.fromisoformat(d) for d in active_days)
    n = len(days)
    res = {"active_days": n, "window_days": window_days, "pattern": "NONE", "max_gap_days": None,
           "weekday_share": None, "month_edge_share": None, "business_hours_utc_share": None, "advice": []}
    if key_age_days is not None and window_days < MIN_HISTORY_DAYS:
        res["pattern"] = "TOO_NEW"
        res["advice"].append(f"The key was created {int(key_age_days)} day(s) ago, so there is too little history to judge "
                             "how often it is used. Re-check after at least 30 days, and before any retirement step.")
        return res
    if n == 0:
        res["advice"].append("No matching events in the covered window. This is not proof that nothing depends on the key: "
                             "consider month-end, quarter-end, annual, backup and DR jobs.")
        return res
    gaps = [(b - a).days for a, b in zip(days, days[1:])]
    res["max_gap_days"] = max(gaps) if gaps else None
    res["weekday_share"] = round(sum(1 for d in days if d.weekday() < 5) / n, 2)
    res["month_edge_share"] = round(sum(1 for d in days if d.day <= 3 or d.day >= 28) / n, 2)
    if how_counts:
        total = sum(how_counts.values())
        bh = sum(c for (dow, hr), c in how_counts.items() if 8 <= hr <= 19)
        res["business_hours_utc_share"] = round(bh / total, 2) if total else None
    ratio = n / max(window_days, 1)
    if res["weekday_share"] >= 0.95 and n >= 10:
        pattern = "WEEKDAYS"
    elif ratio >= 0.7:
        pattern = "CONTINUOUS"
    elif n >= 2 and gaps and all(25 <= g <= 35 for g in gaps):
        pattern = "MONTHLY_CANDIDATE"
    elif n >= 3 and res["month_edge_share"] >= 0.8:
        pattern = "MONTH_BOUNDARY_CANDIDATE"
    elif n >= 2 and gaps and all(6 <= g <= 8 for g in gaps):
        pattern = "WEEKLY_CANDIDATE"
    elif n <= 3:
        pattern = "SPORADIC"
    else:
        pattern = "INTERMITTENT"
    res["pattern"] = pattern
    if pattern in ("MONTHLY_CANDIDATE", "MONTH_BOUNDARY_CANDIDATE", "SPORADIC") or (
            res["max_gap_days"] and res["max_gap_days"] >= window_days / 3):
        res["advice"].append("Infrequent use detected. Use the longest available window and check for quarter-end, "
                             "annual and DR jobs before any retirement step.")
    return res


def build_usage(key_ids, daily_rows, breakdown_rows, caller_rows, how_rows, windows, now, key_created=None):
    """key_created: optional {key_id: creation time}, so usage patterns are judged over each key's lifetime."""
    windows = sorted(int(w) for w in windows)
    maxw = windows[-1]
    starts = {w: iso(window_start(now, w)) for w in windows}
    per = {k: {"daily": {}, "breakdown": [], "callers": [], "how": {}} for k in key_ids}
    for r in daily_rows:
        if r.get("key_id") in per:
            per[r["key_id"]]["daily"][r["day"]] = (_i(r.get("events")), _i(r.get("errors")))
    for r in breakdown_rows:
        if r.get("key_id") in per:
            per[r["key_id"]]["breakdown"].append(r)
    for r in caller_rows:
        if r.get("key_id") in per:
            per[r["key_id"]]["callers"].append(r)
    for r in how_rows:
        if r.get("key_id") in per:
            per[r["key_id"]]["how"][(_i(r.get("dow")), _i(r.get("hr")))] = _i(r.get("events"))

    out = {}
    for k, d in per.items():
        # Refused calls per action over the largest window (the query counts them over all rows it returns).
        denied, total = {}, {}
        for r in d["breakdown"]:
            a = (r["eventsource"], r["eventname"])
            total[a] = total.get(a, 0) + _i(r.get(f"c_{maxw}"))
            denied[a] = denied.get(a, 0) + _i(r.get("denied"))
        win_out = {}
        for wdays in windows:
            # Windows start at 00:00 UTC (see timeutil.window_start), so whole daily buckets fall exactly inside or outside.
            start_day = starts[wdays][:10]
            days = {day: v for day, v in d["daily"].items() if day >= start_day}
            services, actions, regions = {}, {}, {}
            last_seen = None
            for r in d["breakdown"]:
                c = _i(r.get(f"c_{wdays}"))
                if not c:
                    continue
                services[r["eventsource"]] = services.get(r["eventsource"], 0) + c
                actions[(r["eventsource"], r["eventname"])] = actions.get((r["eventsource"], r["eventname"]), 0) + c
                regions[r["awsregion"]] = regions.get(r["awsregion"], 0) + c
                if r.get("last_seen") and (last_seen is None or r["last_seen"] > last_seen):
                    last_seen = r["last_seen"]
            # Athena groups by the raw userAgent, which changes per CLI command and per SDK request.
            # Merge rows from the same client at the same source into one caller fingerprint.
            merged = {}
            for r in d["callers"]:
                c = _i(r.get(f"c_{wdays}"))
                if not c:
                    continue
                fp = client_fingerprint(r.get("user_agent"))
                key = (r.get("source_ip"), fp, r.get("vpc_endpoint_id") or None)
                m = merged.get(key)
                if m is None:
                    m = merged[key] = {"source_ip": key[0], "user_agent": fp, "vpc_endpoint_id": key[2], "regions": [],
                                       "count": 0, "first_seen": None, "last_seen": None, "commands": [],
                                       "ua": parse_user_agent(fp)}
                m["count"] += c
                for x in (r.get("regions") or "").split(","):
                    if x and x not in m["regions"]:
                        m["regions"].append(x)
                if r.get("first_seen") and (m["first_seen"] is None or r["first_seen"] < m["first_seen"]):
                    m["first_seen"] = r["first_seen"]
                if r.get("last_seen") and (m["last_seen"] is None or r["last_seen"] > m["last_seen"]):
                    m["last_seen"] = r["last_seen"]
                cmd = cli_command(r.get("user_agent"))
                if cmd and cmd not in m["commands"] and len(m["commands"]) < 10:
                    m["commands"].append(cmd)
            callers = sorted(merged.values(), key=lambda x: (-x["count"], x["source_ip"] or "", x["user_agent"]))
            win_out[str(wdays)] = {
                "window_days": wdays,
                "window_start": starts[wdays],
                "window_end": iso(now),
                "event_count": sum(v[0] for v in days.values()),
                "error_count": sum(v[1] for v in days.values()),
                "active_days": sum(1 for v in days.values() if v[0] > 0),
                "first_seen_day": min(days) if days else None,
                "last_seen": last_seen,
                "services": _top(services, 15, ("service",)),
                "actions": [_denied(a, denied, total) for a in _top(actions, 40, ("service", "action"))],
                "regions": _top(regions, 20, ("region",)),
                "callers": callers[:15],
                "distinct_callers": len(callers),
            }
        active = [day for day, v in d["daily"].items() if v[0] > 0]
        out[k] = {
            "key_id": k,
            "windows": win_out,
            "max_window": maxw,
            "timeline": [{"day": day, "events": v[0], "errors": v[1]} for day, v in sorted(d["daily"].items())],
            "hour_of_week": [{"dow": dow, "hour": hr, "events": c} for (dow, hr), c in sorted(d["how"].items())],
            "periodicity": periodicity(active, maxw, d["how"],
                                       days_between((key_created or {}).get(k), now) if (key_created or {}).get(k) else None),
            "computed_at": iso(now),
            "source": "CloudTrail (Athena over S3)",
        }
    return out
