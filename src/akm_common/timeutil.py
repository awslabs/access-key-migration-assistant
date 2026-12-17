# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
from datetime import datetime, timezone, timedelta, date


def utcnow():
    return datetime.now(timezone.utc).replace(microsecond=0)


def to_dt(value):
    """Accept datetime / ISO string / None and return an aware UTC datetime or None."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
    s = str(value).strip()
    if s in ("N/A", "not_supported", "no_information", "None"):
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def iso(value):
    dt = to_dt(value)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def partition_date(value):
    return to_dt(value).strftime("%Y/%m/%d")


def days_between(a, b):
    a, b = to_dt(a), to_dt(b)
    if not a or not b:
        return None
    return (b - a).days


def window_start(now, days):
    """Start of an N-day analysis window: 00:00 UTC on the first of the last N calendar days (UTC), today included.

    Windows are whole UTC days so the daily timeline, the per-window totals computed in SQL and the
    day-partition pruning all cover exactly the same dates. A window measured back from the current time
    would start part-way through a day, and that partial first day would be counted as a whole day.
    """
    n = int(days)
    if n < 1:
        raise ValueError("window must be at least 1 day")
    today = to_dt(now).astimezone(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    return today - timedelta(days=n - 1)
