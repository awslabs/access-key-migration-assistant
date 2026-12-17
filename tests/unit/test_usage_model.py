# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
from analysis.usage_model import build_usage, periodicity
from akm_common.timeutil import window_start, iso as ts
from fixtures import NOW, KEY, days_ago


def _daily(n_days_ago, events):
    return {"key_id": KEY, "day": days_ago(n_days_ago).strftime("%Y-%m-%d"), "events": str(events), "errors": "0"}


def test_windows_and_callers():
    daily = [_daily(1, 100), _daily(10, 50), _daily(60, 20), _daily(150, 5)]
    breakdown = [{"key_id": KEY, "eventsource": "s3.amazonaws.com", "eventname": "GetObject", "awsregion": "us-east-1",
                  "c_30": "150", "c_90": "170", "c_180": "175", "errors": "0", "first_seen": "x", "last_seen": "2026-11-16T09:00:00Z"}]
    callers = [{"key_id": KEY, "source_ip": "10.0.1.15", "user_agent": "Boto3/1.34 exec-env/AWS_ECS_FARGATE", "vpc_endpoint_id": "",
                "regions": "us-east-1", "c_30": "150", "c_90": "170", "c_180": "175", "first_seen": "a", "last_seen": "b"}]
    u = build_usage([KEY], daily, breakdown, callers, [], [30, 90, 180], NOW)[KEY]
    assert u["windows"]["30"]["event_count"] == 150 and u["windows"]["30"]["active_days"] == 2
    assert u["windows"]["180"]["event_count"] == 175 and u["windows"]["180"]["active_days"] == 4
    assert u["windows"]["90"]["callers"][0]["ua"]["workload_class"] == "ECS_FARGATE"
    assert u["windows"]["30"]["services"][0] == {"service": "s3.amazonaws.com", "count": 150}


def test_key_without_rows_has_zero_usage():
    u = build_usage([KEY], [], [], [], [], [30, 90], NOW)[KEY]
    assert u["windows"]["90"]["event_count"] == 0 and u["periodicity"]["pattern"] == "NONE"
    assert "not proof" in u["periodicity"]["advice"][0]


def test_periodicity_month_boundary():
    days = ["2026-06-30", "2026-07-31", "2026-08-31", "2026-09-30", "2026-10-31"]
    p = periodicity(days, 180)
    assert p["pattern"] in ("MONTHLY_CANDIDATE", "MONTH_BOUNDARY_CANDIDATE") and p["advice"]


def test_periodicity_continuous():
    from datetime import timedelta
    days = [(NOW - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(25)]
    assert periodicity(days, 30)["pattern"] == "CONTINUOUS"


def test_window_is_whole_utc_days():
    assert ts(window_start(NOW, 30)) == "2026-10-19T00:00:00Z"
    assert ts(window_start(NOW, 1)) == "2026-11-17T00:00:00Z"
    # The window does not depend on the time of day the analysis runs.
    assert window_start(NOW.replace(hour=0, minute=1), 90) == window_start(NOW.replace(hour=23, minute=59), 90)


def test_active_days_match_timeline_days():
    # One event on each of the last 100 calendar days: an N-day window must contain exactly N of them,
    # the same N days the dashboard timeline draws. A window measured back from "now" counted N + 1.
    daily = [_daily(n, 1) for n in range(100)]
    u = build_usage([KEY], daily, [], [], [], [30, 90], NOW)[KEY]
    assert u["windows"]["30"]["active_days"] == 30 and u["windows"]["30"]["event_count"] == 30
    assert u["windows"]["90"]["active_days"] == 90 and u["windows"]["90"]["event_count"] == 90
    assert u["windows"]["30"]["first_seen_day"] == "2026-10-19"
    assert u["windows"]["30"]["window_start"] == "2026-10-19T00:00:00Z"


def test_callers_from_one_client_are_merged():
    base = "aws-cli/2.34.40 ua/2.1 os/macos#25.6.0 md/prompt#off"
    rows = [{"key_id": KEY, "source_ip": "203.0.113.195", "user_agent": base + " md/command#sts.get-caller-identity",
             "vpc_endpoint_id": "", "regions": "us-east-1", "c_30": "1", "c_90": "1", "c_180": "1",
             "first_seen": "2026-10-20T01:00:00Z", "last_seen": "2026-10-20T01:00:00Z"},
            {"key_id": KEY, "source_ip": "203.0.113.195", "user_agent": "[" + base + " md/command#s3.ls]",
             "vpc_endpoint_id": "", "regions": "eu-west-1", "c_30": "2", "c_90": "2", "c_180": "2",
             "first_seen": "2026-10-19T01:00:00Z", "last_seen": "2026-10-21T01:00:00Z"},
            {"key_id": KEY, "source_ip": "203.0.113.39", "user_agent": base, "vpc_endpoint_id": "", "regions": "us-east-1",
             "c_30": "1", "c_90": "1", "c_180": "1", "first_seen": "a", "last_seen": "b"}]
    w = build_usage([KEY], [], [], rows, [], [30, 90, 180], NOW)[KEY]["windows"]["180"]
    assert w["distinct_callers"] == 2
    c = w["callers"][0]
    assert c["source_ip"] == "203.0.113.195" and c["count"] == 3 and c["user_agent"] == base
    assert c["regions"] == ["us-east-1", "eu-west-1"] and sorted(c["commands"]) == ["s3.ls", "sts.get-caller-identity"]
    assert c["first_seen"] == "2026-10-19T01:00:00Z" and c["last_seen"] == "2026-10-21T01:00:00Z"
    assert c["ua"]["tool"] == "aws-cli"


def test_new_key_is_too_new_to_judge_frequency():
    # The sandbox case: a key created today, used on its first day, was called SPORADIC over 180 days.
    daily = [_daily(0, 22)]
    created = {KEY: ts(days_ago(0))}
    u = build_usage([KEY], daily, [], [], [], [30, 90, 180], NOW, key_created=created)[KEY]
    p = u["periodicity"]
    assert p["pattern"] == "TOO_NEW" and p["window_days"] == 1
    assert len(p["advice"]) == 1 and "created 0 day(s) ago" in p["advice"][0] and "Infrequent" not in p["advice"][0]
    # Without a creation date the old behaviour is unchanged.
    assert build_usage([KEY], daily, [], [], [], [30, 90, 180], NOW)[KEY]["periodicity"]["pattern"] == "SPORADIC"


def test_pattern_is_judged_over_the_key_lifetime():
    # Used every day of a 20-day life: continuous, not "infrequent" against a 180-day window.
    daily = [_daily(n, 5) for n in range(20)]
    p = periodicity([days_ago(n).strftime("%Y-%m-%d") for n in range(20)], 180, key_age_days=19)
    assert p["window_days"] == 20 and p["pattern"] == "CONTINUOUS" and p["advice"] == []
    assert periodicity([days_ago(n).strftime("%Y-%m-%d") for n in range(20)], 180)["pattern"] != "CONTINUOUS"
    u = build_usage([KEY], daily, [], [], [], [30, 90, 180], NOW, key_created={KEY: ts(days_ago(19))})[KEY]
    assert u["periodicity"]["pattern"] == "CONTINUOUS"
