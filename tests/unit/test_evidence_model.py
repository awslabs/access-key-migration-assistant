# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
from analysis.evidence_model import classify
from akm_common.labels import (ACTIVE_DEPENDENCY_OBSERVED, LIKELY_DEPENDENCY, LOW_OBSERVED_ACTIVITY,
                                    INSUFFICIENT_TELEMETRY, BANNED_PHRASES)
from fixtures import profile, usage, coverage

ECS_PRIMARY = {"primary": {"workload_class": "ECS_FARGATE", "confidence": "HIGH", "resource_arn": "arn:ecs:svc"},
               "owner": {"value": "payments"}}


def _no_banned(rec):
    text = " ".join(rec["reasons"] + rec["caveats"] + rec["next_steps"] + [rec["label_text"]]).lower()
    assert not any(p in text for p in BANNED_PHRASES)


def test_active_ecs_key_recommends_task_role():
    r = classify(profile(), usage(), coverage(), ECS_PRIMARY)
    assert r["label"] == ACTIVE_DEPENDENCY_OBSERVED and r["recommended_path"] == "ROLE_MIGRATION"
    assert r["target_pattern"] == "ECS_TASK_ROLE" and r["automation_supported"]
    _no_banned(r)


def test_old_use_in_window_is_likely_dependency():
    p = profile(last_used={"date": "2026-09-01T00:00:00Z", "days_since": 77, "service": "s3", "region": "us-east-1"})
    r = classify(p, usage(events_30=0, events_180=12, active_days=3), coverage())
    assert r["label"] == LIKELY_DEPENDENCY and r["recommended_path"] == "INVESTIGATE_DEPENDENCY"


def test_never_used_with_good_coverage_is_low_but_hedged():
    p = profile(last_used={"date": None, "days_since": None}, never_used=True)
    r = classify(p, usage(events_30=0, events_180=0, callers=[], active_days=0), coverage())
    assert r["label"] == LOW_OBSERVED_ACTIVITY and r["recommended_path"] == "RETIREMENT_CANDIDATE_AFTER_REVIEW"
    assert any("not proof" in c for c in r["caveats"])
    _no_banned(r)


def test_bad_coverage_is_insufficient_telemetry():
    p = profile(last_used={"date": "2025-06-01T00:00:00Z", "days_since": 534})
    cov = coverage(sufficient=False, covered_days=10, gaps=[{"code": "TRAIL_NOT_IN_QUERY_BUCKET", "severity": "CRITICAL", "message": "x"}])
    r = classify(p, usage(events_30=0, events_180=0, callers=[], active_days=0), cov)
    assert r["label"] == INSUFFICIENT_TELEMETRY and r["evidence_completeness"] < 50


def test_iam_recent_use_without_cloudtrail_is_active_with_gap_caveat():
    r = classify(profile(), usage(events_30=0, events_180=0, callers=[], active_days=0), coverage())
    assert r["label"] == ACTIVE_DEPENDENCY_OBSERVED
    assert any("did not capture" in c for c in r["caveats"])


def test_quarantine_and_root_override():
    assert classify(profile(flags={"quarantined": True}), usage(), coverage(), ECS_PRIMARY)["recommended_path"] == "INCIDENT_RESPONSE"
    assert classify(profile(flags={"is_root": True}), usage(), coverage())["recommended_path"] == "ROOT_KEY_REVIEW"


def test_external_workload_routes_to_rotation():
    corr = {"primary": {"workload_class": "EXTERNAL", "confidence": "LOW"}}
    assert classify(profile(), usage(), coverage(), corr)["recommended_path"] == "MANAGED_ROTATION"


def test_last_used_later_than_cloudtrail_is_a_key_gap():
    # The sandbox case: IAM last used 10 Nov (aws-mcp), newest matching CloudTrail event 29 Oct.
    p = profile(last_used={"date": "2026-11-10T11:44:00Z", "days_since": 7, "service": "aws-mcp", "region": "us-east-1"})
    u = usage(events_30=6, events_180=31, active_days=8, last_seen="2026-10-29T09:59:14Z")
    r = classify(p, u, coverage(), {"primary": {"workload_class": "EXTERNAL", "confidence": "HIGH"}})
    base = classify(profile(), usage(), coverage(), {"primary": {"workload_class": "EXTERNAL", "confidence": "HIGH"}})
    assert r["label"] == ACTIVE_DEPENDENCY_OBSERVED
    assert [g["code"] for g in r["key_gaps"]] == ["LAST_USED_NOT_IN_CLOUDTRAIL"]
    assert any("later than the newest matching CloudTrail" in c for c in r["caveats"])
    assert r["evidence_completeness"] == base["evidence_completeness"] - 15
    _no_banned(r)


def test_last_used_within_tolerance_is_not_a_gap():
    p = profile(last_used={"date": "2026-11-16T20:00:00Z", "days_since": 1, "service": "s3", "region": "us-east-1"})
    r = classify(p, usage(last_seen="2026-11-16T09:00:00Z"), coverage(), ECS_PRIMARY)
    assert r["key_gaps"] == [] and not any("later than" in c for c in r["caveats"])


def test_no_cloudtrail_events_but_recent_iam_use_is_a_key_gap():
    r = classify(profile(), usage(events_30=0, events_180=0, callers=[], active_days=0), coverage())
    assert r["key_gaps"] and any("did not capture" in c for c in r["caveats"])


def test_unused_new_key_says_since_creation_not_the_whole_log_window():
    p = profile(age_days=0, last_used={"date": None, "days_since": None}, never_used=True)
    r = classify(p, usage(events_30=0, events_180=0, callers=[], active_days=0), coverage())
    assert r["label"] == LOW_OBSERVED_ACTIVITY
    assert any("since the key was created 0 day(s) ago" in c for c in r["caveats"])
    assert not any("200 days of logs" in c for c in r["caveats"])
    _no_banned(r)
