# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Shared builders for unit tests (no AWS calls)."""
from datetime import datetime, timezone, timedelta

NOW = datetime(2026, 11, 17, 12, 0, 0, tzinfo=timezone.utc)
KEY = "AKIA4KSDEMOPAYMNT001"
KEY2 = "AKIA4KSDEMOREPORT002"
ACCOUNT = "111122223333"


def days_ago(n):
    return NOW - timedelta(days=n)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def profile(key=KEY, **over):
    p = {
        "key_id": key, "account_id": ACCOUNT, "user_name": "payment-service-user",
        "user_arn": f"arn:aws:iam::{ACCOUNT}:user/payment-service-user", "user_id": "AIDAEXAMPLEUSER000001", "status": "Active",
        "age_days": 420, "last_used": {"date": iso(days_ago(1)), "service": "s3", "region": "us-east-1", "days_since": 1},
        "never_used": False, "flags": {"is_root": False, "quarantined": False}, "sibling_key_ids": [],
        "access_analyzer": {"available": True}, "owner_hint": {"value": None, "source": None, "confidence": "UNKNOWN"},
        "application_hint": {"value": "payments", "source": "tag", "confidence": "LOW"},
        "policies": {"attached": [], "inline": ["s3-access"], "groups": []},
    }
    p.update(over)
    return p


def coverage(**over):
    c = {"sufficient": True, "covered_days": 200, "gaps": [], "windows_supported": {"30": True, "90": True, "180": True},
         "management_events": "ALL", "data_events": ["AWS::S3::Object"], "earliest_log_date": iso(days_ago(200))}
    c.update(over)
    return c


def usage(events_30=1450, events_180=4000, callers=None, active_days=30, last_seen=None):
    callers = callers if callers is not None else [{
        "source_ip": "10.0.1.15", "user_agent": "Boto3/1.34.0 md/Botocore#1.34.0 ua/2.0 os/linux lang/python#3.12 exec-env/AWS_ECS_FARGATE",
        "count": events_180, "ua": {"tool": "boto3", "exec_env": "AWS_ECS_FARGATE", "workload_class": "ECS_FARGATE", "kind": "SDK_OR_CLI"}}]
    return {
        "max_window": 180,
        "windows": {
            "30": {"event_count": events_30, "active_days": min(active_days, 30), "last_seen": last_seen or iso(days_ago(1)), "callers": callers, "regions": [{"region": "us-east-1", "count": events_30}]},
            "90": {"event_count": events_180, "active_days": active_days, "callers": callers, "regions": [{"region": "us-east-1", "count": events_180}]},
            "180": {"event_count": events_180, "active_days": active_days, "callers": callers, "actions": [
                {"service": "s3.amazonaws.com", "action": "GetObject", "count": 10},
                {"service": "s3.amazonaws.com", "action": "PutObject", "count": 5},
                {"service": "sts.amazonaws.com", "action": "GetCallerIdentity", "count": 1}],
                "regions": [{"region": "us-east-1", "count": events_180}]},
        },
        "periodicity": {"pattern": "CONTINUOUS", "advice": []},
        "computed_at": iso(NOW),
    }
