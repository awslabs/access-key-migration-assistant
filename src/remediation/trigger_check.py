# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Who started a rotation run: confirmed from CloudTrail, not from the run's input (threat model T7).

A rotation run's input says how it started ("schedule" from the rotation schedule, "manual" from the dashboard), but
the input is whatever the caller of states:StartExecution passed. A scheduled run may skip its approval (gates.
rotation_run_needs_approval), so before it does, the rotation steps look up this execution's StartExecution call in
the Access Key Migration Assistant account's CloudTrail event history and check which role made it. Only the rotation schedule's role
counts. Anything else - another principal, no event found in time, an error - leaves the approval on.

CloudTrail event history records management events such as StartExecution in every account, with or without a
trail, usually within a few minutes; the workflow waits and retries while it catches up.
"""
import json
from datetime import timedelta

EVENT_SOURCE = "states.amazonaws.com"
EVENT_NAME = "StartExecution"


def principal_arn(record):
    """The IAM role (for an assumed role: the role, not the session) or user that made the call."""
    ui = (record or {}).get("userIdentity") or {}
    issuer = ((ui.get("sessionContext") or {}).get("sessionIssuer") or {}).get("arn")
    return issuer or ui.get("arn") or ""


def find_start(records, execution_arn):
    """The StartExecution record that created `execution_arn`, or None."""
    if not execution_arn:
        return None
    for r in records or []:
        if (r.get("eventSource") == EVENT_SOURCE and r.get("eventName") == EVENT_NAME
                and not r.get("errorCode") and (r.get("responseElements") or {}).get("executionArn") == execution_arn):
            return r
    return None


def classify_start(record, scheduler_role_arn):
    """("SCHEDULER" | "OTHER" | "NOT_FOUND", principal ARN or None)."""
    if record is None:
        return "NOT_FOUND", None
    who = principal_arn(record)
    if scheduler_role_arn and who == scheduler_role_arn:
        return "SCHEDULER", who
    return "OTHER", who or None


def lookup_start_records(ct, started_at, now, max_pages=5):
    """StartExecution records from a few minutes before the run started until now (Access Key Migration Assistant account, one Region)."""
    params = {"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": EVENT_NAME}],
              "StartTime": started_at - timedelta(minutes=10), "EndTime": now + timedelta(minutes=1), "MaxResults": 50}
    records = []
    for _ in range(max_pages):
        resp = ct.lookup_events(**params)
        for e in resp.get("Events") or []:
            try:
                records.append(json.loads(e.get("CloudTrailEvent") or "{}"))
            except (TypeError, ValueError):
                continue
        token = resp.get("NextToken")
        if not token:
            break
        params["NextToken"] = token
    return records
