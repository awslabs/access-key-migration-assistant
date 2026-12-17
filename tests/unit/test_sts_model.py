# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
from analysis.sts_model import select_sessions, downstream_targets, build_sts_evidence, LINK_PROVEN, LINK_NONE, LINK_OUT_OF_SCOPE
from fixtures import KEY, ACCOUNT

ROLE_IN = f"arn:aws:iam::{ACCOUNT}:role/reports"
ROLE_OUT = "arn:aws:iam::999988887777:role/vendor"


def test_chain_is_proven_only_by_session_key():
    sessions = [
        {"key_id": KEY, "issuing_api": "AssumeRole", "role_arn": ROLE_IN, "session_key_id": "ASIAAAAAAAAAAAAAAAA1", "eventtime": "2026-11-16T10:00:00Z"},
        {"key_id": KEY, "issuing_api": "AssumeRole", "role_arn": ROLE_IN, "session_key_id": "ASIAAAAAAAAAAAAAAAA2", "eventtime": "2026-11-15T10:00:00Z"},
        {"key_id": KEY, "issuing_api": "AssumeRole", "role_arn": ROLE_OUT, "session_key_id": "ASIAAAAAAAAAAAAAAAA3", "eventtime": "2026-11-14T10:00:00Z"},
        {"key_id": KEY, "issuing_api": "GetSessionToken", "role_arn": None, "session_key_id": "ASIAAAAAAAAAAAAAAAA4", "eventtime": "2026-11-13T10:00:00Z"},
    ]
    selected, truncated = select_sessions(sessions)
    targets = downstream_targets(selected, ACCOUNT, [ACCOUNT])
    assert sorted(targets[ACCOUNT]) == ["ASIAAAAAAAAAAAAAAAA1", "ASIAAAAAAAAAAAAAAAA2", "ASIAAAAAAAAAAAAAAAA4"]
    downstream = [{"session_key_id": "ASIAAAAAAAAAAAAAAAA1", "eventsource": "s3.amazonaws.com", "eventname": "ListBucket", "event_account": ACCOUNT, "events": "12"}]
    ev = build_sts_evidence(selected, downstream, ACCOUNT, [ACCOUNT], truncated)[KEY]
    by = {(c["issuing_api"], c["role_arn"]): c for c in ev["chains"]}
    assert by[("AssumeRole", ROLE_IN)]["link"] == LINK_PROVEN and by[("AssumeRole", ROLE_IN)]["sessions_issued"] == 2
    assert by[("AssumeRole", ROLE_IN)]["downstream"][0]["events"] == 12
    assert by[("AssumeRole", ROLE_OUT)]["link"] == LINK_OUT_OF_SCOPE
    assert by[("GetSessionToken", None)]["link"] == LINK_NONE


def test_truncation():
    rows = [{"key_id": KEY, "issuing_api": "AssumeRole", "role_arn": ROLE_IN, "session_key_id": f"ASIA{i:016d}", "eventtime": "t"} for i in range(5)]
    selected, truncated = select_sessions(rows, per_key_limit=3)
    assert len(selected[KEY]) == 3 and KEY in truncated
