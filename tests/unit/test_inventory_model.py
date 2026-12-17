# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
from collectors.inventory_model import (
    parse_credential_report, match_report_slot, build_key_profile, root_key_profiles, is_quarantined,
    summarize_unused_finding,
)
from fixtures import NOW, KEY, ACCOUNT

REPORT = (
    "user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,"
    "mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,"
    "access_key_1_last_used_service,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,"
    "access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,cert_1_last_rotated,cert_2_active,cert_2_last_rotated\n"
    "<root_account>,arn:aws:iam::111122223333:root,2019-01-01T00:00:00+00:00,not_supported,N/A,not_supported,not_supported,"
    "true,true,2020-01-01T00:00:00+00:00,2026-11-01T00:00:00+00:00,us-east-1,s3,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A\n"
    "payment-service-user,arn:aws:iam::111122223333:user/payment-service-user,2025-01-01T00:00:00+00:00,false,N/A,N/A,N/A,"
    "false,true,2025-09-23T10:00:00+00:00,2026-11-16T09:00:00+00:00,us-east-1,s3,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A\n"
)


def test_parse_and_match_slot():
    rows = parse_credential_report(REPORT)
    assert set(rows) == {"<root_account>", "payment-service-user"}
    assert match_report_slot(rows["payment-service-user"], "2025-09-23T10:00:01Z") == 1
    assert match_report_slot(rows["payment-service-user"], "2024-01-01T00:00:00Z") is None


def test_build_profile():
    rows = parse_credential_report(REPORT)
    user = {"UserName": "payment-service-user", "Arn": "arn:aws:iam::111122223333:user/payment-service-user",
            "Tags": [{"Key": "Owner", "Value": "payments-team"}, {"Key": "Application", "Value": "payments"}]}
    key = {"AccessKeyId": KEY, "Status": "Active", "CreateDate": "2025-09-23T10:00:00Z"}
    last = {"LastUsedDate": "2026-11-16T09:00:00Z", "ServiceName": "s3", "Region": "us-east-1"}
    aa = {"available": True, "analyzer_arn": "arn:aa", "findings": {}}
    p = build_key_profile(ACCOUNT, user, key, last, rows["payment-service-user"], aa,
                          ["arn:aws:iam::aws:policy/AWSCompromisedKeyQuarantineV3"], [], [], NOW)
    assert p["age_days"] == 420
    assert p["key_id_masked"] == "AKIA...T001"
    assert p["last_used"]["days_since"] == 1 and not p["never_used"]
    assert p["credential_report"]["slot"] == 1
    assert p["owner_hint"]["value"] == "payments-team" and p["owner_hint"]["confidence"] == "MEDIUM"
    assert p["flags"]["quarantined"] is True


def test_never_used_key():
    p = build_key_profile(ACCOUNT, {"UserName": "u", "Arn": "a"}, {"AccessKeyId": KEY, "Status": "Active", "CreateDate": "2025-01-01T00:00:00Z"},
                          {"ServiceName": "N/A", "Region": "N/A"}, None, None, [], [], [], NOW)
    assert p["never_used"] is True and p["last_used"]["service"] is None


def test_root_keys_are_flagged():
    rows = parse_credential_report(REPORT)
    roots = root_key_profiles(ACCOUNT, rows["<root_account>"], NOW)
    assert len(roots) == 1 and roots[0]["flags"]["is_root"] is True


def test_quarantine_and_unused_finding():
    assert not is_quarantined(["arn:aws:iam::aws:policy/ReadOnlyAccess"])
    out = summarize_unused_finding({"id": "f1", "status": "ACTIVE", "findingDetails": [
        {"unusedIamUserAccessKeyDetails": {"accessKeyId": KEY, "lastAccessed": "2026-01-01T00:00:00Z"}}]}, "arn:aa")
    assert out[KEY]["finding_id"] == "f1"


def test_mark_missing_records_when_a_key_disappeared_once():
    from collectors.inventory_model import mark_missing
    from fixtures import KEY2
    prev = [{"PK": "KEY#a", "SK": "PROFILE", "key_id": KEY, "status": "Active", "present": True, "label": "X"},
            {"key_id": KEY2, "status": "Active"},
            {"key_id": "AKIAGONEALREADYZZZZZ", "status": "NotFound", "present": False, "removed_at": "2026-11-01T00:00:00Z"}]
    out = mark_missing(prev, {KEY}, NOW)
    assert [p["key_id"] for p in out] == [KEY2]
    p = out[0]
    assert p["present"] is False and p["status"] == "NotFound" and p["status_before_removal"] == "Active"
    assert p["removed_at"] == "2026-11-17T12:00:00Z" and "PK" not in p
    # A key already marked missing keeps its first removed_at: it is not returned again.
    assert mark_missing(prev, set(), NOW)[-1]["key_id"] == KEY2
