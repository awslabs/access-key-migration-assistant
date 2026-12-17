# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
from analysis.queries import daily_activity, service_breakdown, sts_sessions, session_downstream, key_activity_since, lit
from analysis.ddl import create_table_ddl
from akm_common.validate import ValidationError
from fixtures import NOW, KEY, KEY2, ACCOUNT


def test_params_are_quoted_and_partition_pruned():
    q = daily_activity("cloudtrail_logs", ACCOUNT, [KEY, KEY2], NOW, [30, 90, 180])
    assert q.params == ["'111122223333'", "'2026/05/22'"]
    # Validated key IDs are inlined so one query can hold every key of an account.
    assert f"useridentity.accesskeyid IN ('{KEY}', '{KEY2}')" in q.sql
    assert '"account" = ? AND "timestamp" >= ?' in q.sql and q.sql.count("?") == 2


def test_window_columns():
    q = service_breakdown("cloudtrail_logs", ACCOUNT, [KEY], NOW, [90, 30])
    assert "AS c_30" in q.sql and "AS c_90" in q.sql and "2026-10-19T00:00:00Z" in q.sql


def test_sts_query_extracts_session_key():
    q = sts_sessions("cloudtrail_logs", ACCOUNT, [KEY], NOW, [30])
    assert "$.credentials.accessKeyId" in q.sql and "'AssumeRole', 'GetSessionToken', 'GetFederationToken'" in q.sql


def test_rejects_injection():
    for bad in (lambda: daily_activity("t; DROP", ACCOUNT, [KEY], NOW, [30]),
                lambda: daily_activity("t", "12345", [KEY], NOW, [30]),
                lambda: daily_activity("t", ACCOUNT, ["AKIA' OR 1=1 --"], NOW, [30]),
                lambda: session_downstream("t", [ACCOUNT], ["not-a-key"], NOW, 90)):
        try:
            bad()
            assert False, "expected ValidationError"
        except ValidationError:
            pass
    assert lit("o'neil") == "'o''neil'"


def test_session_downstream_validates_the_inlined_start_time(monkeypatch):
    import analysis.queries as Q
    q = session_downstream("cloudtrail_logs", [ACCOUNT], [KEY], NOW, 90)
    assert "eventtime >= '2026-" in q.sql and q.params[-1].startswith("'2026/")
    # The start time is inlined into the SQL, so it must pass the same check as in the other query builders.
    monkeypatch.setattr(Q, "iso", lambda dt: "2026-01-01' OR '1'='1")
    try:
        session_downstream("cloudtrail_logs", [ACCOUNT], [KEY], NOW, 90)
        assert False, "expected ValidationError"
    except ValidationError:
        pass


def test_activity_since_and_ddl():
    q = key_activity_since("cloudtrail_logs", ACCOUNT, KEY, "2026-11-17T10:00:00Z")
    assert q.params[1] == "'2026/11/17'"
    ddl = create_table_ddl("cloudtrail_logs", "bucket", "", "o-abc123", [ACCOUNT], ["us-east-1"])
    assert "s3://bucket/AWSLogs/o-abc123/${account}/CloudTrail/${region}/${timestamp}" in ddl
    assert "'projection.account.values'='111122223333'" in ddl


def test_existing_table_is_moved_to_the_current_bucket():
    from analysis.ddl import update_projection_ddl, set_location_ddl
    assert set_location_ddl("cloudtrail_logs", "new-bucket", "logs/", "") == \
        "ALTER TABLE cloudtrail_logs SET LOCATION 's3://new-bucket/logs/AWSLogs/'"
    u = update_projection_ddl("cloudtrail_logs", [ACCOUNT], ["us-east-1"], "new-bucket", "", "o-abc1234567")
    assert "'storage.location.template'='s3://new-bucket/AWSLogs/o-abc1234567/${account}/CloudTrail/${region}/${timestamp}'" in u
    assert "'projection.account.values'='111122223333'" in u
    for bad in (("b' OR 1=1", "", ""), ("bucket", "x'y", ""), ("bucket", "", "o-x';")):
        try:
            set_location_ddl("cloudtrail_logs", *bad)
        except Exception as e:
            assert "invalid CloudTrail" in str(e)
        else:
            raise AssertionError(f"accepted {bad}")
