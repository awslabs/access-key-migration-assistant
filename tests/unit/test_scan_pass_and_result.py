# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""One query pass per account, a time budget, and a scan result that says when an account failed."""
import json
from pathlib import Path

import pytest

from analysis import athena as ath
from analysis import usage
from analysis.queries import MAX_KEYS_PER_QUERY, PER_KEY_QUERIES, daily_activity, session_downstream
from api import handler
from collectors import accounts
from collectors.inventory_model import ANALYSIS_FIELDS, carry_forward_analysis
from collectors.scan_model import FAILED, OK, PARTIAL, reason_for, scan_result
from akm_common.validate import ValidationError
from fixtures import ACCOUNT, KEY, NOW

ROOT = Path(__file__).resolve().parents[2]


def keys(n):
    return [f"AKIA{i:016d}" for i in range(1, n + 1)]


class _S:
    cloudtrail_table, windows, table_name = "cloudtrail_logs", [30, 90, 180], "t"
    athena_workgroup, athena_database, athena_price_per_tb = "wg", "db", 5.0
    athena_bytes_scanned_cutoff = 5 * 2**30


# ---------------------------------------------------------------- one pass

def test_the_number_of_scans_does_not_grow_with_the_key_count():
    # 5 queries per 5,000 keys, not per 100 (205 keys would be 15 full trail scans).
    assert len(usage.per_key_queries(_S, ACCOUNT, keys(27), NOW)) == len(PER_KEY_QUERIES) == 5
    assert len(usage.per_key_queries(_S, ACCOUNT, keys(205), NOW)) == 5
    assert len(usage.per_key_queries(_S, ACCOUNT, keys(MAX_KEYS_PER_QUERY), NOW)) == 5
    assert len(usage.per_key_queries(_S, ACCOUNT, keys(MAX_KEYS_PER_QUERY + 1), NOW)) == 10


def test_a_full_query_fits_the_athena_limit_and_keys_stay_validated():
    q = daily_activity("cloudtrail_logs", ACCOUNT, keys(MAX_KEYS_PER_QUERY), NOW, [30, 90, 180])
    assert len(q.sql) < 262144 and q.params == ["'111122223333'", "'2026/05/22'"]
    assert q.sql.count("'AKIA") == MAX_KEYS_PER_QUERY
    with pytest.raises(ValueError):
        daily_activity("cloudtrail_logs", ACCOUNT, keys(MAX_KEYS_PER_QUERY + 1), NOW, [30])
    with pytest.raises(ValidationError):
        daily_activity("cloudtrail_logs", ACCOUNT, [KEY, "AKIA') OR 1=1 --"], NOW, [30])
    d = session_downstream("cloudtrail_logs", [ACCOUNT], ["ASIA0000000000000001"], NOW, 180)
    assert "IN ('ASIA0000000000000001')" in d.sql and len(d.params) == 2


class FakeAthena:
    """Each query id goes through the given states, one per poll."""

    def __init__(self, plan, scanned=10):
        self.plan, self.scanned, self.calls, self.stopped, self.n = plan, scanned, [], [], 0

    def start_query_execution(self, **kw):
        self.n += 1
        qid = f"q{self.n}"
        self.calls.append(("start", qid))
        return {"QueryExecutionId": qid}

    def get_query_execution(self, QueryExecutionId):
        self.calls.append(("get", QueryExecutionId))
        states = self.plan.get(QueryExecutionId, ["SUCCEEDED"])
        state = states.pop(0) if len(states) > 1 else states[0]
        return {"QueryExecution": {"Status": {"State": state, "StateChangeReason": f"{state} reason"},
                                   "Statistics": {"DataScannedInBytes": self.scanned}}}

    def stop_query_execution(self, QueryExecutionId):
        self.stopped.append(QueryExecutionId)

    def get_query_results(self, **kw):
        return {"ResultSet": {"Rows": [{"Data": [{"VarCharValue": "key_id"}]},
                                       {"Data": [{"VarCharValue": KEY}]}]}}


def _queries(n):
    return usage.per_key_queries(_S, ACCOUNT, keys(3), NOW)[:n]


def test_queries_run_paced_and_results_keep_their_order():
    # At most ath.MAX_CONCURRENT at once: S3 throttled five at once.
    a = FakeAthena({"q1": ["RUNNING", "SUCCEEDED"], "q2": ["RUNNING", "RUNNING", "SUCCEEDED"]})
    stats = ath.QueryStats()
    out = ath.run_all(a, _queries(5), _S, stats, time_left=lambda: 800, stagger_s=0, sleep=lambda s: None)
    first_poll = next(i for i, c in enumerate(a.calls) if c[0] == "get")
    assert sum(1 for c in a.calls[:first_poll] if c[0] == "start") == ath.MAX_CONCURRENT
    assert [q.name for q, _ in out] == ["daily", "breakdown", "callers", "how", "sts"]
    assert stats.queries == 5 and stats.bytes_scanned == 50


def test_a_cancelled_query_stops_the_others_and_is_still_counted():
    a = FakeAthena({"q1": ["CANCELLED"], "q2": ["RUNNING"], "q3": ["RUNNING"]})
    stats = ath.QueryStats()
    with pytest.raises(ath.QueryFailed, match="CANCELLED"):
        ath.wait_all(a, ["q1", "q2", "q3"], stats, sleep=lambda s: None)
    assert set(a.stopped) == {"q2", "q3"} and stats.bytes_scanned == 10


def test_the_time_budget_stops_queries_before_the_lambda_limit():
    a = FakeAthena({"q1": ["RUNNING"], "q2": ["RUNNING"]})
    with pytest.raises(ath.BudgetExceeded, match="2 of 2 queries still running"):
        ath.wait_all(a, ["q1", "q2"], ath.QueryStats(), time_left=lambda: 30, sleep=lambda s: None)
    assert a.stopped == ["q1", "q2"]


def _usage_env(monkeypatch, athena):
    puts = []
    monkeypatch.setattr(usage.store, "list_profiles", lambda t, a: [{"key_id": k, "account_id": ACCOUNT} for k in keys(205)])
    monkeypatch.setattr(usage.store, "put", lambda t, pk, sk, item: puts.append((pk, sk, item)))
    # The account's coverage record (read to mark session links from unverified logs): validation on.
    monkeypatch.setattr(usage.store, "get", lambda t, pk, sk: {"log_file_validation_enabled": True} if sk == "COVERAGE" else None)
    monkeypatch.setattr(usage, "scope_accounts", lambda s: [ACCOUNT])
    monkeypatch.setattr(usage, "ensure_table", lambda *a: None)
    # The models are tested elsewhere; here only the query plan and the run record matter.
    monkeypatch.setattr(usage, "select_sessions", lambda rows: ([], False))
    monkeypatch.setattr(usage, "downstream_targets", lambda *a: {})
    monkeypatch.setattr(usage, "build_usage", lambda key_ids, *a, **k: {x: {} for x in key_ids})
    monkeypatch.setattr(usage, "build_sts_evidence", lambda *a: {})
    return puts


def test_a_205_key_account_runs_five_queries_and_records_its_cost(monkeypatch):
    a = FakeAthena({})
    puts = _usage_env(monkeypatch, a)
    monkeypatch.setattr(ath, "STAGGER_S", 0)
    r = usage.analyze_account(ACCOUNT, _S, now=NOW, time_left=lambda: 800, athena=a)
    assert r["status"] == "OK" and r["keys"] == 205
    assert sum(1 for c in a.calls if c[0] == "start") == 5
    run = [i for pk, sk, i in puts if sk.startswith("RUN#")][0]
    assert run["status"] == "OK" and run["keys_analysed"] == 205 and run["bytes_scanned"] == 50


def test_a_failed_run_still_records_its_cost_and_why(monkeypatch):
    a = FakeAthena({"q1": ["FAILED"]})
    puts = _usage_env(monkeypatch, a)
    with pytest.raises(ath.QueryFailed):
        usage.analyze_account(ACCOUNT, _S, now=NOW, time_left=lambda: 800, athena=a)
    run = [i for pk, sk, i in puts if sk.startswith("RUN#")][0]
    assert run["status"] == "FAILED" and run["error"]["code"] == "QueryFailed" and run["bytes_scanned"] >= 10
    assert not [1 for pk, sk, i in puts if sk == "USAGE"], "no partial usage is written"


def test_running_out_of_time_is_a_clean_error(monkeypatch):
    a = FakeAthena({f"q{i}": ["RUNNING"] for i in range(1, 6)})
    puts = _usage_env(monkeypatch, a)
    monkeypatch.setattr(ath.time, "sleep", lambda s: None)
    monkeypatch.setattr(ath, "STAGGER_S", 0)
    with pytest.raises(ath.BudgetExceeded, match="205 of 205 keys not analysed"):
        usage.analyze_account(ACCOUNT, _S, now=NOW, time_left=lambda: 20, athena=a)
    run = [i for pk, sk, i in puts if sk.startswith("RUN#")][0]
    # Only the running queries (at most MAX_CONCURRENT) need stopping; the rest never started
    assert run["error"]["code"] == "UsageTimeBudget" and len(a.stopped) == ath.MAX_CONCURRENT


# ---------------------------------------------------------------- previous analysis kept

def test_inventory_keeps_the_last_analysis_until_correlation_replaces_it():
    old = [{"key_id": KEY, "label": "ACTIVE_DEPENDENCY", "recommended_path": "ROLE_MIGRATION", "evidence_completeness": 90,
            "workload_class": "LAMBDA", "owner": "team-a", "analysed_at": "2026-11-19T16:58:00Z"}]
    new = [{"key_id": KEY, "status": "Active"}, {"key_id": "AKIA0000000000000009", "status": "Active"}]
    carry_forward_analysis(new, old)
    assert {f: new[0][f] for f in ANALYSIS_FIELDS} == {f: old[0][f] for f in ANALYSIS_FIELDS}
    assert "label" not in new[1], "a new key is still Not analysed"
    fresh = [{"key_id": KEY, "label": "LOW_OBSERVED_ACTIVITY"}]
    assert carry_forward_analysis(fresh, old)[0]["label"] == "LOW_OBSERVED_ACTIVITY"


# ---------------------------------------------------------------- scan result

def _ok(acct="111122223333"):
    return {"account_id": acct, "inventory": {"result": {"key_count": 5}}, "usage": {"result": {"status": "OK"}}}


def _failed(step, error, cause, acct="444455556666"):
    return {"account_id": acct, "failed": True, "step": step, "error": {"Error": error, "Cause": cause},
            "inventory": {"result": {"key_count": 205}}}


def test_reasons_are_plain_and_have_no_stack_trace():
    cut = json.dumps({"errorMessage": "CANCELLED: Bytes scanned limit was exceeded", "errorType": "QueryFailed",
                      "stackTrace": ['  File "/var/task/analysis/usage.py", line 81']})
    r = reason_for("usage", "QueryFailed", cut, 5 * 2**30)
    assert "athenaBytesScannedCutoff = 5 GiB" in r and "usage.py" not in r
    t = reason_for("usage", "Sandbox.Timedout", json.dumps({"errorMessage": "Task timed out after 900.00 seconds"}))
    assert "ran out of time (15-minute Lambda limit)" in t
    assert "stopped before the 15-minute Lambda limit" in reason_for("usage", "BudgetExceeded", "{}")
    assert "access denied" in reason_for("inventory", "ClientError", "AccessDenied when calling ListUsers")
    assert reason_for("coverage", "KeyError", json.dumps({"errorMessage": "'Trails'"})) == \
        "The coverage step failed (KeyError): 'Trails'"


def test_scan_status_is_ok_partial_or_failed():
    assert scan_result("r", [_ok()])["status"] == OK
    one = scan_result("r", [_ok(), _failed("usage", "Sandbox.Timedout", "{}")])
    assert one["status"] == PARTIAL and one["failed_accounts"] == 1 and one["keys_not_analysed"] == 205
    acct = [a for a in one["accounts"] if a["status"] != OK][0]
    assert acct["step"] == "usage" and acct["previous_analysis_kept"] and "444455556666" in one["summary"]
    all_failed = scan_result("r", [_failed("inventory", "ClientError", "AccessDenied")])
    assert all_failed["status"] == FAILED and all_failed["keys_not_analysed"] == 0


def test_finish_records_the_result(monkeypatch):
    puts = []
    monkeypatch.setattr(accounts.store, "put", lambda t, pk, sk, item: puts.append((pk, sk, item)))
    r = accounts.finish({"mode": "finish", "run_id": "2026-11-19T17:13:13Z", "execution_id": "arn:exec:1",
                         "started_at": "2026-11-19T17:13:13.014Z",
                         "results": [_failed("usage", "QueryFailed", "CANCELLED: Bytes scanned limit was exceeded")]},
                        _S)
    assert r["status"] == FAILED
    assert [(pk, sk) for pk, sk, _ in puts] == [("SCAN", "RUN#2026-11-19T17:13:13Z"), ("SCAN", "LATEST")]
    assert puts[1][2]["execution_id"] == "arn:exec:1" and "5 GiB" in puts[1][2]["accounts"][0]["reason"]


def test_the_state_machine_records_the_scan_and_fails_when_an_account_failed():
    asl = json.loads((ROOT / "infra/statemachines/collection.asl.json").read_text())
    proc = asl["States"]["PerAccount"]["ItemProcessor"]["States"]
    for st, step in (("Inventory", "inventory"), ("Coverage", "coverage"), ("Usage", "usage"), ("Correlate", "correlate")):
        target = proc[st]["Catch"][0]["Next"]
        assert proc[target]["Parameters"]["step"] == step and proc[target]["Parameters"]["failed"] is True
        assert ("inventory.$" in proc[target]["Parameters"]) == (st != "Inventory")
    assert asl["States"]["PerAccount"]["Next"] == "RecordScan"
    rec = asl["States"]["RecordScan"]["Parameters"]["Payload"]
    assert rec["mode"] == "finish" and rec["execution_id.$"] == "$$.Execution.Id" and rec["results.$"] == "$.results"
    check = asl["States"]["CheckScan"]
    assert check["Choices"] == [{"Variable": "$.scan.status", "StringEquals": "OK", "Next": "Done"}]
    assert asl["States"][check["Default"]]["Type"] == "Fail"
    assert asl["States"][asl["States"]["RecordScan"]["Catch"][0]["Next"]]["Type"] == "Fail"


class _Sfn:
    def __init__(self, ex):
        self.ex = ex

    def list_executions(self, **kw):
        return {"executions": self.ex}


def test_scan_status_returns_the_recorded_result(monkeypatch):
    from datetime import datetime, timezone
    t0 = datetime(2026, 11, 19, 17, 13, tzinfo=timezone.utc)
    rec = {"PK": "SCAN", "SK": "LATEST", "execution_id": "arn:exec:2", "status": PARTIAL, "summary": "x", "accounts": []}

    class S:
        collection_state_machine_arn, table_name = "arn:sm", "t"

    monkeypatch.setattr(handler.store, "get", lambda t, pk, sk: rec if (pk, sk) == ("SCAN", "LATEST") else None)
    monkeypatch.setattr(handler, "aws", lambda n: _Sfn([{"executionArn": "arn:exec:2", "status": "FAILED",
                                                          "startDate": t0, "stopDate": t0}]))
    r = handler.scan_status(None, S)
    assert r["result"]["status"] == PARTIAL and "PK" not in r["result"]
    # A run that never recorded a result (e.g. the record step failed) is reported as FAILED.
    monkeypatch.setattr(handler, "aws", lambda n: _Sfn([{"executionArn": "arn:exec:3", "status": "TIMED_OUT",
                                                          "startDate": t0, "stopDate": t0}]))
    r = handler.scan_status(None, S)
    assert r["result"]["status"] == FAILED and "ended timed out" in r["result"]["summary"]
    # While a scan runs nothing is read from the table.
    monkeypatch.setattr(handler.store, "get", lambda *a: (_ for _ in ()).throw(AssertionError("read")))
    monkeypatch.setattr(handler, "aws", lambda n: _Sfn([{"executionArn": "arn:exec:4", "status": "RUNNING", "startDate": t0}]))
    assert handler.scan_status(None, S)["running"] and "result" not in handler.scan_status(None, S)
