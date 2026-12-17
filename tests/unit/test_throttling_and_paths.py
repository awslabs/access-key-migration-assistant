# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Found in a sandbox retest.

* Two scans in a row failed with HIVE_S3_THROTTLING (S3 503 "Please reduce your request rate"): all five trail
  queries started in the same second, one was throttled, and Access Key Migration Assistant cancelled the other four.
* The explainer rejected answers that wrote evidence paths as `callers[0].exec_env` (it only accepted
  `callers.0.exec_env`) and rejected "3.12" although the evidence says python3.12.
* The deterministic summary named the same signal twice and said "1 active days".
"""
import pytest

from analysis import athena as ath
from analysis import evidence_model, usage
from collectors.scan_model import reason_for, short
from explainer import grounding
from fixtures import ACCOUNT, NOW

THROTTLE = "HIVE_S3_THROTTLING: Please reduce your request rate. (Service: S3, Status Code: 503, Request ID: ABC)"


class Clock:
    def __init__(self):
        self.t = 0.0
        self.sleeps = []

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.sleeps.append(s)
        self.t += s


class PacedAthena:
    """Query number k (in start order) goes through script[k] (one state per poll; the last one repeats)."""

    def __init__(self, scripts, clock, scanned=10, start_errors=()):
        self.scripts, self.clock, self.scanned = scripts, clock, scanned
        self.start_errors = list(start_errors)
        self.started, self.stopped, self.active, self.max_active = [], [], set(), 0
        self.start_times, self.active_at_start = [], []

    def start_query_execution(self, **kw):
        if self.start_errors:
            raise self.start_errors.pop(0)
        qid = f"q{len(self.started) + 1}"
        self.started.append(qid)
        self.start_times.append(self.clock())
        self.active.add(qid)
        self.max_active = max(self.max_active, len(self.active))
        self.active_at_start.append(len(self.active))
        return {"QueryExecutionId": qid}

    def get_query_execution(self, QueryExecutionId):
        steps = self.scripts.get(int(QueryExecutionId[1:]), ["SUCCEEDED"])
        step = steps.pop(0) if len(steps) > 1 else steps[0]
        state, reason = (step, None) if step != "THROTTLED" else ("FAILED", THROTTLE)
        if state in ("SUCCEEDED", "FAILED", "CANCELLED"):
            self.active.discard(QueryExecutionId)
        return {"QueryExecution": {"Status": {"State": state, "StateChangeReason": reason or f"{state} reason"},
                                   "Statistics": {"DataScannedInBytes": self.scanned}}}

    def stop_query_execution(self, QueryExecutionId):
        self.stopped.append(QueryExecutionId)
        self.active.discard(QueryExecutionId)


SPECS = [(f"SELECT {i}", None) for i in range(5)]


def _run(a, clock, specs=SPECS, **kw):
    kw.setdefault("time_left", lambda: 800)
    return ath.run_paced(a, specs, "wg", "db", kw.pop("stats", None), sleep=clock.sleep, clock=clock, **kw)


def test_at_most_two_queries_run_and_starts_are_spaced():
    clock = Clock()
    a = PacedAthena({k: ["RUNNING", "RUNNING", "SUCCEEDED"] for k in range(1, 6)}, clock)
    qids = _run(a, clock)
    assert qids == ["q1", "q2", "q3", "q4", "q5"] and a.max_active == ath.MAX_CONCURRENT == 2
    gaps = [b - x for x, b in zip(a.start_times, a.start_times[1:])]
    assert all(g >= ath.STAGGER_S for g in gaps), gaps
    assert a.stopped == []


def test_a_throttled_query_is_retried_and_the_others_keep_running():
    clock, stats = Clock(), ath.QueryStats()
    slow = ["RUNNING"] * 6 + ["SUCCEEDED"]
    a = PacedAthena({1: list(slow), 2: ["RUNNING", "THROTTLED"], 3: list(slow), 4: list(slow), 5: list(slow),
                     6: list(slow)}, clock)
    qids = _run(a, clock, stats=stats)
    assert a.stopped == [], "an earlier version cancelled every other query here"
    assert len(a.started) == 6 and qids[1] == "q6", "query 2 was started again"
    assert stats.queries == 6 and stats.bytes_scanned == 60, "the throttled attempt is still counted"
    assert a.start_times[5] >= a.start_times[1] + ath.THROTTLE_BACKOFF_S[0]
    assert a.active_at_start[1] == 2, "two ran together before the throttle"
    assert all(n == 1 for n in a.active_at_start[2:]), "one at a time after it"


def test_throttling_after_every_retry_gives_up_with_a_clear_error():
    clock = Clock()
    a = PacedAthena({k: ["THROTTLED"] for k in range(1, 30)}, clock)
    with pytest.raises(ath.Throttled) as e:
        _run(a, clock, specs=SPECS[:1])
    assert isinstance(e.value, ath.QueryFailed)
    assert "slow down 4 times in a row" in str(e.value) and "HIVE_S3_THROTTLING" in str(e.value)
    assert len(a.started) == ath.THROTTLE_RETRIES + 1
    waits = [a.start_times[k + 1] - a.start_times[k] for k in range(len(a.start_times) - 1)]
    assert waits == pytest.approx(list(ath.THROTTLE_BACKOFF_S), abs=1.0)


class _ClientError(Exception):
    def __init__(self, code):
        super().__init__(f"An error occurred ({code})")
        self.response = {"Error": {"Code": code}}


def test_a_throttled_start_is_retried_and_other_start_errors_are_not():
    clock = Clock()
    a = PacedAthena({}, clock, start_errors=[_ClientError("ThrottlingException")])
    qids = _run(a, clock)
    assert sorted(qids) == ["q1", "q2", "q3", "q4", "q5"] and qids[0] == "q5", "the first query ran last, after its backoff"
    clock2 = Clock()
    b = PacedAthena({}, clock2, start_errors=[_ClientError("InvalidRequestException")])
    with pytest.raises(_ClientError):
        _run(b, clock2)


def test_any_other_failure_still_stops_the_running_queries():
    clock = Clock()
    a = PacedAthena({1: ["RUNNING"] * 8 + ["FAILED"], 2: ["RUNNING"]}, clock)
    with pytest.raises(ath.QueryFailed) as e:
        _run(a, clock)
    assert not isinstance(e.value, ath.Throttled) and a.stopped == ["q2"]


def test_the_time_budget_also_covers_waiting_for_a_retry():
    clock = Clock()
    a = PacedAthena({k: ["THROTTLED"] for k in range(1, 10)}, clock)
    left = {"s": 100}

    def time_left():
        return left["s"] - clock()
    with pytest.raises(ath.BudgetExceeded, match="still running or waiting"):
        _run(a, clock, specs=SPECS[:1], time_left=time_left)
    assert len(a.started) == 2 and clock() < 100, "stopped while waiting for the second retry"


def test_throttling_is_recognised_in_reasons_and_error_codes():
    for t in (THROTTLE, "SlowDown", "ThrottlingException", "TooManyRequestsException", "Rate exceeded"):
        assert ath.is_throttling(t)
    for t in ("Bytes scanned limit was exceeded", "AccessDenied", "SYNTAX_ERROR", "", None):
        assert not ath.is_throttling(t)


def test_the_scan_reason_for_throttling_is_plain_and_has_no_request_ids():
    r = reason_for("usage", "Throttled", '{"errorMessage": "Throttled: ... (HIVE_S3_THROTTLING ...)"}')
    assert "S3 asked Athena to slow down" in r and "run the scan again later" in r
    old = reason_for("usage", "QueryFailed", '{"errorMessage": "FAILED: ' + THROTTLE + '"}')
    assert "slow down" in old and "Request ID" not in old
    s = short("FAILED: something (Service: S3, Status Code: 503, Request ID: MTKY, Extended Request ID: KhVIkJga54/Z==) "
              + "word " * 60)
    assert "Request ID" not in s and "Service: S3" not in s and s.endswith(" …") and len(s) <= 203
    assert short("plain text") == "plain text"


def test_a_throttled_usage_run_is_recorded_as_throttled(monkeypatch):
    puts = []
    monkeypatch.setattr(usage.store, "list_profiles", lambda t, a: [{"key_id": "AKIA0000000000000001", "account_id": ACCOUNT}])
    monkeypatch.setattr(usage.store, "put", lambda t, pk, sk, item: puts.append((pk, sk, item)))
    monkeypatch.setattr(usage, "scope_accounts", lambda s: [ACCOUNT])
    monkeypatch.setattr(usage, "ensure_table", lambda *a: None)

    def throttled(*a, **k):
        raise ath.Throttled("Throttled: Athena or S3 asked Access Key Migration Assistant to slow down 4 times in a row")
    monkeypatch.setattr(usage.ath, "run_all", throttled)

    class S:
        cloudtrail_table, windows, table_name = "cloudtrail_logs", [30, 90, 180], "t"
        athena_workgroup, athena_database, athena_price_per_tb = "wg", "db", 5.0
    with pytest.raises(ath.Throttled):
        usage.analyze_account(ACCOUNT, S, now=NOW, time_left=lambda: 800, athena=object())
    run = [i for pk, sk, i in puts if sk.startswith("RUN#")][0]
    assert run["status"] == "FAILED" and run["error"]["code"] == "Throttled"


# ---------------------------------------------------------------- explainer
EVIDENCE = {"usage": {"windows": {"180": {"callers": [{"exec_env": "AWS_Lambda_python3.12", "events": 27}]}}},
            "correlation": {"primary": {"workload_class": "LAMBDA", "confidence": "HIGH",
                                        "signals": [{"detail": "exec-env/AWS_Lambda_python3.12 on 7% of events"},
                                                    {"detail": "exec-env/AWS_Lambda_python3.12 on 7% of events"},
                                                    {"detail": "environment:REPORTER_KEY_ID"}]}}}


def test_bracket_and_dotted_paths_name_the_same_value():
    for p in ("usage.windows.180.callers.0.exec_env", "usage.windows.180.callers[0].exec_env",
              "evidence.usage.windows.180.callers[0].exec_env", "correlation.primary.signals[2].detail"):
        ok, _ = grounding.resolve_path(EVIDENCE, p)
        assert ok, p
    assert grounding.resolve_path(EVIDENCE, "usage.windows.180.callers[3].exec_env")[0] is False
    a = {"answer": "Lambda on python 3.12 made 27 calls.",
         "observed": [{"statement": "27 calls", "evidence_refs": ["usage.windows.180.callers[0].events"]}],
         "inferred": [], "unknowns": []}
    assert grounding.validate(a, EVIDENCE) == []


def test_version_numbers_from_the_evidence_are_allowed_but_others_are_not():
    allowed = grounding.evidence_numbers(EVIDENCE)
    assert 3.12 in allowed
    bad = {"answer": "It runs python 3.13.", "observed": [], "inferred": [], "unknowns": []}
    assert grounding.validate(bad, EVIDENCE) == ["Number 3.13 does not appear in the evidence."]


def test_the_summary_names_two_different_signals():
    out = grounding.deterministic_inferences({"correlation": EVIDENCE["correlation"], "recommendation": {}})
    s = out[0]["statement"]
    assert s.count("python3.12 on 7% of events") == 1 and "environment:REPORTER_KEY_ID" in s


def test_one_active_day_is_singular():
    assert evidence_model._days(1) == "1 active day"
    assert evidence_model._days(0) == "0 active days" and evidence_model._days(22) == "22 active days"
    assert evidence_model._days(None) == "0 active days"
