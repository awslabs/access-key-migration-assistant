# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Explainer, rotation and scan-banner fixes found in sandbox tests.

* Explainer: model output that is not the documented shape crashed the answer check (AttributeError), the API
  returned the Lambda error as a 200, the dashboard showed an empty answer marked "grounded", and the empty turn
  then made Bedrock reject every later question ("text content blocks must be non-empty").
* "Run rotation now" started a run with write mode off; preflight refused it later.
* Rotation sent no email when it turned the old key off.
* Scan banner: the reason appeared twice for one account, and deleted keys were counted as "not re-analysed".
"""
import io
import json

import pytest

from api import handler as api
from collectors import scan_model
from explainer import grounding
from explainer import handler as explainer
from remediation import rotation

EVIDENCE = {"usage": {"windows": {"30": {"event_count": 1450, "active_days": 22}}},
            "correlation": {"primary": {"workload_class": "LAMBDA", "signals": [{"detail": "exec-env/AWS_Lambda_python3.12"}]}},
            "recommendation": {"label_text": "Active dependency observed", "reasons": ["r"], "caveats": [],
                               "recommended_path": "ROLE_MIGRATION", "evidence_completeness": 85, "next_steps": ["Generate plan"]},
            "coverage": {"gaps": []}}
GOOD = {"answer": "The key signed 1,450 events in the last 30 days.",
        "observed": [{"statement": "1,450 events in 30 days", "evidence_refs": ["usage.windows.30.event_count"]}],
        "inferred": [], "unknowns": ["Owner not confirmed"]}


# ---------------------------------------------------------------- explainer: answer check
def test_answer_sent_as_json_text_is_read_like_an_object():
    out, problems = grounding.check(json.dumps(GOOD), EVIDENCE)
    assert problems == [] and out["answer"] == GOOD["answer"]
    lists_as_text = {**GOOD, "observed": json.dumps(GOOD["observed"]), "unknowns": "Owner not confirmed"}
    out, problems = grounding.check(lists_as_text, EVIDENCE)
    assert problems == [] and out["observed"][0]["evidence_refs"] == ["usage.windows.30.event_count"]
    assert out["unknowns"] == ["Owner not confirmed"]


@pytest.mark.parametrize("raw", [None, "not json", ["a"], 42, {"answer": ""}, {"answer": "x", "observed": ["a bare string"]},
                                 {"answer": "x", "observed": [{"statement": "s", "evidence_refs": [1, 2]}]},
                                 {"answer": "x", "unknowns": [{"not": "text"}]}, {"answer": "x", "suggested_next_step": {}}])
def test_malformed_answers_are_rejected_with_a_reason_never_an_exception(raw):
    out, problems = grounding.check(raw, EVIDENCE)  # a bare-string item must not raise AttributeError
    assert out is None and problems and all(isinstance(p, str) for p in problems)


def test_a_bug_in_the_checker_falls_back_instead_of_failing(monkeypatch):
    monkeypatch.setattr(grounding, "validate", lambda a, e: 1 / 0)
    out, problems = grounding.check(GOOD, EVIDENCE)
    assert out is None and problems == ["The answer could not be checked (ZeroDivisionError)."]


# ---------------------------------------------------------------- explainer: Lambda
class _Settings:
    # Any non-empty ID turns the explainer on; Converse is replaced by a fake below, so no model is called.
    bedrock_model_id = "example.test-model-v1:0"


def _replies(monkeypatch, outputs):
    sent = []

    def converse(model_id, messages):
        sent.append(json.loads(json.dumps(messages)))
        out = outputs.pop(0)
        if isinstance(out, Exception):
            raise out
        return {"output": {"message": {"content": [{"toolUse": {"input": out}}]}}, "usage": {}}
    monkeypatch.setattr(explainer, "converse", converse)
    return sent


def test_a_malformed_first_answer_is_retried_and_the_second_shown(monkeypatch):
    sent = _replies(monkeypatch, [{"answer": "x", "observed": ["bare"]}, GOOD])
    out = explainer.answer_question(_Settings, EVIDENCE, "How busy is this key?")
    assert out["fallback"] is False and out["answer"] == GOOD["answer"] and len(sent) == 2
    retry = sent[1][-1]["content"][0]["text"]
    assert "failed validation" in retry and "observed item 1" in retry
    assert all(b["text"].strip() for m in sent[1] for b in m["content"])  # Bedrock rejects empty text blocks


def test_two_bad_answers_give_the_deterministic_summary_with_a_reason(monkeypatch):
    _replies(monkeypatch, [None, None])
    out = explainer.answer_question(_Settings, EVIDENCE, "How busy is this key?")
    assert out["fallback"] is True and out["answer"].strip()
    assert "did not pass the evidence checks" in out["fallback_reason"] and out["problems"]


def test_model_unreachable_and_model_off_say_why(monkeypatch):
    _replies(monkeypatch, [RuntimeError("AccessDeniedException")])
    out = explainer.answer_question(_Settings, EVIDENCE, "q")
    assert out["fallback"] is True and "could not be reached (RuntimeError)" in out["fallback_reason"]

    class Off:
        bedrock_model_id = ""
    out = explainer.answer_question(Off, EVIDENCE, "q")
    assert out["fallback"] is True and "turned off" in out["fallback_reason"]


def test_empty_or_malformed_history_turns_are_not_sent(monkeypatch):
    sent = _replies(monkeypatch, [GOOD])
    history = [{"q": "first", "a": ""}, {"q": "", "a": "x"}, "junk", {"q": "second", "a": None},
               {"q": "third", "a": "A real answer."}]
    explainer.answer_question(_Settings, EVIDENCE, "next", history)
    texts = [b["text"] for m in sent[0] for b in m["content"]]
    assert "third" in texts and "A real answer." in texts
    assert "first" not in texts and "second" not in texts and all(t.strip() for t in texts)


# ---------------------------------------------------------------- API
def _resp(body, function_error=None):
    r = {"Payload": io.BytesIO(json.dumps(body).encode())}
    if function_error:
        r["FunctionError"] = function_error
    return r


def test_a_failed_explainer_is_a_502_not_an_empty_answer():
    with pytest.raises(api.ApiError) as e:
        api.explainer_result(_resp({"errorMessage": "'str' object has no attribute 'get'", "errorType": "AttributeError"}, "Unhandled"))
    assert e.value.status == 502 and "explainer failed" in e.value.message and "has no attribute" in e.value.message
    for body in ({}, {"answer": ""}, {"answer": None}, ["x"]):
        with pytest.raises(api.ApiError) as e:
            api.explainer_result(_resp(body))
        assert e.value.status == 502
    with pytest.raises(api.ApiError) as e:
        api.explainer_result(_resp({"error": "Unknown key"}))
    assert e.value.status == 404
    assert api.explainer_result(_resp({**GOOD, "grounded": True}))["answer"] == GOOD["answer"]


def test_api_keeps_only_complete_history_turns():
    h = [{"q": "a", "a": ""}, {"q": "b", "a": "B"}, None, {"q": "c"}, {"q": "d", "a": "D"}] + [{"q": f"q{i}", "a": "x"} for i in range(5)]
    out = api.clean_history(h)
    assert len(out) == 4 and all(t["q"] and t["a"] for t in out)
    assert api.clean_history("not a list") == [] and api.clean_history([{"q": "b", "a": "B"}]) == [{"q": "b", "a": "B"}]


class _Req:
    body, query, user, groups = {}, {}, "alice@example.com", {"access-key-migration-operators"}


def test_run_rotation_now_is_refused_up_front_when_write_mode_is_off(monkeypatch):
    class ReadOnly:
        table_name, audit_table_name, enable_writes = "t", "a", False
    started = []
    monkeypatch.setattr(api, "aws", lambda name: started.append(name))
    monkeypatch.setattr(api.store, "get", lambda *a: {"status": "ACTIVE"})
    with pytest.raises(api.ApiError) as e:
        api.run_rotation(_Req, ReadOnly, "111122223333", "payments-svc")
    assert e.value.status == 409 and "enableWrites=false" in e.value.message and started == []


# ---------------------------------------------------------------- rotation emails
OLD, NEW = "AKIAIOSFODNN7EXAMPLE", "AKIAI44QH8DHBEXAMPLE"


class _S:
    table_name, audit_table_name, approvals_topic_arn = "t", "a", "arn:aws:sns:us-east-1:111122223333:topic"
    observation_window_days, observation_check_seconds = 7, 21600


class _Iam:
    def __init__(self):
        self.calls = []

    def update_access_key(self, **k):
        self.calls.append(("update", k))

    def list_access_keys(self, UserName):
        return {"AccessKeyMetadata": [{"AccessKeyId": OLD, "Status": "Inactive"}, {"AccessKeyId": NEW, "Status": "Active"}]}

    def delete_access_key(self, **k):
        self.calls.append(("delete", k))


@pytest.fixture
def rot(monkeypatch):
    sent, iam = [], _Iam()
    monkeypatch.setattr(rotation, "notify", lambda topic, subject, msg: sent.append((subject, msg)))
    monkeypatch.setattr(rotation, "remediation_session", lambda *a, **k: object())
    monkeypatch.setattr(rotation, "client", lambda sess, name: iam)
    monkeypatch.setattr(rotation, "_policy", lambda s, ctx, in_flight=False: {"observation_days": 7})
    monkeypatch.setattr(rotation, "_run_step", lambda *a: None)
    monkeypatch.setattr(rotation.audit, "record", lambda *a, **k: None)
    return sent, iam


def _ctx():
    return {"account_id": "111122223333", "user_name": "payments-svc", "old_key_id": OLD, "new_key_id": NEW,
            "validation": {"passed": True}}


def test_turning_the_old_key_off_sends_an_email_with_what_happens_next_and_how_to_undo(rot):
    sent, iam = rot
    ctx = rotation.deactivate_old(_ctx(), _S)
    assert iam.calls == [("update", {"UserName": "payments-svc", "AccessKeyId": OLD, "Status": "Inactive"})]
    (subject, msg), = sent
    assert subject == "Access Key Migration Assistant: old key turned off"
    assert "AKIA...MPLE is now Inactive" in msg and "7 day(s)" in msg and ctx["observation"]["until"] in msg
    assert f"--access-key-id {OLD} --status Active" in msg and "turns the old key back on" in msg


def test_deleting_the_old_key_sends_a_finished_email(rot):
    sent, iam = rot
    ctx = {**_ctx(), "observation": {"done": True, "healthy": True}}
    rotation.delete_old(ctx, _S)
    assert iam.calls == [("delete", {"UserName": "payments-svc", "AccessKeyId": OLD})]
    assert sent[0][0] == "Access Key Migration Assistant: rotation finished" and "was deleted after a healthy observation" in sent[0][1]


# ---------------------------------------------------------------- scan banner
def _failed(present, key_count):
    return {"account_id": "111122223333", "failed": True, "step": "usage",
            "error": {"Error": "QueryFailed", "Cause": json.dumps({"errorMessage": "Bytes scanned limit was exceeded"})},
            "inventory": {"result": {"key_count": key_count, "present_keys": present}}}


def test_only_keys_that_still_exist_count_as_not_re_analysed():
    r = scan_model.scan_result("run-1", [_failed(5, 205)], cutoff_bytes=5 * 2**30)
    assert r["accounts"][0]["keys_not_analysed"] == 5 and r["keys_not_analysed"] == 5
    older = {**_failed(5, 205), "inventory": {"result": {"key_count": 7}}}  # an older inventory result
    assert scan_model.scan_result("run-1", [older])["keys_not_analysed"] == 7


def test_banner_headline_carries_counts_and_leaves_the_reason_to_the_account_list():
    r = scan_model.scan_result("run-1", [_failed(5, 5)], cutoff_bytes=5 * 2**30)
    assert r["headline"] == "1 of 1 account(s) not fully scanned." and "5 GiB" not in r["headline"]
    assert "5 GiB" in r["summary"] and "5 GiB" in r["accounts"][0]["reason"]
    ok = scan_model.scan_result("run-2", [{"account_id": "111122223333", "inventory": {"result": {"key_count": 3, "present_keys": 3}}}])
    assert ok["headline"] == ok["summary"] == "All 1 account(s) scanned."
