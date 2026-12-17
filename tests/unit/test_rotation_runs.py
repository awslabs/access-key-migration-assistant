# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""One rotation run per IAM user, no run at approval time, a fresh key count before CreateAccessKey, and
"Last run" written only by the run that holds the user. Found in a sandbox run, where approving a policy
started a scheduled run alongside the one started by hand."""
import json
import re
from datetime import timedelta
from pathlib import Path

import pytest

from api import handler
from fixtures import NOW, iso
from remediation import reconcile, rotation

ACCOUNT, USER = "111122223333", "payments-svc"
EXEC = f"arn:aws:states:us-east-1:{ACCOUNT}:execution:access-key-migration-rotation:run-1"
OTHER = f"arn:aws:states:us-east-1:{ACCOUNT}:execution:access-key-migration-rotation:run-2"


class S:
    table_name, audit_table_name, approvals_topic_arn = "t", "a", "arn:aws:sns:us-east-1:111122223333:topic"
    rotation_state_machine_arn = f"arn:aws:states:us-east-1:{ACCOUNT}:stateMachine:access-key-migration-rotation"
    scheduler_group, scheduler_role_arn, enable_writes = "access-key-migration-rotation", "arn:aws:iam::111122223333:role/sched", True
    observation_window_days, observation_check_seconds, home_region = 0.0417, 900, "us-east-1"


def _policy(**over):
    p = {"account_id": ACCOUNT, "user_name": USER, "status": "ACTIVE", "interval_days": 90, "created_by": "op@example.com", "created_by_sub": "sub-op",
         "secret_arn": "arn:aws:secretsmanager:us-east-1:111122223333:secret:access-key-migration-demo/payments-AbCdEf", "secret_region": "us-east-1",
         "consumers": [], "approved_at": iso(NOW - timedelta(days=1))}
    p.update(over)
    return p


@pytest.fixture
def quiet(monkeypatch):
    calls = {"audit": [], "update_attrs": [], "release": [], "notify": []}
    monkeypatch.setattr(rotation, "utcnow", lambda: NOW)
    monkeypatch.setattr(rotation.audit, "record", lambda *a, **k: calls["audit"].append(a))
    monkeypatch.setattr(rotation, "notify", lambda *a, **k: calls["notify"].append(a))
    monkeypatch.setattr(rotation.store, "update_attrs", lambda t, pk, sk, attrs: calls["update_attrs"].append(attrs))
    monkeypatch.setattr(rotation.store, "release_run",
                        lambda t, pk, sk, field, arn, attrs=None: calls["release"].append((arn, attrs)) or True)
    monkeypatch.setattr(rotation.store, "update_run", lambda *a, **k: True)
    return calls


def test_a_scheduled_run_is_due_one_interval_after_approval_or_the_last_success():
    assert rotation.run_due(_policy(), NOW, "schedule")[0] is False  # approved yesterday: not due for ~89 days
    assert rotation.run_due(_policy(), NOW, "manual")[0] is True
    ok = _policy(last_run={"outcome": "SUCCEEDED", "at": iso(NOW - timedelta(days=95))})
    assert rotation.run_due(ok, NOW, "schedule")[0] is True
    failed = _policy(approved_at=iso(NOW - timedelta(days=200)), last_run={"outcome": "FAILED", "at": iso(NOW - timedelta(days=1))})
    assert rotation.run_due(failed, NOW, "schedule")[0] is True  # a failed run does not push the next one back


def test_a_second_run_is_refused_while_one_holds_the_user(monkeypatch, quiet):
    held = {"execution_arn": OTHER, "started_at": iso(NOW), "trigger": "schedule", "step": "WAITING_FOR_APPROVAL"}
    monkeypatch.setattr(rotation.store, "get", lambda t, pk, sk: _policy(current_run=held))
    monkeypatch.setattr(rotation.store, "claim_run", lambda *a, **k: False)
    with pytest.raises(rotation.RunRefused) as e:
        rotation.preflight({"account_id": ACCOUNT, "user_name": USER, "trigger": "manual", "execution_arn": EXEC}, S)
    assert "in progress" in str(e.value) and "WAITING_FOR_APPROVAL" in str(e.value) and "run-2" in str(e.value)


def test_a_run_started_by_the_schedule_before_it_is_due_never_claims_the_user(monkeypatch, quiet):
    monkeypatch.setattr(rotation.store, "get", lambda t, pk, sk: _policy())
    monkeypatch.setattr(rotation.store, "claim_run", lambda *a, **k: pytest.fail("must not claim"))
    with pytest.raises(rotation.RunRefused, match="Not due"):
        rotation.preflight({"account_id": ACCOUNT, "user_name": USER, "execution_arn": EXEC}, S)  # no trigger = schedule


class _IAM:
    def __init__(self, keys):
        self.keys, self.created = keys, []

    def list_access_keys(self, UserName):
        return {"AccessKeyMetadata": self.keys}

    def create_access_key(self, UserName):
        self.created.append(UserName)
        raise AssertionError("must not create a key")


class _SM:
    def describe_secret(self, SecretId):
        return {"VersionIdsToStages": {"v1": ["AWSCURRENT"]}}

    def get_secret_value(self, **kw):
        return {"SecretString": "{}"}


def test_keys_are_counted_again_right_before_a_new_key_is_created(monkeypatch, quiet):
    iam = _IAM([{"AccessKeyId": "AKIAOLD000000000OLD1", "Status": "Active"},
                {"AccessKeyId": "AKIANEW000000000NEW2", "Status": "Active"}])
    monkeypatch.setattr(rotation.store, "get", lambda t, pk, sk: _policy())
    monkeypatch.setattr(rotation, "remediation_session", lambda *a, **k: None)
    monkeypatch.setattr(rotation, "client", lambda sess, svc, *a: iam if svc == "iam" else _SM())
    ctx = {"account_id": ACCOUNT, "user_name": USER, "old_key_id": "AKIAOLD000000000OLD1", "execution_arn": EXEC,
           "secret_arn": _policy()["secret_arn"], "secret_region": "us-east-1"}
    with pytest.raises(rotation.KeySlotTaken, match="No key was created"):
        rotation.create_and_store(ctx, S)
    assert iam.created == []


def test_a_refused_run_leaves_last_run_and_the_user_alone(quiet):
    err = {"Error": "RunRefused", "Cause": json.dumps({"errorMessage": "Another rotation run is in progress"})}
    rotation.record_blocked({"account_id": ACCOUNT, "user_name": USER, "execution_arn": OTHER, "error": err}, S)
    assert quiet["release"] == []
    assert [list(a) for a in quiet["update_attrs"]] == [["last_refused"]]
    assert "RunRefused: Another rotation run is in progress" == quiet["update_attrs"][0]["last_refused"]["reason"]


def test_a_blocked_run_records_its_result_and_frees_the_user(quiet):
    err = {"Error": "KeySlotTaken", "Cause": json.dumps({"errorMessage": "No key was created.", "stackTrace": ["..."]})}
    rotation.record_blocked({"account_id": ACCOUNT, "user_name": USER, "execution_arn": EXEC, "trigger": "manual",
                             "error": err}, S)
    (arn, attrs), = quiet["release"]
    assert arn == EXEC and attrs["last_run"]["outcome"] == "BLOCKED"
    assert attrs["last_run"]["error"] == "KeySlotTaken: No key was created."  # no stack trace


def test_the_state_machine_passes_its_execution_and_sends_a_taken_slot_to_blocked():
    asl = json.loads((Path(__file__).resolve().parents[2] / "infra/statemachines/rotation.asl.json").read_text())
    st = asl["States"]
    for name in ("Preflight", "CreateAndStore", "RecordBlocked", "Rollback", "Finalize"):
        assert st[name]["Parameters"]["Payload"]["execution_arn.$"] == "$$.Execution.Id"
    first = st["CreateAndStore"]["Catch"][0]
    assert "KeySlotTaken" in first["ErrorEquals"] and first["Next"] == "RecordBlocked"
    assert st["CreateAndStore"]["Catch"][-1]["Next"] == "Rollback"


class _Req:
    def __init__(self, user, body=None):
        self.user, self.body, self.query, self.groups = user, body or {}, {}, {"access-key-migration-operators", "access-key-migration-approvers"}
        self.sub = "sub-" + user  # every request carries the Cognito user ID


def test_approving_a_policy_schedules_the_first_run_one_interval_later(monkeypatch):
    made = {}

    class Sched:
        def create_schedule(self, **kw):
            made.update(kw)

    monkeypatch.setattr(handler, "utcnow", lambda: NOW)
    monkeypatch.setattr(handler, "aws", lambda svc: Sched())
    monkeypatch.setattr(handler.store, "get", lambda t, pk, sk: _policy(status="PENDING_APPROVAL", approved_at=None))
    monkeypatch.setattr(handler.store, "update_attrs", lambda *a, **k: None)
    monkeypatch.setattr(handler.audit, "record", lambda *a, **k: None)
    out = handler.approve_rotation_policy(_Req("approver@example.com"), S, ACCOUNT, USER)
    assert made["StartDate"] == NOW + timedelta(days=90)
    assert json.loads(made["Target"]["Input"])["trigger"] == "schedule"
    assert out["first_scheduled_run"] == iso(NOW + timedelta(days=90)) and "Nothing runs now" in out["next"]


def test_run_now_is_labelled_and_refused_while_a_run_is_in_progress(monkeypatch):
    started = {}

    class SFN:
        def start_execution(self, **kw):
            started.update(kw)
            return {"executionArn": EXEC}

    monkeypatch.setattr(handler, "aws", lambda svc: SFN())
    monkeypatch.setattr(handler.audit, "record", lambda *a, **k: None)
    held = {"execution_arn": OTHER, "started_at": iso(NOW), "trigger": "schedule", "step": "WAITING_FOR_APPROVAL"}
    monkeypatch.setattr(handler.store, "get", lambda t, pk, sk: _policy(current_run=held))
    with pytest.raises(handler.ApiError) as e:
        handler.run_rotation(_Req("op@example.com"), S, ACCOUNT, USER)
    assert e.value.status == 409 and "already in progress" in e.value.message and not started
    monkeypatch.setattr(handler.store, "get", lambda t, pk, sk: _policy())
    handler.run_rotation(_Req("op@example.com"), S, ACCOUNT, USER)
    inp = json.loads(started["input"])
    assert inp["trigger"] == "manual" and inp["requested_by"] == "op@example.com"


def test_a_stopped_rotation_run_frees_the_user(monkeypatch):
    released = []

    class Cfg:
        @staticmethod
        def load():
            return S

    monkeypatch.setattr(reconcile, "Settings", Cfg)
    monkeypatch.setattr(reconcile, "cancel_open_approvals", lambda *a, **k: ["ap-1"])
    monkeypatch.setattr(reconcile.store, "release_run",
                        lambda t, pk, sk, field, arn, attrs=None: released.append((pk, arn, attrs)) or True)
    out = reconcile.handler({"detail": {"status": "ABORTED", "name": "run-1", "executionArn": EXEC,
                                        "stateMachineArn": S.rotation_state_machine_arn,
                                        "input": json.dumps({"account_id": ACCOUNT, "user_name": USER, "trigger": "manual"})}}, None)
    assert out["released"] is True and out["cancelled_approvals"] == ["ap-1"]
    (pk, arn, attrs), = released
    assert pk == f"ROTATION#{ACCOUNT}#{USER}" and arn == EXEC and attrs["last_run"]["outcome"] == "STOPPED"


SCHEDULE_NAME = re.compile(r"^[0-9A-Za-z_.-]{1,64}$")  # EventBridge Scheduler's rule for schedule names


def test_schedule_names_are_valid_and_differ_for_long_or_similar_user_names():
    long_a = "payments-reconciliation-batch-worker-eu-west-1"  # IAM user names can be up to 64 characters
    long_b = "payments-reconciliation-batch-worker-eu-west-2"  # same first 30+ characters as long_a
    names = [handler._schedule_name(ACCOUNT, u) for u in (USER, long_a, long_b, "a+b", "a=b", "x" * 64)]
    names.append(handler._schedule_name("444455556666", USER))
    assert all(SCHEDULE_NAME.match(n) for n in names), names
    assert len(set(names)) == len(names)  # before the hash, long_a/long_b and a+b/a=b collided
    assert handler._schedule_name(ACCOUNT, USER) == handler._schedule_name(ACCOUNT, USER)  # stable
    assert handler._schedule_name(ACCOUNT, USER).startswith(f"access-key-migration-{ACCOUNT}-{USER}-")


def test_approving_a_policy_uses_and_records_the_hashed_schedule_name(monkeypatch):
    made, saved = {}, {}

    class Sched:
        def create_schedule(self, **kw):
            made.update(kw)

    monkeypatch.setattr(handler, "utcnow", lambda: NOW)
    monkeypatch.setattr(handler, "aws", lambda svc: Sched())
    monkeypatch.setattr(handler.store, "get", lambda t, pk, sk: _policy(status="PENDING_APPROVAL", approved_at=None))
    monkeypatch.setattr(handler.store, "update_attrs", lambda t, pk, sk, attrs: saved.update(attrs))
    monkeypatch.setattr(handler.audit, "record", lambda *a, **k: None)
    out = handler.approve_rotation_policy(_Req("approver@example.com"), S, ACCOUNT, USER)
    expected = handler._schedule_name(ACCOUNT, USER)
    assert made["Name"] == saved["schedule_name"] == out["schedule"] == expected  # deletion uses the stored name
