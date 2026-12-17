# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Requests in the wrong order, or repeated, change nothing.

Each test drives the API's own route functions against a small in-memory store that behaves like the DynamoDB
conditional writes the code relies on, and a Step Functions/Scheduler stand-in that refuses a task token once it
has been used, as the real service does. Every test checks both the error the caller gets and that nothing was
started, scheduled, recorded or overwritten.
"""
import pytest
from botocore.exceptions import ClientError

from akm_common.labels import ACTIVE_PLAN_STATUSES
from api import handler
from remediation import planner
from remediation.plan_model import content_sha256

PLAN_ID = "abc123def456"
APPROVAL_ID = "a" * 32
ACCOUNT, USER = "111122223333", "payments-svc"
READY = ("READY_FOR_REVIEW", "BLOCKED")
FINISHED = ("COMPLETED", "ROLLED_BACK", "STOPPED", "FAILED", "PLAN_FAILED")


class Settings:
    table_name, audit_table_name, enable_writes = "t", "a", True
    allowed_patterns = ["LAMBDA_EXECUTION_ROLE", "MANAGED_ROTATION"]
    migration_state_machine_arn, rotation_state_machine_arn = "arn:sm:migration", "arn:sm:rotation"
    scheduler_group, scheduler_role_arn = "g", "arn:aws:iam::111122223333:role/scheduler"
    observation_window_days = 7


class Req:
    def __init__(self, user, sub, body=None):
        self.user, self.sub, self.body, self.query = user, sub, body or {}, {}


ALICE = ("alice@example.com", "sub-alice")  # requested the plan / created the rotation policy
BOB = ("bob@example.com", "sub-bob")        # operator who executes
CAROL = ("carol@example.com", "sub-carol")  # approver
DAVE = ("dave@example.com", "sub-dave")     # second approver


def _err(op, code):
    return ClientError({"Error": {"Code": code, "Message": op + " refused"}}, op)


class World:
    """The table, the audit trail and the AWS calls, with the same conditional behaviour as the real services."""

    def __init__(self, items):
        self.items = {k: dict(v) for k, v in items.items()}
        self.audit, self.started, self.stopped, self.schedules = [], [], [], []
        self.used_tokens, self.dead_tokens, self.token_calls = set(), set(), []
        self.frozen = {}  # pk -> item returned by get() regardless of later writes (a stale read)

    # akm_common.store
    def get(self, t, pk, sk):
        if pk in self.frozen:
            return dict(self.frozen[pk])
        return dict(self.items[pk]) if pk in self.items else None

    def update_attrs(self, t, pk, sk, attrs):
        self.items.setdefault(pk, {}).update(attrs)

    def update_if_status(self, t, pk, sk, attrs, allowed):
        if self.items.get(pk, {}).get("status") not in allowed:
            return False
        self.items[pk].update(attrs)
        return True

    def put(self, t, pk, sk, data, gsi=None, condition=None, require_status=None):
        if require_status and self.items.get(pk, {}).get("status") not in require_status:
            raise handler.store.ConditionFailed(pk)
        self.items[pk] = dict(data)

    def query_gsi(self, *a, **k):
        return []

    # akm_common.audit
    def record(self, table, subject, event_type, actor, details=None, outcome="OK"):
        self.audit.append((subject, event_type, actor))

    def events(self, event_type):
        return [e for e in self.audit if e[1] == event_type]

    # Step Functions and EventBridge Scheduler
    def _token(self, op, token):
        self.token_calls.append((op, token))
        if token in self.used_tokens:
            raise _err(op, "TaskTimedOut")  # what Step Functions returns for a token that was already answered
        if token in self.dead_tokens:
            raise _err(op, "InvalidToken")
        self.used_tokens.add(token)

    def send_task_success(self, taskToken, output):
        self._token("SendTaskSuccess", taskToken)

    def send_task_failure(self, taskToken, error, cause):
        self._token("SendTaskFailure", taskToken)

    def start_execution(self, stateMachineArn, input, name=None):
        self.started.append(stateMachineArn)
        return {"executionArn": "%s:exec:%d" % (stateMachineArn, len(self.started))}

    def stop_execution(self, executionArn, error, cause):
        self.stopped.append(executionArn)

    def create_schedule(self, **kw):
        self.schedules.append(kw["Name"])

    def delete_schedule(self, **kw):
        pass


@pytest.fixture
def world(monkeypatch):
    w = World({})
    for name in ("get", "update_attrs", "update_if_status", "put", "query_gsi"):
        monkeypatch.setattr(handler.store, name, getattr(w, name))
    monkeypatch.setattr(handler.audit, "record", w.record)
    monkeypatch.setattr(handler.audit, "list_for", lambda *a, **k: [])
    monkeypatch.setattr(handler, "aws", lambda name: w)
    return w


def _plan(status="READY_FOR_REVIEW", reviewed=True, **over):
    p = {"plan_id": PLAN_ID, "key_id": "AKIAIOSFODNN7EXAMPLE", "status": status, "pattern": "LAMBDA_EXECUTION_ROLE",
         "created_at": "2026-12-01T00:00:00Z", "requested_by": ALICE[0], "requested_by_sub": ALICE[1],
         "gates": [{"name": "POLICY_REVIEWED", "passed": reviewed, "blocking": True,
                    "detail": "Policy reviewed by an owner." if reviewed else
                    "Policy contains wildcard actions or resources: an owner must review and mark it reviewed."}]}
    p.update(over)
    # Every plan records the hash of what it deploys (set by the planner); Execute refuses one without it.
    p.setdefault("approved_content_sha256", content_sha256(p))
    return p


def _approval(status="PENDING", token="tok-1"):
    return {"status": status, "subject": PLAN_ID, "plan_id": PLAN_ID, "step": "DEPLOY_ROLE", "task_token": token,
            "requested_by": ALICE[0], "requested_by_sub": ALICE[1]}


def _api_error(fn, *args):
    with pytest.raises(handler.ApiError) as e:
        fn(*args)
    return e.value


# ---------------------------------------------------------------- approvals
def test_an_approval_can_be_decided_only_once(world):
    world.items.update({"PLAN#" + PLAN_ID: _plan("EXECUTION_STARTED"), "APPROVAL#" + APPROVAL_ID: _approval()})
    assert handler.decide(Req(*CAROL, body={"decision": "APPROVE"}), Settings, APPROVAL_ID)["approval"]["decision"] == "APPROVED"
    for who, decision in ((CAROL, "APPROVE"), (DAVE, "APPROVE"), (DAVE, "REJECT")):
        e = _api_error(handler.decide, Req(*who, body={"decision": decision}), Settings, APPROVAL_ID)
        assert e.status == 404 and e.message == "No pending approval"
    assert len(world.token_calls) == 1  # the workflow heard one answer
    assert world.items["APPROVAL#" + APPROVAL_ID]["decided_by"] == CAROL[0]
    assert len(world.events("APPROVAL_APPROVED")) == 1 and not world.events("APPROVAL_REJECTED")


def test_two_approvers_answering_at_the_same_moment_give_one_decision(world):
    world.items.update({"PLAN#" + PLAN_ID: _plan("EXECUTION_STARTED"), "APPROVAL#" + APPROVAL_ID: _approval()})
    world.frozen["APPROVAL#" + APPROVAL_ID] = _approval()  # both requests read the card while it was still PENDING
    handler.decide(Req(*CAROL, body={"decision": "APPROVE"}), Settings, APPROVAL_ID)
    e = _api_error(handler.decide, Req(*DAVE, body={"decision": "REJECT", "comment": "no"}), Settings, APPROVAL_ID)
    assert e.status == 409 and "no longer waiting" in e.message and "TaskTimedOut" in e.message
    stored = world.items["APPROVAL#" + APPROVAL_ID]
    assert stored["status"] == "APPROVED" and stored["decided_by"] == CAROL[0]  # the second answer overwrote nothing
    assert [e[1] for e in world.audit] == ["APPROVAL_APPROVED"]


@pytest.mark.parametrize("status", ["APPROVED", "REJECTED", "CANCELLED"])
def test_a_decided_or_cancelled_approval_is_never_sent_to_the_workflow(world, status):
    world.items.update({"PLAN#" + PLAN_ID: _plan("STOPPED"), "APPROVAL#" + APPROVAL_ID: _approval(status)})
    e = _api_error(handler.decide, Req(*CAROL, body={"decision": "APPROVE"}), Settings, APPROVAL_ID)
    assert e.status == 404 and not world.token_calls and not world.audit


def test_an_approval_whose_run_has_ended_is_refused_and_not_marked_decided(world):
    """The card is still PENDING (the run ended a moment ago and the clean-up hasn't cancelled it yet), but Step
    Functions no longer accepts its token. The approver is told, and nothing records an approval that never took
    effect; the run's clean-up cancels the card."""
    world.items.update({"PLAN#" + PLAN_ID: _plan("STOPPED"), "APPROVAL#" + APPROVAL_ID: _approval(token="tok-old")})
    world.dead_tokens.add("tok-old")
    e = _api_error(handler.decide, Req(*CAROL, body={"decision": "APPROVE"}), Settings, APPROVAL_ID)
    assert e.status == 409 and "InvalidToken" in e.message
    assert world.items["APPROVAL#" + APPROVAL_ID]["status"] == "PENDING" and "decided_by" not in world.items["APPROVAL#" + APPROVAL_ID]
    assert not world.audit


def test_an_invalid_decision_is_refused_before_anything_is_sent(world):
    world.items.update({"PLAN#" + PLAN_ID: _plan("EXECUTION_STARTED"), "APPROVAL#" + APPROVAL_ID: _approval()})
    for body in ({}, {"decision": "approve"}, {"decision": "MAYBE"}):
        assert _api_error(handler.decide, Req(*CAROL, body=body), Settings, APPROVAL_ID).status == 400
    assert not world.token_calls and world.items["APPROVAL#" + APPROVAL_ID]["status"] == "PENDING"


# ---------------------------------------------------------------- execute
def test_a_plan_whose_policy_has_not_been_reviewed_cannot_be_executed(world):
    world.items["PLAN#" + PLAN_ID] = _plan(reviewed=False)
    e = _api_error(handler.execute_plan, Req(*BOB), Settings, PLAN_ID)
    assert e.status == 409 and "Blocking gates" in e.message and "POLICY_REVIEWED" in e.message
    assert world.items["PLAN#" + PLAN_ID]["status"] == "READY_FOR_REVIEW"  # not claimed
    assert not world.started and not world.audit


@pytest.mark.parametrize("status", ACTIVE_PLAN_STATUSES + FINISHED)
def test_only_a_plan_waiting_for_review_can_be_executed(world, status):
    world.items["PLAN#" + PLAN_ID] = _plan(status)
    e = _api_error(handler.execute_plan, Req(*BOB), Settings, PLAN_ID)
    assert e.status == 409 and e.message == "Plan is " + status
    assert world.items["PLAN#" + PLAN_ID]["status"] == status and not world.started and not world.audit


def test_executing_twice_starts_one_run(world):
    world.items["PLAN#" + PLAN_ID] = _plan()
    handler.execute_plan(Req(*BOB), Settings, PLAN_ID)
    e = _api_error(handler.execute_plan, Req(*BOB), Settings, PLAN_ID)
    assert e.status == 409 and world.started == ["arn:sm:migration"]
    assert world.items["PLAN#" + PLAN_ID]["status"] == "EXECUTION_STARTED" and len(world.events("EXECUTION_STARTED")) == 1


# ---------------------------------------------------------------- policy review
def test_the_policy_cannot_be_changed_once_execution_has_started(world, monkeypatch):
    monkeypatch.setattr(planner, "revise_policy", lambda *a, **k: pytest.fail("must not reach the planner"))
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
    for status in ACTIVE_PLAN_STATUSES + FINISHED:
        world.items["PLAN#" + PLAN_ID] = _plan(status)
        e = _api_error(handler.revise_policy, Req(*BOB, body={"policy_document": doc}), Settings, PLAN_ID)
        assert e.status == 409 and e.message == "Plan is " + status
    assert not world.audit


def test_a_review_that_finishes_after_execute_claimed_the_plan_does_not_overwrite_it(world, monkeypatch):
    world.items["PLAN#" + PLAN_ID] = _plan()
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]}

    def slow_review(plan, *a, **k):  # while the policy is being checked, someone presses Execute
        assert handler.execute_plan(Req(*BOB), Settings, PLAN_ID)["execution_arn"]
        return dict(plan, policy_document=doc, policy_summary={}, policy_reviewed=True)

    monkeypatch.setattr(planner, "revise_policy", slow_review)
    e = _api_error(handler.revise_policy, Req(*CAROL, body={"policy_document": doc}), Settings, PLAN_ID)
    assert e.status == 409 and "changed while it was being reviewed" in e.message
    stored = world.items["PLAN#" + PLAN_ID]
    assert stored["status"] == "EXECUTION_STARTED" and "policy_document" not in stored  # the run's plan is intact
    assert not world.events("POLICY_REVISED")


# ---------------------------------------------------------------- stop
@pytest.mark.parametrize("status", READY + FINISHED)
def test_stop_refuses_a_plan_with_no_running_migration(world, status):
    world.items["PLAN#" + PLAN_ID] = _plan(status, execution_arn="arn:exec:old")
    e = _api_error(handler.stop_plan, Req(*BOB, body={"reason": "test"}), Settings, PLAN_ID)
    assert e.status == 409 and "no running migration" in e.message
    assert not world.stopped and world.items["PLAN#" + PLAN_ID]["status"] == status and not world.audit


def test_a_full_migration_sequence_out_of_order(world):
    """Execute, Execute again, change the policy, Stop, Stop again, Execute again: only the first Execute and the
    first Stop do anything."""
    world.items["PLAN#" + PLAN_ID] = _plan()
    handler.execute_plan(Req(*BOB), Settings, PLAN_ID)
    assert _api_error(handler.execute_plan, Req(*BOB), Settings, PLAN_ID).status == 409
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
    assert _api_error(handler.revise_policy, Req(*BOB, body={"policy_document": doc}), Settings, PLAN_ID).status == 409
    assert handler.stop_plan(Req(*BOB, body={"reason": "test"}), Settings, PLAN_ID)["stopped_execution"] is True
    assert world.items["PLAN#" + PLAN_ID]["status"] == "STOPPED"
    assert _api_error(handler.stop_plan, Req(*BOB, body={"reason": "again"}), Settings, PLAN_ID).status == 409
    assert _api_error(handler.execute_plan, Req(*BOB), Settings, PLAN_ID).message == "Plan is STOPPED"
    assert len(world.started) == 1 and len(world.stopped) == 1
    assert [e[1] for e in world.audit] == ["EXECUTION_STARTED", "EXECUTION_STOPPED"]


# ---------------------------------------------------------------- rotation policies
def _rotation(status="PENDING_APPROVAL", **over):
    p = {"status": status, "account_id": ACCOUNT, "user_name": USER, "interval_days": 90, "created_by": ALICE[0],
         "created_by_sub": ALICE[1], "require_approval_each_run": True, "approvals_required": 1, "policy_approvals": []}
    p.update(over)
    return p


ROT = "ROTATION#%s#%s" % (ACCOUNT, USER)


@pytest.mark.parametrize("status", ["PENDING_APPROVAL", "DISABLED"])
def test_a_rotation_cannot_be_run_before_approval_or_after_it_is_disabled(world, status):
    world.items[ROT] = _rotation(status)
    e = _api_error(handler.run_rotation, Req(*BOB), Settings, ACCOUNT, USER)
    assert e.status == 409 and e.message == "Policy must be ACTIVE" and not world.started and not world.audit


def test_run_now_is_refused_while_a_rotation_run_is_in_progress(world):
    world.items[ROT] = _rotation("ACTIVE", current_run={"execution_arn": "x", "step": "OBSERVING_OLD_KEY_INACTIVE",
                                                       "trigger": "schedule", "started_at": "2026-12-05T00:00:00Z"})
    e = _api_error(handler.run_rotation, Req(*BOB), Settings, ACCOUNT, USER)
    assert e.status == 409 and "already in progress" in e.message and e.extra["current_run"]["trigger"] == "schedule"
    assert not world.started


@pytest.mark.parametrize("status", ["ACTIVE", "DISABLED"])
def test_an_active_or_disabled_rotation_policy_cannot_be_approved_again(world, status):
    world.items[ROT] = _rotation(status, schedule_name="existing")
    e = _api_error(handler.approve_rotation_policy, Req(*CAROL), Settings, ACCOUNT, USER)
    assert e.status == 404 and not world.schedules and not world.audit


def test_a_full_rotation_policy_sequence_out_of_order(world):
    """Run before approval, approve, approve again, disable, run, approve: one schedule, no runs."""
    world.items[ROT] = _rotation()
    assert _api_error(handler.run_rotation, Req(*BOB), Settings, ACCOUNT, USER).status == 409
    assert handler.approve_rotation_policy(Req(*CAROL), Settings, ACCOUNT, USER)["status"] == "ACTIVE"
    assert _api_error(handler.approve_rotation_policy, Req(*DAVE), Settings, ACCOUNT, USER).status == 404
    assert handler.disable_rotation(Req(*BOB), Settings, ACCOUNT, USER)["status"] == "DISABLED"
    assert _api_error(handler.run_rotation, Req(*BOB), Settings, ACCOUNT, USER).status == 409
    assert _api_error(handler.approve_rotation_policy, Req(*DAVE), Settings, ACCOUNT, USER).status == 404
    assert len(world.schedules) == 1 and not world.started
    assert [e[1] for e in world.audit] == ["ROTATION_POLICY_APPROVED", "ROTATION_POLICY_DISABLED"]
