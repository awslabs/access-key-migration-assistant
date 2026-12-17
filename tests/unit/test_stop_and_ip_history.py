# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Stopping a run, closing stopped runs, earlier IP matches, ECS task ENIs, refused actions, per-workload advice."""
import pytest

from analysis.usage_model import build_usage
from api import handler
from correlation.network_model import carry_forward_matches, resolve_ecs_attachments
from remediation import reconcile, steps, stop
from remediation.policy_tools import add_observed_actions, denied_only_actions, drop_denied_only, observed_actions_policy
from fixtures import NOW, KEY

ECS_PLAN = {"plan_id": "abc123def456", "status": "EXECUTING", "key_id": "AKIAEXAMPLE1234567890", "key_id_masked": "AKIA...7890",
            "user_name": "payments-svc", "pattern": "ECS_TASK_ROLE", "execution_arn": "arn:aws:states:us-east-1:1:execution:access-key-migration-migration:x",
            "target": {"region": "us-east-1", "resource_arn": "arn:aws:ecs:us-east-1:111122223333:service/c/s"}}
WL = {"type": "ECS_UPDATE_SERVICE", "cluster": "c", "service": "s", "previous_task_definition": "arn:td:1", "new_task_definition": "arn:td:2"}


def _events(*types, wl=None):
    out = []
    for i, t in enumerate(types):
        d = {"stack": "access-key-migration-plan-abc123def456"} if t == "DEPLOY_ROLE_STARTED" else (wl if t == "WORKLOAD_UPDATED" else {})
        out.append({"event_type": t, "at": f"2026-11-19T10:{i:02d}:00Z", "details": d or {}})
    return out


# ---------------------------------------------------------------- stop / reconcile
def test_plan_id_comes_from_the_run_name_or_input():
    assert stop.plan_id_from_execution("migrate-abc123def456-20261119T102030") == "abc123def456"
    assert stop.plan_id_from_execution("other", {"plan_id": "abc123def456"}) == "abc123def456"
    assert stop.plan_id_from_execution("other", {"plan_id": "../x"}) is None
    assert stop.status_after("ABORTED") == "STOPPED" and stop.status_after("TIMED_OUT") == "FAILED"


def test_changes_so_far_lists_each_change_with_its_undo():
    ch = stop.changes_so_far(ECS_PLAN, _events("DEPLOY_ROLE_STARTED", "WORKLOAD_UPDATED", "KEY_DEACTIVATED", wl=WL))
    text = " ".join(c["change"] + " " + c["undo"] for c in ch)
    assert len(ch) == 3
    assert "delete-stack --stack-name access-key-migration-plan-abc123def456" in text
    assert "--task-definition arn:td:1" in text
    assert "update-access-key --user-name payments-svc --access-key-id AKIAEXAMPLE1234567890 --status Active" in text
    # Reactivated or rolled back: those changes are already undone.
    later = stop.changes_so_far(ECS_PLAN, _events("WORKLOAD_UPDATED", "WORKLOAD_ROLLED_BACK", "KEY_DEACTIVATED",
                                                  "KEY_REACTIVATED", wl=WL))
    assert later == []
    assert stop.changes_so_far(ECS_PLAN, []) == []


class _Db:
    """In-memory stand-in for the store functions stop.py uses, with DynamoDB's conditional-write behaviour."""

    def __init__(self, plan, approvals):
        self.items = {("PLAN#" + plan["plan_id"], "META"): dict(plan)}
        for a in approvals:
            self.items[("APPROVAL#" + a["approval_id"], "META")] = dict(a)
        self.audit = []

    def get(self, t, pk, sk):
        return self.items.get((pk, sk))

    def update_if_status(self, t, pk, sk, attrs, allowed):
        it = self.items.get((pk, sk))
        if not it or it.get("status") not in allowed:
            return False
        it.update(attrs)
        return True

    def query_gsi(self, t, pk, *a, **k):
        return [dict(v) for (p, s), v in self.items.items() if p.startswith("APPROVAL#") and v.get("GSI1PK", "APPROVALS#PENDING") == pk]

    def record(self, table, subject, event_type, actor, details=None, outcome="OK"):
        self.audit.append((subject, event_type, actor, outcome))

    def list_for(self, table, subject):
        return _events("DEPLOY_ROLE_STARTED")


def _patch(monkeypatch, db):
    for name in ("get", "update_if_status", "query_gsi"):
        monkeypatch.setattr(stop.store, name, getattr(db, name))
    monkeypatch.setattr(stop.audit, "record", db.record)
    monkeypatch.setattr(stop.audit, "list_for", db.list_for)


def test_close_run_frees_the_key_cancels_cards_and_is_idempotent(monkeypatch):
    db = _Db(ECS_PLAN, [{"approval_id": "a1", "plan_id": "abc123def456", "status": "PENDING", "subject": "abc123def456", "step": "DEPLOY_ROLE"},
                        {"approval_id": "a2", "plan_id": "ffffffffffff", "status": "PENDING", "subject": "ffffffffffff", "step": "DEPLOY_ROLE"}])
    _patch(monkeypatch, db)
    res = stop.close_run("t", "a", "abc123def456", "alice@example.com", "wrong service", "ABORTED")
    plan = db.items[("PLAN#abc123def456", "META")]
    assert res["closed"] and plan["status"] == "STOPPED" and res["cancelled_approvals"] == ["a1"]
    assert "CloudFormation stack access-key-migration-plan-abc123def456" in plan["next_action"] and plan["changes_at_stop"]
    assert db.items[("APPROVAL#a1", "META")]["status"] == "CANCELLED"
    assert db.items[("APPROVAL#a1", "META")]["GSI1PK"] == "APPROVALS#DONE"
    assert db.items[("APPROVAL#a2", "META")]["status"] == "PENDING"  # another plan's card is untouched
    assert ("abc123def456", "EXECUTION_STOPPED", "alice@example.com", "STOPPED") in db.audit
    again = stop.close_run("t", "a", "abc123def456", "system", "execution ended ABORTED", "ABORTED")
    assert not again["closed"] and again["status"] == "STOPPED"
    assert [e for e in db.audit if e[1] == "EXECUTION_STOPPED"].__len__() == 1


def test_close_run_leaves_finished_plans_alone(monkeypatch):
    db = _Db(dict(ECS_PLAN, status="NEEDS_ATTENTION"), [])
    _patch(monkeypatch, db)
    assert not stop.close_run("t", "a", "abc123def456", "system", "x", "FAILED")["closed"]
    assert db.items[("PLAN#abc123def456", "META")]["status"] == "NEEDS_ATTENTION"


class _S:
    table_name, audit_table_name, approvals_topic_arn = "t", "a", None
    migration_state_machine_arn = "arn:aws:states:us-east-1:1:stateMachine:access-key-migration-migration"
    rotation_state_machine_arn = "arn:aws:states:us-east-1:1:stateMachine:access-key-migration-rotation"
    enable_writes = True


def test_reconcile_closes_aborted_runs_and_ignores_others(monkeypatch):
    calls = []
    monkeypatch.setattr(reconcile.Settings, "load", classmethod(lambda cls: _S))
    monkeypatch.setattr(reconcile, "close_run", lambda *a: calls.append(a) or {"closed": True, "next_action": "n", "status": "STOPPED"})
    monkeypatch.setattr(reconcile, "notify", lambda *a: None)
    ev = {"detail": {"status": "ABORTED", "name": "migrate-abc123def456-20261119T102030",
                     "stateMachineArn": _S.migration_state_machine_arn, "input": "{}"}}
    assert reconcile.handler(ev, None)["closed"] and calls[0][2:] == ("abc123def456", "system",
                                                                      "execution migrate-abc123def456-20261119T102030 ended ABORTED", "ABORTED")
    assert reconcile.handler({"detail": {"status": "SUCCEEDED", "name": "migrate-abc123def456-x"}}, None) == {"ignored": "SUCCEEDED"}
    assert len(calls) == 1


def test_a_step_finishing_after_stop_does_not_reopen_the_plan(monkeypatch):
    stored = dict(ECS_PLAN, status="STOPPED", next_action="The run was stopped.")
    written, audited = {}, []
    monkeypatch.setattr(steps.store, "get", lambda t, pk, sk: stored)
    monkeypatch.setattr(steps.store, "update_attrs", lambda t, pk, sk, d: written.update(d))
    monkeypatch.setattr(steps.audit, "record", lambda *a, **k: audited.append(a[2]))
    steps._set_status(_S, "abc123def456", "OBSERVING", deactivated_at="x")
    assert "status" not in written and written["changed_after_stop"] and "OBSERVING" in written["next_action"]
    assert audited == ["STEP_FINISHED_AFTER_STOP"]


class _Req:
    user, groups = "alice@example.com", {"access-key-migration-operators"}

    def __init__(self, body):
        self.body = body


def test_stop_endpoint_stops_the_run_then_closes_the_plan(monkeypatch):
    stopped, closed = [], []

    class Sfn:
        def stop_execution(self, **kw):
            stopped.append(kw)

    monkeypatch.setattr(handler.store, "get", lambda t, pk, sk: dict(ECS_PLAN))
    monkeypatch.setattr(handler, "aws", lambda name: Sfn())
    monkeypatch.setattr(handler.stop, "close_run", lambda *a: closed.append(a) or {"closed": True, "status": "STOPPED", "changes": []})
    with pytest.raises(handler.ApiError) as e:
        handler.stop_plan(_Req({}), _S, "abc123def456")
    assert e.value.status == 400 and not stopped
    r = handler.stop_plan(_Req({"reason": "wrong service"}), _S, "abc123def456")
    assert r["stopped_execution"] and stopped[0]["executionArn"] == ECS_PLAN["execution_arn"]
    assert "alice@example.com: wrong service" in stopped[0]["cause"] and closed[0][2:] == ("abc123def456", "alice@example.com",
                                                                                         "wrong service", "ABORTED")
    monkeypatch.setattr(handler.store, "get", lambda t, pk, sk: dict(ECS_PLAN, status="COMPLETED"))
    with pytest.raises(handler.ApiError) as e:
        handler.stop_plan(_Req({"reason": "x"}), _S, "abc123def456")
    assert e.value.status == 409


# ---------------------------------------------------------------- earlier IP matches
INSTANCE = "arn:aws:ec2:us-east-1:111122223333:instance/i-0abc"
OLD, NEW = "198.51.100.10", "198.51.100.20"


def _known(arn=INSTANCE, **kw):
    return {"class": "KNOWN_PUBLIC", "resource_type": "EC2_INSTANCE", "resource_arn": arn, "workload_class": "EC2", "scope": "PUBLIC", **kw}


def test_old_public_ip_keeps_its_match_after_a_stop_and_start():
    callers = [{"source_ip": OLD, "first_seen": "2026-11-17T08:00:00Z", "last_seen": "2026-11-18T22:30:00Z"},
               {"source_ip": NEW, "first_seen": "2026-11-19T09:00:00Z", "last_seen": "2026-11-19T10:00:00Z"}]
    now_matches = {OLD: {"class": "PUBLIC_UNMAPPED"}, NEW: _known()}
    prev = {OLD: _known(verified_at="2026-11-18T20:10:00Z")}  # last scan before the stop
    out = carry_forward_matches(now_matches, callers, prev, "2026-11-18T20:10:00Z", "2026-11-19T10:30:00Z")
    assert out[OLD]["class"] == "KNOWN_PUBLIC" and out[OLD]["from_earlier_scan"] and out[OLD]["resource_arn"] == INSTANCE
    assert out[OLD]["verified_at"] == "2026-11-18T20:10:00Z" and out[OLD]["current_ips"] == [NEW]
    assert out[NEW]["verified_at"] == "2026-11-19T10:30:00Z" and not out[NEW].get("from_earlier_scan")


def test_old_ip_match_is_dropped_when_calls_continue_after_it_was_last_verified():
    # Calls from the old address went on after the resource moved: they may not be the resource's.
    callers = [{"source_ip": OLD, "first_seen": "2026-11-17T08:00:00Z", "last_seen": "2026-11-19T10:00:00Z"},
               {"source_ip": NEW, "first_seen": "2026-11-19T09:00:00Z", "last_seen": "2026-11-19T10:00:00Z"}]
    out = carry_forward_matches({OLD: {"class": "PUBLIC_UNMAPPED"}, NEW: _known()}, callers,
                                {OLD: _known(verified_at="2026-11-18T20:10:00Z")}, None, "2026-11-19T10:30:00Z")
    assert out[OLD] == {"class": "PUBLIC_UNMAPPED"}
    # Every call within the verified period is enough on its own, even if the resource is gone now.
    callers = [{"source_ip": OLD, "first_seen": "2026-11-17T08:00:00Z", "last_seen": "2026-11-18T19:00:00Z"}]
    out = carry_forward_matches({OLD: {"class": "PUBLIC_UNMAPPED"}}, callers, {OLD: _known()}, "2026-11-18T20:10:00Z",
                                "2026-11-19T10:30:00Z")
    assert out[OLD]["from_earlier_scan"] and out[OLD]["verified_at"] == "2026-11-18T20:10:00Z"
    # No earlier match: nothing to carry.
    assert carry_forward_matches({OLD: {"class": "PUBLIC_UNMAPPED"}}, callers, {}, None, "x")[OLD]["class"] == "PUBLIC_UNMAPPED"


def test_ecs_task_public_ip_points_at_the_service_not_the_attachment():
    svc = "arn:aws:ecs:us-east-1:111122223333:service/c/reporter"
    idx = {"203.0.113.5": {"resource_type": "ECS_TASK_ENI", "resource_arn": "arn:aws:ecs:us-east-1:111122223333:attachment/1a2b",
                           "workload_class": "ECS", "eni_id": "eni-1", "scope": "PUBLIC"},
           "203.0.113.6": {"resource_type": "ECS_TASK_ENI", "resource_arn": "arn:aws:ecs:us-east-1:111122223333:attachment/9z",
                           "workload_class": "ECS", "eni_id": "eni-2", "scope": "PUBLIC"}}
    out = resolve_ecs_attachments(idx, {"eni-1": {"resource_arn": svc, "workload_class": "ECS_FARGATE", "task_arn": "arn:task/1"}})
    assert out["203.0.113.5"]["resource_arn"] == svc and out["203.0.113.5"]["workload_class"] == "ECS_FARGATE"
    assert out["203.0.113.5"]["scope"] == "PUBLIC" and out["203.0.113.5"]["attachment_arn"].endswith("attachment/1a2b")
    assert out["203.0.113.6"]["resource_type"] == "ECS_TASK_ENI"  # standalone task: unchanged


# ---------------------------------------------------------------- refused actions
def test_usage_marks_actions_whose_every_call_was_refused():
    row = {"key_id": KEY, "awsregion": "us-east-1", "c_30": "4", "c_90": "4", "errors": "4", "first_seen": "a", "last_seen": "b"}
    breakdown = [dict(row, eventsource="tag.amazonaws.com", eventname="GetResources", denied="4"),
                 dict(row, eventsource="s3.amazonaws.com", eventname="PutObject", denied="1")]
    acts = {(a["service"], a["action"]): a for a in build_usage([KEY], [], breakdown, [], [], [30, 90], NOW)[KEY]["windows"]["30"]["actions"]}
    assert acts[("tag.amazonaws.com", "GetResources")]["denied_only"] is True
    assert acts[("s3.amazonaws.com", "PutObject")]["denied_only"] is False and acts[("s3.amazonaws.com", "PutObject")]["denied"] == 1


def test_refused_actions_are_left_out_of_the_policy():
    observed = [{"service": "tag.amazonaws.com", "action": "GetResources", "count": 4, "denied": 4, "denied_only": True},
                {"service": "s3.amazonaws.com", "action": "PutObject", "count": 9, "denied": 1, "denied_only": False}]
    generated = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["tag:GetResources", "s3:ListBucket"], "Resource": "*"},
        {"Effect": "Allow", "Action": "tag:GetResources", "Resource": "*"}]}
    assert denied_only_actions(observed) == {"tag:GetResources": ["tag.amazonaws.com:GetResources"]}
    doc, dropped = drop_denied_only(generated, observed)
    assert dropped == ["tag:GetResources"] and doc["Statement"] == [{"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": "*"}]
    doc, added = add_observed_actions(doc, observed)
    assert [a["action"] for a in added] == ["s3:PutObject"]
    fallback = observed_actions_policy(observed)
    assert [a for s in fallback["Statement"] for a in s["Action"]] == ["s3:PutObject"]
    # An action that some calls needed and got is kept, even if another event mapping to it was refused.
    mixed = observed + [{"service": "tag.amazonaws.com", "action": "GetResources", "count": 2}]
    assert denied_only_actions(mixed) == {}


# ---------------------------------------------------------------- per-workload advice
def test_reactivation_advice_matches_the_workload():
    lam = steps.reactivation_next_action({"pattern": "LAMBDA_EXECUTION_ROLE"})
    ecs = steps.reactivation_next_action(ECS_PLAN, WL)
    ec2 = steps.reactivation_next_action({"pattern": "EC2_INSTANCE_PROFILE", "requires_code_change": True})
    assert "previous function code" in lam
    assert "--task-definition arn:td:1" in ecs and "function" not in ecs
    assert "instance is running" in ec2 and "function" not in ec2
