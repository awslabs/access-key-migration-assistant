# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A stopped workload is reported as stopped, scan status, Access Analyzer read errors."""
from api import handler
from collectors.inventory_model import build_key_profile
from remediation import aws_ops, steps
from fixtures import NOW

EC2_PLAN = {"plan_id": "abc123def456", "pattern": "EC2_INSTANCE_PROFILE", "account_id": "111122223333",
            "target": {"region": "us-east-1", "resource_arn": "arn:aws:ec2:us-east-1:111122223333:instance/i-0abc"},
            "validation_plan": {"health_alarms": ["a"]}}
ECS_PLAN = {"plan_id": "abc123def456", "pattern": "ECS_TASK_ROLE", "account_id": "111122223333",
            "target": {"region": "us-east-1", "resource_arn": "arn:aws:ecs:us-east-1:111122223333:service/c/reporter"}}


class _Ec2:
    def __init__(self, state, why=""):
        self.state, self.why = state, why

    def describe_instances(self, InstanceIds):
        return {"Reservations": [{"Instances": [{"InstanceId": InstanceIds[0], "State": {"Name": self.state},
                                                 "StateTransitionReason": self.why}]}]}


class _Ecs:
    def __init__(self, desired, running, status="ACTIVE"):
        self.svc = {"desiredCount": desired, "runningCount": running, "status": status}

    def describe_services(self, cluster, services):
        assert (cluster, services) == ("c", ["reporter"])
        return {"services": [self.svc]}


def test_workload_running_reads_ec2_and_ecs_state(monkeypatch):
    monkeypatch.setattr(aws_ops, "client", lambda sess, name, region=None: _Ec2("stopped", "User initiated (2026-11-18 17:06:12 GMT)"))
    st = aws_ops.workload_running(None, EC2_PLAN)
    assert st["checked"] and not st["running"] and "i-0abc is stopped (User initiated" in st["detail"]
    monkeypatch.setattr(aws_ops, "client", lambda sess, name, region=None: _Ec2("running"))
    assert aws_ops.workload_running(None, EC2_PLAN)["running"]
    monkeypatch.setattr(aws_ops, "client", lambda sess, name, region=None: _Ecs(0, 0))
    st = aws_ops.workload_running(None, ECS_PLAN)
    assert not st["running"] and "0 of 0 task(s)" in st["detail"]
    monkeypatch.setattr(aws_ops, "client", lambda sess, name, region=None: _Ecs(2, 2))
    assert aws_ops.workload_running(None, ECS_PLAN)["running"]
    # Lambda, and ECS ARNs without a cluster, have nothing to check.
    assert aws_ops.workload_running(None, {"pattern": "LAMBDA_EXECUTION_ROLE", "target": {}}) is None
    assert aws_ops.workload_running(None, dict(ECS_PLAN, target={"region": "us-east-1",
                                                                  "resource_arn": "arn:aws:ecs:us-east-1:1:service/reporter"})) is None


class _S:
    table_name, audit_table_name, approvals_topic_arn = "t", "a", None


def _health_with(monkeypatch, state, alarm="OK"):
    monkeypatch.setattr(steps, "discovery_session", lambda *a, **k: None)
    monkeypatch.setattr(steps, "alarm_states", lambda sess, region, names: [{"name": n, "state": alarm} for n in names])
    monkeypatch.setattr(steps, "invoke_health_lambda", lambda *a, **k: None)
    monkeypatch.setattr(steps, "workload_running", lambda sess, plan: state)
    return steps._health({"phase": "observation"}, _S, EC2_PLAN, "2026-11-19T00:00:00Z", False)[0]


def test_a_stopped_instance_fails_health_with_the_reason(monkeypatch):
    stopped = {"checked": True, "running": False, "detail": "Instance i-0abc is stopped (User initiated)."}
    h = _health_with(monkeypatch, stopped)
    assert not h["passed"] and h["detail"].startswith("The workload is not running: Instance i-0abc is stopped")
    assert h["workload_state"] == stopped
    assert _health_with(monkeypatch, {"checked": True, "running": True, "detail": "x"})["passed"]
    # A state that could not be read does not change the result.
    assert _health_with(monkeypatch, {"checked": False, "reason": "AccessDenied"})["passed"]
    assert not _health_with(monkeypatch, None, alarm="ALARM")["passed"]


def test_advice_after_reactivation_says_the_workload_was_stopped():
    obs = {"workload_state": {"checked": True, "running": False, "detail": "Instance i-0abc is stopped (User initiated)."}}
    msg = steps.reactivation_next_action(EC2_PLAN, None, obs)
    assert "was not running during the observation window: Instance i-0abc is stopped" in msg and "scheduler" in msg
    assert "instance is running" in steps.reactivation_next_action(EC2_PLAN, None, {})


def test_scan_status_reports_the_latest_scan(monkeypatch):
    from datetime import datetime, timezone

    class Sfn:
        def __init__(self, ex):
            self.ex = ex

        def list_executions(self, **kw):
            assert "statusFilter" not in kw and kw["maxResults"] == 1
            return {"executions": self.ex}

    class S:
        collection_state_machine_arn, table_name = "arn:sm", "t"

    t0, t1 = datetime(2026, 11, 19, 7, 0, tzinfo=timezone.utc), datetime(2026, 11, 19, 7, 6, tzinfo=timezone.utc)
    monkeypatch.setattr(handler.store, "get", lambda *a: None)  # no recorded result (an older scan)
    monkeypatch.setattr(handler, "aws", lambda name: Sfn([{"status": "SUCCEEDED", "startDate": t0, "stopDate": t1}]))
    r = handler.scan_status(None, S)
    assert r == {"status": "SUCCEEDED", "running": False, "started_at": "2026-11-19T07:00:00Z", "stopped_at": "2026-11-19T07:06:00Z"}
    monkeypatch.setattr(handler, "aws", lambda name: Sfn([{"status": "RUNNING", "startDate": t0}]))
    assert handler.scan_status(None, S)["running"]
    monkeypatch.setattr(handler, "aws", lambda name: Sfn([]))
    assert handler.scan_status(None, S) == {"status": None, "running": False}


def test_profile_keeps_why_the_analyzer_could_not_be_read():
    user = {"UserName": "u", "UserId": "AIDA", "Arn": "arn:aws:iam::111122223333:user/u", "CreateDate": "2025-01-01T00:00:00Z"}
    key = {"AccessKeyId": "AKIA4KSDEMOPAYMENTS1", "Status": "Active", "CreateDate": "2025-01-01T00:00:00Z"}
    p = build_key_profile("111122223333", user, key, {}, None, {"available": False, "findings": {}, "error": "AccessDenied"},
                          [], [], [], NOW)
    assert p["access_analyzer"]["error"] == "AccessDenied" and p["access_analyzer"]["available"] is False
