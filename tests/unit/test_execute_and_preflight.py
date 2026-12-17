# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Preflight re-checks PassRole against the latest scan; Execute cannot start two runs of one plan (AWS stubbed)."""
import pytest

from api import handler
from remediation import steps
from remediation.plan_model import assemble_plan, content_sha256, normalize_target
from fixtures import profile

BOUNDARY = "arn:aws:iam::111122223333:policy/AccessKeyMigrationWorkloadBoundary"
POLICY = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::payments/*"}]}


def _plan(usage=None):
    bundle = {"profile": profile(), "recommendation": {"label": "ACTIVE_DEPENDENCY_OBSERVED", "evidence_completeness": 85},
              "correlation": {}, "usage": usage or {}}
    target = normalize_target({"resource_arn": "arn:aws:ecs:us-east-1:111122223333:service/payments/payments-api",
                               "workload_class": "ECS_FARGATE", "health_alarms": ["payments-api-5xx"]})
    plan = assemble_plan("abc123def456", "alice", bundle, target, POLICY, "generated", [], "PASS",
                         {"partition": "aws", "permissions_boundary_arn": BOUNDARY},
                         {"task_definition": {"taskDefinitionArn": "arn:td:1", "family": "p", "containerDefinitions": [{"name": "a"}]}},
                         existing_policy=POLICY)
    for g in plan["gates"]:
        g["passed"] = True  # as if the owner had reviewed it
    return plan


class Settings:
    table_name, audit_table_name, enable_writes = "t", "a", True
    migration_state_machine_arn, approvals_topic_arn = "arn:sm", None
    allowed_patterns = ["LAMBDA_EXECUTION_ROLE", "ECS_TASK_ROLE"]
    partition = "aws"


def test_preflight_blocks_on_role_passing_call_seen_after_review(monkeypatch):
    plan = _plan()
    assert {g["name"]: g for g in plan["gates"]}["PASSROLE_COVERED"]["passed"]
    later_scan = {"windows": {"180": {"actions": [{"service": "ec2.amazonaws.com", "action": "RunInstances", "count": 1}]}}}
    status = {}
    monkeypatch.setattr(steps.store, "get", lambda t, pk, sk: plan)
    monkeypatch.setattr(steps.store, "key_bundle", lambda t, k: {"profile": profile(), "usage": later_scan})
    monkeypatch.setattr(steps.store, "update_attrs", lambda t, pk, sk, d: status.update(d))
    monkeypatch.setattr(steps.audit, "record", lambda *a, **k: None)
    monkeypatch.setattr(steps.store, "query_gsi", lambda *a, **k: [])
    monkeypatch.setattr(steps, "discovery_session", lambda *a, **k: None)
    monkeypatch.setattr(steps, "workload_boundary", lambda sess, name: BOUNDARY)  # boundary tag
    monkeypatch.setattr(steps, "alarm_states", lambda sess, region, names: [{"name": n, "state": "OK"} for n in names])
    with pytest.raises(steps.GateFailed, match="PASSROLE_COVERED"):
        steps.preflight({"plan_id": "abc123def456"}, Settings)
    assert status["status"] == "BLOCKED" and [g["name"] for g in status["blocked_gates"]] == ["PASSROLE_COVERED"]


def test_execute_claims_the_plan_once(monkeypatch):
    plan = _plan()
    stored = {"status": "READY_FOR_REVIEW"}
    started = []

    def update_if_status(t, pk, sk, attrs, allowed):  # what DynamoDB's condition does
        if stored["status"] not in allowed:
            return False
        stored.update(attrs)
        return True

    class Sfn:
        def start_execution(self, **kw):
            started.append(kw["name"])
            return {"executionArn": "arn:exec:" + kw["name"]}

    class Req:
        user = "bob@example.com"

    # Both requests read the plan before either one has written anything.
    monkeypatch.setattr(handler.store, "get", lambda t, pk, sk: dict(plan, status="READY_FOR_REVIEW"))
    monkeypatch.setattr(handler.store, "update_if_status", update_if_status)
    monkeypatch.setattr(handler.store, "query_gsi", lambda *a, **k: [])
    monkeypatch.setattr(handler.store, "update_attrs", lambda t, pk, sk, d: stored.update(d))
    monkeypatch.setattr(handler.audit, "record", lambda *a, **k: None)
    monkeypatch.setattr(handler, "aws", lambda name: Sfn())
    handler.execute_plan(Req(), Settings, "abc123def456")
    with pytest.raises(handler.ApiError) as err:
        handler.execute_plan(Req(), Settings, "abc123def456")
    assert err.value.status == 409 and len(started) == 1 and stored["status"] == "EXECUTION_STARTED"


def test_execute_releases_the_claim_if_the_run_cannot_start(monkeypatch):
    plan = _plan()
    stored = {"status": "BLOCKED"}

    class Sfn:
        def start_execution(self, **kw):
            raise RuntimeError("throttled")

    class Req:
        user = "bob@example.com"

    monkeypatch.setattr(handler.store, "get", lambda t, pk, sk: dict(plan, status="BLOCKED"))
    monkeypatch.setattr(handler.store, "update_if_status", lambda t, pk, sk, attrs, allowed: stored.update(attrs) or True)
    monkeypatch.setattr(handler.store, "query_gsi", lambda *a, **k: [])
    monkeypatch.setattr(handler.store, "update_attrs", lambda t, pk, sk, d: stored.update(d))
    monkeypatch.setattr(handler, "aws", lambda name: Sfn())
    with pytest.raises(RuntimeError):
        handler.execute_plan(Req(), Settings, "abc123def456")
    assert stored["status"] == "BLOCKED"


def test_scan_refuses_while_one_is_running(monkeypatch):
    from datetime import datetime, timezone
    running, started = [], []

    class Sfn:
        def list_executions(self, **kw):
            assert kw["statusFilter"] == "RUNNING"
            return {"executions": running}

        def start_execution(self, **kw):
            started.append(kw)
            when = datetime(2026, 11, 17, 20, 35, 52, tzinfo=timezone.utc)
            running.append({"startDate": when})
            return {"executionArn": "arn:exec:1", "startDate": when}

    class Req:
        user = "bob@example.com"

    class ScanSettings:
        audit_table_name, collection_state_machine_arn = "a", "arn:sm:collection"

    monkeypatch.setattr(handler.audit, "record", lambda *a, **k: None)
    monkeypatch.setattr(handler, "aws", lambda name: Sfn())
    assert handler.scan(Req(), ScanSettings) == {"execution_arn": "arn:exec:1", "started_at": "2026-11-17T20:35:52Z"}
    with pytest.raises(handler.ApiError) as err:
        handler.scan(Req(), ScanSettings)
    # The dashboard shows both times in local time from started_at; the message says UTC for other API clients.
    assert err.value.status == 409 and err.value.extra == {"started_at": "2026-11-17T20:35:52Z"}
    assert "2026-11-17 20:35:52 UTC" in err.value.message and len(started) == 1


def test_no_plan_or_rotation_for_a_deleted_key(monkeypatch):
    started = []

    class Sfn:
        def start_execution(self, **kw):
            started.append(kw)
            return {"executionArn": "arn:exec"}

    class Req:
        user = "bob@example.com"
        body = {"key_id": profile()["key_id"], "target": {}, "secret_arn": "arn:aws:secretsmanager:us-east-1:1:secret:x",
                "interval_days": 90, "consumers": []}

    class S2:
        table_name, audit_table_name, plan_state_machine_arn, enable_writes = "t", "a", "arn:sm:plan", True
        allowed_patterns = ["LAMBDA_EXECUTION_ROLE", "MANAGED_ROTATION"]

    gone = {"profile": {"key_id": Req.body["key_id"], "present": False, "status": "NotFound",
                        "removed_at": "2026-11-18T05:51:55Z"}}
    monkeypatch.setattr(handler.store, "key_bundle", lambda t, k: gone)
    monkeypatch.setattr(handler.audit, "record", lambda *a, **k: None)
    monkeypatch.setattr(handler, "aws", lambda name: Sfn())
    for fn in (handler.create_plan, handler.create_rotation_policy):
        with pytest.raises(handler.ApiError) as err:
            fn(Req(), S2)
        assert err.value.status == 409 and "no longer exists" in err.value.message and "2026-11-18" in err.value.message
    assert started == []


def _lambda_plan(chains=None, alarms=None):
    bundle = {"profile": profile(), "recommendation": {"label": "ACTIVE_DEPENDENCY_OBSERVED", "evidence_completeness": 85},
              "correlation": {}, "usage": {}, "sts": {"chains": chains or []}}
    target = normalize_target({"resource_arn": "arn:aws:lambda:us-east-1:111122223333:function:reporter",
                               "workload_class": "LAMBDA", "health_alarms": alarms or []})
    plan = assemble_plan("abc123def456", "alice", bundle, target, POLICY, "generated", [], "PASS", {"partition": "aws"},
                         {"existing_role_name": "reporter-exec",
                          "existing_role_arn": "arn:aws:iam::111122223333:role/service/reporter-exec"},
                         existing_policy=POLICY)
    return plan


def test_preflight_blocks_on_a_missing_alarm(monkeypatch):
    plan = _plan()
    for g in plan["gates"]:
        g["passed"] = True
    status = {}
    monkeypatch.setattr(steps.store, "get", lambda t, pk, sk: plan)
    monkeypatch.setattr(steps.store, "key_bundle", lambda t, k: {"profile": profile(), "usage": {}})
    monkeypatch.setattr(steps.store, "update_attrs", lambda t, pk, sk, d: status.update(d))
    monkeypatch.setattr(steps.audit, "record", lambda *a, **k: None)
    monkeypatch.setattr(steps.store, "query_gsi", lambda *a, **k: [])
    monkeypatch.setattr(steps, "discovery_session", lambda *a, **k: None)
    monkeypatch.setattr(steps, "workload_boundary", lambda sess, name: BOUNDARY)  # boundary tag
    monkeypatch.setattr(steps, "alarm_states", lambda sess, region, names: [{"name": n, "state": "MISSING"} for n in names])
    with pytest.raises(steps.GateFailed, match="HEALTH_SIGNALS"):
        steps.preflight({"plan_id": "abc123def456"}, Settings)
    assert [g["name"] for g in status["blocked_gates"]] == ["HEALTH_SIGNALS"]


def test_cutover_waits_for_the_assumed_role_to_trust_the_workload(monkeypatch):
    chains = [{"issuing_api": "AssumeRole", "role_arn": "arn:aws:iam::111122223333:role/reports", "in_scope": True,
               "sessions_issued": 96}]
    plan = _lambda_plan(chains)
    assert plan["workload_role_arn"] == "arn:aws:iam::111122223333:role/service/reporter-exec"
    seen, audits = [], []

    class S(Settings):
        partition = "aws"

    def check(sess, role_arn, principal, partition):
        seen.append((role_arn, principal))
        return {"role_arn": role_arn, "checked": True, "trusted": False, "reason": "trust policy does not name it"}

    monkeypatch.setattr(steps.store, "get", lambda t, pk, sk: plan)
    monkeypatch.setattr(steps.audit, "record", lambda *a, **k: audits.append(a[2]))
    monkeypatch.setattr(steps, "discovery_session", lambda *a, **k: None)
    monkeypatch.setattr(steps, "workload_boundary", lambda sess, name: BOUNDARY)  # boundary tag
    monkeypatch.setattr(steps, "role_trust_check", check)
    ctx = {"plan_id": "abc123def456"}
    with pytest.raises(steps.ValidationFailed, match="reports"):
        steps.mark_cutover(ctx, S)
    assert seen == [("arn:aws:iam::111122223333:role/reports", plan["workload_role_arn"])]
    assert "cutover_at" not in ctx and audits == ["ROLE_TRUST_CHECK"]
    monkeypatch.setattr(steps, "role_trust_check", lambda *a: {"role_arn": a[1], "checked": True, "trusted": True,
                                                               "reason": "trusted via the role itself"})
    steps.mark_cutover(ctx, S)
    assert ctx["cutover_at"] and ctx["role_trust"]["passed"]


def test_validation_needs_the_function_to_have_run_without_errors(monkeypatch):
    plan = _lambda_plan(alarms=[])
    calls = []

    def metrics(sess, region, fn, since, require_invocations):
        calls.append((fn, since, require_invocations))
        return {"function": "reporter", "since": since, "require_invocations": require_invocations,
                "errors": 0, "invocations": 0}

    monkeypatch.setattr(steps.store, "get", lambda t, pk, sk: plan)
    monkeypatch.setattr(steps.audit, "record", lambda *a, **k: None)
    monkeypatch.setattr(steps.store, "query_gsi", lambda *a, **k: [])
    monkeypatch.setattr(steps, "discovery_session", lambda *a, **k: None)
    monkeypatch.setattr(steps, "workload_boundary", lambda sess, name: BOUNDARY)  # boundary tag
    monkeypatch.setattr(steps, "alarm_states", lambda *a: [])
    monkeypatch.setattr(steps, "invoke_health_lambda", lambda *a: None)
    monkeypatch.setattr(steps, "lambda_metrics", metrics)
    monkeypatch.setattr(steps, "key_used_since", lambda *a: [])
    ctx = {"plan_id": "abc123def456", "cutover_at": "2026-11-17T10:00:00Z", "regions": ["us-east-1"]}
    with pytest.raises(steps.ValidationFailed, match="has not run since"):
        steps.validate(ctx, Settings)
    assert calls == [("arn:aws:lambda:us-east-1:111122223333:function:reporter", "2026-11-17T10:00:00Z", True)]


def test_delete_needs_a_run_during_observation(monkeypatch):
    plan = _lambda_plan()
    monkeypatch.setattr(steps.store, "get", lambda t, pk, sk: plan)
    ctx = {"plan_id": "abc123def456", "approvals": {"delete": {"decision": "APPROVED", "approver": "carol"}},
           "observation": {"done": True, "healthy": True, "invocations": 0}}
    with pytest.raises(steps.GateFailed, match="did not run during the observation window"):
        steps.delete_key(ctx, Settings)


def test_execute_refuses_a_second_plan_for_the_same_key(monkeypatch):
    plan = _plan()
    running = {"plan_id": "0123456789ab", "key_id": plan["key_id"], "status": "OBSERVING"}

    class Req:
        user = "bob@example.com"

    monkeypatch.setattr(handler.store, "get", lambda t, pk, sk: dict(plan, status="READY_FOR_REVIEW"))
    monkeypatch.setattr(handler.store, "query_gsi", lambda *a, **k: [running, dict(running, plan_id="ffffffffffff", status="FAILED")])
    monkeypatch.setattr(handler.store, "update_if_status", lambda *a: pytest.fail("must not claim the plan"))
    with pytest.raises(handler.ApiError) as err:
        handler.execute_plan(Req(), Settings, "abc123def456")
    assert err.value.status == 409 and "0123456789ab" in err.value.message and "ffffffffffff" not in err.value.message


def test_execute_refuses_a_pattern_this_deployment_does_not_enable(monkeypatch):
    plan = _plan()  # ECS_TASK_ROLE

    class LambdaOnly(Settings):
        allowed_patterns = ["LAMBDA_EXECUTION_ROLE"]

    class Req:
        user = "bob@example.com"

    monkeypatch.setattr(handler.store, "get", lambda t, pk, sk: dict(plan, status="READY_FOR_REVIEW"))
    monkeypatch.setattr(handler.store, "update_if_status", lambda *a: pytest.fail("must not claim the plan"))
    with pytest.raises(handler.ApiError) as err:
        handler.execute_plan(Req(), LambdaOnly, "abc123def456")
    assert err.value.status == 409 and "PATTERN_ENABLED" in err.value.message


def test_preflight_blocks_when_another_plan_for_the_key_is_running(monkeypatch):
    plan = _plan()
    for g in plan["gates"]:
        g["passed"] = True
    status = {}
    monkeypatch.setattr(steps.store, "get", lambda t, pk, sk: plan)
    monkeypatch.setattr(steps.store, "key_bundle", lambda t, k: {"profile": profile(), "usage": {}})
    monkeypatch.setattr(steps.store, "update_attrs", lambda t, pk, sk, d: status.update(d))
    monkeypatch.setattr(steps.store, "query_gsi", lambda *a, **k: [
        {"plan_id": "0123456789ab", "key_id": plan["key_id"], "status": "EXECUTING"}, dict(plan, status="EXECUTION_STARTED")])
    monkeypatch.setattr(steps.audit, "record", lambda *a, **k: None)
    monkeypatch.setattr(steps, "discovery_session", lambda *a, **k: None)
    monkeypatch.setattr(steps, "workload_boundary", lambda sess, name: BOUNDARY)  # boundary tag
    monkeypatch.setattr(steps, "alarm_states", lambda sess, region, names: [{"name": n, "state": "OK"} for n in names])
    with pytest.raises(steps.GateFailed, match="ONE_PLAN_PER_KEY"):
        steps.preflight({"plan_id": "abc123def456"}, Settings)
    assert [g["name"] for g in status["blocked_gates"]] == ["ONE_PLAN_PER_KEY"]


def test_rotation_refused_unless_enabled(monkeypatch):
    class Req:
        user = "bob@example.com"
        body = {"key_id": profile()["key_id"]}

    with pytest.raises(handler.ApiError) as err:
        handler.create_rotation_policy(Req(), Settings)
    assert err.value.status == 409 and "not enabled" in err.value.message


def test_reactivation_tells_a_lambda_owner_to_redeploy(monkeypatch):
    plan = _lambda_plan()
    calls, status, audits, notes = [], {}, [], []

    class Iam:
        def update_access_key(self, **kw):
            calls.append(kw)

    monkeypatch.setattr(steps.store, "get", lambda t, pk, sk: plan)
    monkeypatch.setattr(steps.store, "update_attrs", lambda t, pk, sk, d: status.update(d))
    monkeypatch.setattr(steps.audit, "record", lambda *a, **k: audits.append(a))
    monkeypatch.setattr(steps, "remediation_session", lambda *a, **k: None)
    monkeypatch.setattr(steps, "client", lambda sess, name, *a: Iam())
    monkeypatch.setattr(steps, "notify", lambda topic, subject, body: notes.append(body))
    steps.reactivate_key({"plan_id": "abc123def456", "observation": {"detail": "Function f had 3 error(s)"}}, Settings)
    assert calls[0]["Status"] == "Active" and status["status"] == "NEEDS_ATTENTION"
    assert "Redeploy the previous function code" in status["next_action"] and "Redeploy the previous function code" in notes[0]
    assert "3 error(s)" in notes[0] and audits[0][4]["next_action"] == status["next_action"]


def test_plan_refuses_a_health_check_lambda_the_workflow_cannot_invoke(monkeypatch):
    started = []

    class Sfn:
        def start_execution(self, **kw):
            started.append(kw)
            return {"executionArn": "arn:exec"}

    def req(arn):
        class Req:
            user = "bob@example.com"
            body = {"key_id": profile()["key_id"], "target": {"health_check_lambda_arn": arn}}
        return Req()

    class S2:
        table_name, audit_table_name, plan_state_machine_arn = "t", "a", "arn:sm:plan"

    monkeypatch.setattr(handler.store, "key_bundle", lambda t, k: {"profile": profile()})
    monkeypatch.setattr(handler.audit, "record", lambda *a, **k: None)
    monkeypatch.setattr(handler, "aws", lambda name: Sfn())
    with pytest.raises(handler.ApiError) as err:
        handler.create_plan(req("arn:aws:lambda:us-east-1:111122223333:function:anything"), S2)
    assert err.value.status == 400 and started == []
    handler.create_plan(req("arn:aws:lambda:us-east-1:111122223333:function:access-key-migration-health-demo-ecs"), S2)
    assert len(started) == 1


# --- plan stack: a failed create must be found, explained and cleaned up -------------------------------------------

DENIED = ("User: arn:aws:sts::111122223333:assumed-role/AccessKeyMigrationRemediationRole/access-key-migration-migrate is not authorized "
          "to perform: iam:GetRole on resource: role access-key-migration-payments-api-abc123de")
STACK_EVENTS = [  # newest first, as CloudFormation returns them (the sandbox failure of 18 Nov 2026)
    {"LogicalResourceId": "access-key-migration-plan-abc123def456", "ResourceType": "AWS::CloudFormation::Stack",
     "ResourceStatus": "DELETE_FAILED", "ResourceStatusReason": "The following resource(s) failed to delete: [AccessKeyMigrationRole]."},
    {"LogicalResourceId": "AccessKeyMigrationRole", "ResourceType": "AWS::IAM::Role", "ResourceStatus": "DELETE_FAILED",
     "PhysicalResourceId": "access-key-migration-payments-api-abc123de", "ResourceStatusReason": "not authorized to perform: iam:DeleteRole"},
    {"LogicalResourceId": "AccessKeyMigrationRole", "ResourceType": "AWS::IAM::Role", "ResourceStatus": "DELETE_IN_PROGRESS",
     "PhysicalResourceId": "access-key-migration-payments-api-abc123de"},
    {"LogicalResourceId": "AccessKeyMigrationRole", "ResourceType": "AWS::IAM::Role", "ResourceStatus": "CREATE_FAILED",
     "PhysicalResourceId": "access-key-migration-payments-api-abc123de", "ResourceStatusReason": DENIED},
    {"LogicalResourceId": "AccessKeyMigrationRole", "ResourceType": "AWS::IAM::Role", "ResourceStatus": "CREATE_IN_PROGRESS",
     "PhysicalResourceId": ""},
]


def _client_error(code, message=None):
    class Err(steps.ClientError):
        def __init__(self):
            self.response = {"Error": {"Code": code, "Message": message or code}}

        def __str__(self):
            return self.response["Error"]["Message"]
    return Err()


class FakeCfn:
    def __init__(self, status, events=(), describe_error=None):
        self.status, self.events, self.describe_error, self.deleted, self.created = status, list(events), describe_error, [], []

    def describe_stacks(self, StackName):
        if self.describe_error:
            raise self.describe_error
        return {"Stacks": [{"StackStatus": self.status, "StackId": "arn:aws:cloudformation:stack/" + StackName + "/id"}]}

    def describe_stack_events(self, StackName):
        return {"StackEvents": self.events}

    def delete_stack(self, StackName, RetainResources=None):
        self.deleted.append((StackName, RetainResources))

    def create_stack(self, **kw):
        self.created.append(kw)
        return {"StackId": "arn:aws:cloudformation:us-east-1:111122223333:stack/" + kw["StackName"] + "/uuid-1"}


class FakeIam:
    def __init__(self, existing=(), error=None):
        self.existing, self.error = set(existing), error

    def get_role(self, RoleName):
        if self.error:
            raise _client_error(self.error)
        if RoleName in self.existing:
            return {"Role": {"RoleName": RoleName}}
        raise _client_error("NoSuchEntity")


def _check(monkeypatch, cfn, iam=None, ctx_stack=None):
    audits = []
    monkeypatch.setattr(steps, "remediation_session", lambda *a, **k: None)
    monkeypatch.setattr(steps, "client", lambda sess, service, region=None: {"cloudformation": cfn, "iam": iam}[service])
    monkeypatch.setattr(steps.audit, "record", lambda *a, **k: audits.append((a, k)))
    ctx = {"plan_id": "abc123def456", "account_id": "111122223333", "region": "us-east-1",
           "stack": ctx_stack or {"name": "access-key-migration-plan-abc123def456", "id": "arn:stack/access-key-migration-plan-abc123def456/uuid-1",
                                  "done": False}}
    return ctx, audits


def test_failed_create_is_explained_and_the_empty_stack_removed(monkeypatch):
    cfn = FakeCfn("DELETE_FAILED", STACK_EVENTS)
    ctx, audits = _check(monkeypatch, cfn, FakeIam())
    with pytest.raises(steps.ValidationFailed) as err:
        steps.check_stack(ctx, Settings)
    msg = str(err.value)
    assert "ended in DELETE_FAILED" in msg and "First failure: AccessKeyMigrationRole: User:" in msg and "iam:GetRole" in msg
    assert "never created" in msg
    assert cfn.deleted == [("arn:stack/access-key-migration-plan-abc123def456/uuid-1", ["AccessKeyMigrationRole"])]
    (args, kw), = audits
    assert args[2] == "PLAN_STACK_CLEANUP" and args[4]["removed"] and kw["outcome"] == "OK"


def test_failed_stack_is_left_alone_when_a_resource_may_still_exist(monkeypatch):
    for iam in (FakeIam(existing={"access-key-migration-payments-api-abc123de"}), FakeIam(error="AccessDenied")):
        cfn = FakeCfn("DELETE_FAILED", STACK_EVENTS)
        ctx, audits = _check(monkeypatch, cfn, iam)
        with pytest.raises(steps.ValidationFailed, match="may still exist: AccessKeyMigrationRole .access-key-migration-payments-api-abc123de."):
            steps.check_stack(ctx, Settings)
        assert cfn.deleted == [] and audits[0][1]["outcome"] == "FAILED"


def test_stack_check_waits_while_cloudformation_is_still_deleting(monkeypatch):
    for status in ("CREATE_IN_PROGRESS", "DELETE_IN_PROGRESS", "ROLLBACK_IN_PROGRESS"):
        ctx, audits = _check(monkeypatch, FakeCfn(status))
        out = steps.check_stack(ctx, Settings)
        assert out["stack"]["done"] is False and out["stack"]["status"] == status and audits == []


def test_stack_deleted_after_a_failed_create_is_reported(monkeypatch):
    gone = _client_error("ValidationError", "Stack with id access-key-migration-plan-abc123def456 does not exist")
    ctx, _ = _check(monkeypatch, FakeCfn("x", describe_error=gone), ctx_stack={"name": "access-key-migration-plan-abc123def456", "done": False})
    with pytest.raises(steps.ValidationFailed, match="ended in DELETE_COMPLETE"):
        steps.check_stack(ctx, Settings)
    ctx, _ = _check(monkeypatch, FakeCfn("x", describe_error=_client_error("Throttling", "Rate exceeded")))
    with pytest.raises(steps.ClientError):
        steps.check_stack(ctx, Settings)


def test_deploy_keeps_the_stack_id_so_a_deleted_stack_can_still_be_read(monkeypatch):
    cfn = FakeCfn("CREATE_IN_PROGRESS")
    plan = {"plan_id": "abc123def456", "account_id": "111122223333", "target": {"region": "us-east-1"},
            "cfn_template": {"Resources": {}}}
    plan["approved_content_sha256"] = content_sha256(plan)  # recorded by the planner; checked before the stack is created
    monkeypatch.setattr(steps.store, "get", lambda t, pk, sk: plan)
    _check(monkeypatch, cfn)
    ctx = steps.deploy_role({"plan_id": "abc123def456", "approvals": {"deploy": {"decision": "APPROVED", "approver": "bob"}}},
                            Settings)
    assert ctx["stack"]["id"].endswith("stack/access-key-migration-plan-abc123def456/uuid-1") and cfn.created[0]["OnFailure"] == "DELETE"
