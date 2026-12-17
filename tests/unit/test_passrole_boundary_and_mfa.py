# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Fixes for security review findings F-1 to F-5.

F-1 the remediation role passes only /access-key-migration/ roles and listed role ARNs (no tag conditions on iam:PassRole);
F-2 EC2 profile disassociation only on opted-in instances; F-3 separation of duties by Cognito user ID;
F-4 MFA required; F-5 every role Access Key Migration Assistant creates carries a permissions boundary.
"""
import json
import os

import pytest

from api import handler
from remediation import aws_ops, steps
from remediation import gates as G
from remediation.plan_model import apply_reviewed_policy, assemble_plan, normalize_target
from remediation.templates import creates_role, passed_roles, template_boundary
from fixtures import profile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
ACCOUNT = "111122223333"
BOUNDARY = f"arn:aws:iam::{ACCOUNT}:policy/AccessKeyMigrationWorkloadBoundary"
EXEC_ROLE = f"arn:aws:iam::{ACCOUNT}:role/ecsTaskExecutionRole"
POLICY = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::payments/*"}]}


def _remediation_template():
    return open(os.path.join(ROOT, "customer-templates", "remediation-role.yaml")).read()


def _statement(t, sid):
    st = t[t.index(f"Sid: {sid}"):]
    nxt = st.find("- Sid:", 10)
    nxt_if = st.find("- !If", 10)
    ends = [i for i in (nxt, nxt_if) if i > 0]
    return st[:min(ends)] if ends else st


# ---------------------------------------------------------------- F-1, F-2, F-5: the customer template
def test_remediation_role_passes_roles_by_arn_only():
    t = _remediation_template()
    code = "\n".join(l for l in t.split("\n") if not l.strip().startswith("#"))
    # Every iam:PassRole statement, and none of them uses a tag condition (AWS: unreliable for PassRole).
    blocks = [b for b in code.split("- Sid:")[1:] if "iam:PassRole" in b and "Effect: Allow" in b.split("\n")[1]]
    names = sorted(b.split("\n", 1)[0].strip() for b in blocks)
    assert names == ["PassAccessKeyMigrationRolesToWorkloads", "PassListedRolesToWorkloads"]
    for b in blocks:
        assert "ResourceTag" not in b and ":role/*" not in b
        assert "iam:PassedToService" in b
    assert ':role/access-key-migration/*"' in _statement(t, "PassAccessKeyMigrationRolesToWorkloads")
    assert "Resource: !Ref PassableRoleArns" in _statement(t, "PassListedRolesToWorkloads")
    assert "PassableRoleArns:\n    Type: CommaDelimitedList" in t and "- HasPassableRoles" in t


def test_remediation_role_may_simulate_only_itself():
    st = _statement(_remediation_template(), "CheckOwnPermissions")
    assert "Action: iam:SimulatePrincipalPolicy" in st and ':role/${RoleName}"' in st


def test_ec2_profile_disassociation_needs_the_opt_in_tag():
    t = _remediation_template()
    st = _statement(t, "Ec2DisassociateOptedIn")
    assert "ec2:DisassociateIamInstanceProfile" in st and '"aws:ResourceTag/access-key-migration:remediation-allowed": "true"' in st
    read = _statement(t, "Ec2ProfileRead")
    assert "DisassociateIamInstanceProfile" not in read and "DescribeIamInstanceProfileAssociations" in read
    assert t.count("ec2:DisassociateIamInstanceProfile") == 1


def test_every_role_akm_creates_must_carry_the_boundary():
    t = _remediation_template()
    assert t.count("iam:CreateRole") == 1  # one statement, always with the boundary condition
    st = _statement(t, "CreateRoleWithBoundary")
    assert '"iam:PermissionsBoundary": !If [UseOwnBoundary, !Ref WorkloadPermissionsBoundaryArn, !Ref DefaultWorkloadBoundary]' in st
    assert "RequireBoundary" not in t
    # The default boundary is not under /access-key-migration/ (the role could change it) and is protected anyway.
    boundary = t[t.index("  DefaultWorkloadBoundary:"):t.index("  RemediationRole:")]
    assert "Path: /\n" in boundary and "ManagedPolicyName: AccessKeyMigrationWorkloadBoundary" in boundary
    assert "organizations:*" in boundary and "iam:Create*" in boundary and "cloudtrail:StopLogging" in boundary
    protect = _statement(t, "ProtectWorkloadBoundary")
    assert "Effect: Deny" in protect and "iam:CreatePolicyVersion" in protect
    # Access Key Migration Assistant learns the boundary from this tag (read with the discovery role).
    assert "Key: access-key-migration:workload-boundary" in t and "WorkloadPermissionsBoundaryArn:\n    Description" in t


# ---------------------------------------------------------------- gates
def test_separation_of_duties_compares_the_cognito_user_id():
    assert not G.separation_of_duties("alice@example.com", "alice@example.com", "s1", "s2")["passed"]
    assert not G.separation_of_duties("alice@example.com", "alice.new@example.com", "s1", "s1")["passed"]  # changed email
    assert not G.separation_of_duties("alice@example.com", "bob@example.com", "s1", None)["passed"]  # no sub: refuse
    assert G.separation_of_duties("alice@example.com", "bob@example.com", "s1", "s2")["passed"]
    assert not G.separation_of_duties("alice@example.com", "bob@example.com")["passed"]  # recorded without a sub: refuse
    assert not G.separation_of_duties("alice", "alice")["passed"] and not G.separation_of_duties("alice", "")["passed"]


def test_passed_roles_gate():
    new = {"role_arn": f"arn:aws:iam::{ACCOUNT}:role/access-key-migration/access-key-migration-api-abc12345", "service": "ecs-tasks.amazonaws.com",
           "why": "task role"}
    ex = {"role_arn": EXEC_ROLE, "service": "ecs-tasks.amazonaws.com", "why": "task execution role"}
    assert G.passed_roles_allowed([])["passed"] and G.passed_roles_allowed([new])["passed"]
    info = G.passed_roles_allowed([new, ex])  # plan time: not checked yet, does not block Execute
    assert not info["passed"] and info["blocking"] is False and "PassableRoleArns" in info["detail"]
    denied = G.passed_roles_allowed([new, ex], {EXEC_ROLE: False})
    assert not denied["passed"] and denied["blocking"] and EXEC_ROLE in denied["detail"]
    assert G.passed_roles_allowed([new, ex], {EXEC_ROLE: True})["passed"]


def test_permissions_boundary_gate():
    assert G.permissions_boundary(False, None, None, at_run_start=True)["passed"]
    plan_time = G.permissions_boundary(True, None, None)
    assert not plan_time["passed"] and plan_time["blocking"] is False
    run = G.permissions_boundary(True, None, None, at_run_start=True)
    assert not run["passed"] and run["blocking"] and "access-key-migration:workload-boundary" in run["detail"]
    other = G.permissions_boundary(True, "arn:aws:iam::111122223333:policy/old", BOUNDARY, at_run_start=True)
    assert not other["passed"] and other["blocking"] and "Validate and mark reviewed" in other["detail"]
    assert G.permissions_boundary(True, BOUNDARY, BOUNDARY, at_run_start=True)["passed"]


# ---------------------------------------------------------------- templates and plans
def _ecs_plan(boundary=BOUNDARY, td=None, existing_role=None):
    bundle = {"profile": profile(), "recommendation": {"label": "ACTIVE_DEPENDENCY_OBSERVED", "evidence_completeness": 85},
              "correlation": {}, "usage": {}}
    target = normalize_target({"resource_arn": f"arn:aws:ecs:us-east-1:{ACCOUNT}:service/payments/payments-api",
                               "workload_class": "ECS_FARGATE", "health_alarms": ["payments-api-5xx"]})
    detail = {"task_definition": td or {"taskDefinitionArn": "arn:td:1", "family": "p", "executionRoleArn": EXEC_ROLE,
                                        "containerDefinitions": [{"name": "a"}]}}
    if existing_role:
        detail.update(existing_role_name=existing_role.rsplit("/", 1)[-1], existing_role_arn=existing_role)
    return assemble_plan("abc123def456", "alice@example.com", bundle, target, POLICY, "generated", [], "PASS",
                         {"partition": "aws", "permissions_boundary_arn": boundary}, detail, existing_policy=POLICY,
                         requested_by_sub="sub-alice")


def test_ecs_plan_lists_the_roles_it_passes_and_carries_the_boundary():
    plan = _ecs_plan()
    roles = {r["why"]: r["role_arn"] for r in plan["passed_roles"]}
    assert roles["task role"].startswith(f"arn:aws:iam::{ACCOUNT}:role/access-key-migration/access-key-migration-")
    assert roles["task execution role"] == EXEC_ROLE
    assert template_boundary(plan["cfn_template"]) == BOUNDARY and creates_role(plan["cfn_template"])
    gates = {g["name"]: g for g in plan["gates"]}
    assert gates["PERMISSIONS_BOUNDARY"]["passed"]
    assert gates["PASSED_ROLES_ALLOWED"]["blocking"] is False and EXEC_ROLE in gates["PASSED_ROLES_ALLOWED"]["detail"]
    assert plan["requested_by_sub"] == "sub-alice"


def test_plans_that_change_no_role_assignment_pass_nothing():
    lam = normalize_target({"resource_arn": f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:reporter", "workload_class": "LAMBDA"})
    assert passed_roles("LAMBDA_EXECUTION_ROLE", "abc123def456", ACCOUNT, lam) == []
    ec2 = {"resource_arn": f"arn:aws:ec2:us-east-1:{ACCOUNT}:instance/i-0abc", "short_name": "i-0abc"}
    assert passed_roles("EC2_INSTANCE_PROFILE", "abc123def456", ACCOUNT, {**ec2, "existing_role_name": "app"}) == []
    new = passed_roles("EC2_INSTANCE_PROFILE", "abc123def456", ACCOUNT, ec2)
    assert len(new) == 1 and ":role/access-key-migration/" in new[0]["role_arn"] and new[0]["service"] == "ec2.amazonaws.com"
    # An ECS service with its own task role passes that role (and keeps it).
    plan = _ecs_plan(existing_role=f"arn:aws:iam::{ACCOUNT}:role/payments-task")
    assert {r["role_arn"] for r in plan["passed_roles"]} == {f"arn:aws:iam::{ACCOUNT}:role/payments-task", EXEC_ROLE}


def test_review_rebuilds_the_template_with_the_current_boundary():
    plan = _ecs_plan(boundary=None)
    assert template_boundary(plan["cfn_template"]) is None
    assert {g["name"]: g for g in plan["gates"]}["PERMISSIONS_BOUNDARY"]["blocking"] is False
    apply_reviewed_policy(plan, POLICY, [], "bob@example.com", "2026-11-20T05:00:00Z", no_new_access_result="PASS",
                          boundary_arn=BOUNDARY)
    assert template_boundary(plan["cfn_template"]) == BOUNDARY
    assert {g["name"]: g for g in plan["gates"]}["PERMISSIONS_BOUNDARY"]["passed"]


# ---------------------------------------------------------------- AWS reads (stubbed)
class _IAM:
    def __init__(self, tags=None, fail=False, decisions=None):
        self.tags, self.fail, self.decisions, self.calls = tags or [], fail, decisions or {}, []

    def get_role(self, RoleName):
        if self.fail:
            raise aws_ops.ClientError({"Error": {"Code": "NoSuchEntity"}}, "GetRole")
        return {"Role": {"RoleName": RoleName, "Tags": self.tags}}

    def simulate_principal_policy(self, **kw):
        self.calls.append(kw)
        arn = kw["ResourceArns"][0]
        return {"EvaluationResults": [{"EvalDecision": self.decisions.get(arn, "implicitDeny")}]}


def test_workload_boundary_comes_from_the_remediation_role_tag(monkeypatch):
    monkeypatch.setattr(aws_ops, "client", lambda sess, name, region=None: _IAM([{"Key": "access-key-migration:workload-boundary", "Value": BOUNDARY}]))
    assert aws_ops.workload_boundary(object(), "AccessKeyMigrationRemediationRole") == BOUNDARY
    monkeypatch.setattr(aws_ops, "client", lambda sess, name, region=None: _IAM([{"Key": "other", "Value": "x"}]))
    assert aws_ops.workload_boundary(object(), "AccessKeyMigrationRemediationRole") is None
    monkeypatch.setattr(aws_ops, "client", lambda sess, name, region=None: _IAM(fail=True))
    assert aws_ops.workload_boundary(object(), "AccessKeyMigrationRemediationRole") is None


def test_can_pass_roles_simulates_each_role_with_its_service(monkeypatch):
    iam = _IAM(decisions={EXEC_ROLE: "allowed"})
    monkeypatch.setattr(aws_ops, "client", lambda sess, name, region=None: iam)
    other = f"arn:aws:iam::{ACCOUNT}:role/admin"
    out = aws_ops.can_pass_roles(object(), f"arn:aws:iam::{ACCOUNT}:role/AccessKeyMigrationRemediationRole",
                                 [{"role_arn": EXEC_ROLE, "service": "ecs-tasks.amazonaws.com"},
                                  {"role_arn": other, "service": "ecs-tasks.amazonaws.com"}])
    assert out == {EXEC_ROLE: True, other: False}
    assert iam.calls[0]["ActionNames"] == ["iam:PassRole"]
    assert iam.calls[0]["ContextEntries"][0]["ContextKeyValues"] == ["ecs-tasks.amazonaws.com"]


class _S:
    enable_writes, partition, remediation_role_name = True, "aws", "AccessKeyMigrationRemediationRole"


def test_run_start_blocks_when_a_passed_role_is_not_listed(monkeypatch):
    plan = _ecs_plan()
    monkeypatch.setattr(steps, "workload_boundary", lambda sess, name: BOUNDARY)
    monkeypatch.setattr(steps, "remediation_session", lambda *a, **k: object())
    monkeypatch.setattr(steps, "can_pass_roles", lambda sess, arn, roles: {r["role_arn"]: False for r in roles})
    gates = {g["name"]: g for g in steps._run_start_iam_gates(plan, None, _S)}
    assert gates["PERMISSIONS_BOUNDARY"]["passed"]
    assert not gates["PASSED_ROLES_ALLOWED"]["passed"] and gates["PASSED_ROLES_ALLOWED"]["blocking"]
    monkeypatch.setattr(steps, "can_pass_roles", lambda sess, arn, roles: {r["role_arn"]: True for r in roles})
    assert all(g["passed"] for g in steps._run_start_iam_gates(plan, None, _S))


def test_run_start_blocks_without_the_boundary_tag(monkeypatch):
    plan = _ecs_plan()
    monkeypatch.setattr(steps, "workload_boundary", lambda sess, name: None)
    monkeypatch.setattr(steps, "remediation_session", lambda *a, **k: object())
    monkeypatch.setattr(steps, "can_pass_roles", lambda sess, arn, roles: {r["role_arn"]: True for r in roles})
    gate = {g["name"]: g for g in steps._run_start_iam_gates(plan, None, _S)}["PERMISSIONS_BOUNDARY"]
    assert not gate["passed"] and gate["blocking"]


def test_run_start_works_out_passed_roles_for_plans_from_before_0129(monkeypatch):
    plan = _ecs_plan()
    del plan["passed_roles"]
    seen = []
    monkeypatch.setattr(steps, "workload_boundary", lambda sess, name: BOUNDARY)
    monkeypatch.setattr(steps, "remediation_session", lambda *a, **k: object())
    monkeypatch.setattr(steps, "can_pass_roles", lambda sess, arn, roles: seen.extend(roles) or {r["role_arn"]: True for r in roles})
    steps._run_start_iam_gates(plan, None, _S)
    assert [r["role_arn"] for r in seen] == [EXEC_ROLE]


# ---------------------------------------------------------------- API: separation of duties by user ID
class _Req:
    def __init__(self, user, sub, body=None):
        self.user, self.sub, self.body, self.groups = user, sub, body or {}, {"access-key-migration-approvers"}


class _Settings:
    table_name, audit_table_name, enable_writes = "t", "a", True
    scheduler_group, rotation_state_machine_arn, scheduler_role_arn = "g", "arn:sm", "arn:role"


def test_an_approver_who_changed_their_email_is_still_the_requester(monkeypatch):
    item = {"status": "PENDING", "requested_by": "alice@example.com", "requested_by_sub": "sub-alice",
            "task_token": "tok", "subject": "abc123def456", "step": "DEPLOY_ROLE"}
    monkeypatch.setattr(handler.store, "get", lambda t, pk, sk: dict(item))
    with pytest.raises(handler.ApiError) as err:
        handler.decide(_Req("alice.new@example.com", "sub-alice", {"decision": "APPROVE"}), _Settings, "a" * 32)
    assert err.value.status == 403

    sent, updated = [], {}

    class Sfn:
        def send_task_success(self, **kw):
            sent.append(json.loads(kw["output"]))

    monkeypatch.setattr(handler, "aws", lambda name: Sfn())
    monkeypatch.setattr(handler.store, "update_attrs", lambda t, pk, sk, d: updated.update(d))
    monkeypatch.setattr(handler.audit, "record", lambda *a, **k: None)
    handler.decide(_Req("bob@example.com", "sub-bob", {"decision": "APPROVE"}), _Settings, "a" * 32)
    assert sent[0]["approver_sub"] == "sub-bob" and updated["decided_by_sub"] == "sub-bob"


def test_rotation_policy_approval_compares_the_user_id(monkeypatch):
    pol = {"status": "PENDING_APPROVAL", "created_by": "alice@example.com", "created_by_sub": "sub-alice", "interval_days": 90}
    monkeypatch.setattr(handler.store, "get", lambda t, pk, sk: dict(pol))
    with pytest.raises(handler.ApiError) as err:
        handler.approve_rotation_policy(_Req("alice.new@example.com", "sub-alice"), _Settings, ACCOUNT, "payments-svc")
    assert err.value.status == 403


# ---------------------------------------------------------------- F-4: MFA required by default (CDK source)
def test_mfa_is_required_unless_turned_off_and_users_cannot_change_their_email():
    api = open(os.path.join(ROOT, "infra", "lib", "api-stack.ts")).read()
    assert "mfa: cfg.requireMfa ? cognito.Mfa.REQUIRED : cognito.Mfa.OPTIONAL" in api
    assert "mfaSecondFactor: { otp: true, sms: false }" in api
    assert "writeAttributes: new cognito.ClientAttributes().withStandardAttributes({ fullname: true })" in api
    cfg = open(os.path.join(ROOT, "infra", "lib", "config.ts")).read()
    bool_overrides = next(line for line in cfg.splitlines() if line.startswith("const BOOL_OVERRIDES"))
    assert "cfg.requireMfa = cfg.requireMfa !== false" in cfg and "'requireMfa'" in bool_overrides
    assert json.load(open(os.path.join(ROOT, "infra", "cdk.json")))["context"]["access-key-migration"]["requireMfa"] is True
