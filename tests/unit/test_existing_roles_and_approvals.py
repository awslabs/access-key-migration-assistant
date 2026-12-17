# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Fixes from an independent security review of the threat model (1 Dec 2026).

Finding 1: the remediation role may attach an Access Key Migration Assistant policy only to a role that carries the workload boundary, and an
approved policy cannot be rewritten (no CreatePolicyVersion). The new gate EXISTING_ROLE_BOUNDED explains it before
any change. Finding 2: an approver must differ from everyone who shaped the change, and skipping the approval before
each rotation run needs two approvers, applies to scheduled runs only, and only after the first approved runs
succeeded; a rolled-back run turns it back on. Also: no "*" CORS fallback, and the remediation role reads only
opted-in Lambda functions.
"""
import json
import os

import pytest

from api import handler
from remediation import rotation, steps
from remediation import gates as G
from remediation.plan_model import apply_reviewed_policy, assemble_plan, normalize_target
from fixtures import NOW, iso, profile
from akm_common.timeutil import utcnow

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
ACCOUNT = "111122223333"
BOUNDARY = f"arn:aws:iam::{ACCOUNT}:policy/AccessKeyMigrationWorkloadBoundary"
POLICY = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::payments/*"}]}
BOUNDARY_IF = '"iam:PermissionsBoundary": !If [UseOwnBoundary, !Ref WorkloadPermissionsBoundaryArn, !Ref DefaultWorkloadBoundary]'


def _template():
    return open(os.path.join(ROOT, "customer-templates", "remediation-role.yaml")).read()


def _code(t):
    return "\n".join(l for l in t.split("\n") if not l.strip().startswith("#"))


def _statement(t, sid):
    st = t[t.index(f"Sid: {sid}"):]
    ends = [i for i in (st.find("- Sid:", 10), st.find("- !If", 10)) if i > 0]
    return st[:min(ends)] if ends else st


# ---------------------------------------------------------------- finding 1: the customer template
def test_attaching_an_akm_policy_needs_the_workload_boundary_on_the_role():
    code = _code(_template())
    attach = [b for b in code.split("- Sid:")[1:] if "iam:AttachRolePolicy" in b]
    assert sorted(b.split("\n", 1)[0].strip() for b in attach) == [
        "AttachAccessKeyMigrationPoliciesToBoundedAccessKeyMigrationRoles", "AttachAccessKeyMigrationPoliciesToBoundedOptedInRoles"]
    for b in attach:
        assert BOUNDARY_IF in b and "policy/access-key-migration/*" in b and "iam:DetachRolePolicy" not in b
    assert '"aws:ResourceTag/access-key-migration:remediation-allowed": "true"' in _statement(code, "AttachAccessKeyMigrationPoliciesToBoundedOptedInRoles")


def test_detaching_an_akm_policy_still_works_without_the_boundary():
    code = _code(_template())
    detach = [b for b in code.split("- Sid:")[1:] if "iam:DetachRolePolicy" in b]
    assert sorted(b.split("\n", 1)[0].strip() for b in detach) == [
        "DetachAccessKeyMigrationPoliciesFromAccessKeyMigrationRoles", "DetachAccessKeyMigrationPoliciesFromOptedInRoles"]
    for b in detach:
        assert "PermissionsBoundary" not in b and "policy/access-key-migration/*" in b
    # No tag condition either, so removing the opt-in tag cannot block clean-up (test_trigger_alerts_and_trust).
    assert "remediation-allowed" not in _statement(code, "DetachAccessKeyMigrationPoliciesFromOptedInRoles")


def test_an_approved_policy_cannot_be_rewritten():
    code = _code(_template())
    allow = [b for b in code.split("- Sid:")[1:] if "Effect: Allow" in b]
    assert not [b for b in allow if "CreatePolicyVersion" in b or "DeletePolicyVersion" in b or "SetDefaultPolicyVersion" in b]
    assert "iam:CreatePolicyVersion" in _statement(code, "ProtectWorkloadBoundary")  # the boundary stays protected
    assert "iam:PutRolePolicy" not in code  # no inline policies either


def test_the_remediation_role_reads_only_opted_in_lambda_functions():
    st = _statement(_code(_template()), "LambdaRead")
    assert "lambda:GetFunctionConfiguration" in st and '"aws:ResourceTag/access-key-migration:remediation-allowed": "true"' in st


# ---------------------------------------------------------------- finding 1: the gate
def test_existing_role_bounded_gate():
    assert G.existing_role_bounded(None, None, None)["passed"]  # Access Key Migration Assistant creates the role
    assert G.existing_role_bounded("f-exec", BOUNDARY, BOUNDARY)["passed"]
    none = G.existing_role_bounded("f-exec", "", BOUNDARY)
    assert not none["passed"] and "has no permissions boundary" in none["detail"] and "Set boundary" in none["detail"]
    other = G.existing_role_bounded("f-exec", f"arn:aws:iam::{ACCOUNT}:policy/Other", BOUNDARY)
    assert not other["passed"] and "policy/Other" in other["detail"]
    assert not G.existing_role_bounded("f-exec", None, BOUNDARY)["passed"]  # unreadable role
    assert not G.existing_role_bounded("f-exec", BOUNDARY, None)["passed"]  # boundary tag unknown


def _lambda_plan(role_boundary):
    target = normalize_target({"resource_arn": f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:f", "workload_class": "LAMBDA"})
    bundle = {"profile": profile(), "recommendation": {"label": "ACTIVE_DEPENDENCY_OBSERVED", "evidence_completeness": 85},
              "correlation": {}, "usage": {}}
    view = {"partition": "aws", "allowed_patterns": ["LAMBDA_EXECUTION_ROLE"], "permissions_boundary_arn": BOUNDARY}
    return assemble_plan("abc123def456", "alice@example.com", bundle, target, POLICY, "generated", [], "PASS", view,
                         {"existing_role_name": "f-exec", "existing_role_arn": f"arn:aws:iam::{ACCOUNT}:role/f-exec",
                          "existing_role_opted_in": True, "existing_role_boundary": role_boundary},
                         requested_by_sub="sub-alice")


def test_a_plan_for_an_existing_role_checks_its_boundary():
    gates = {g["name"]: g for g in _lambda_plan(BOUNDARY)["gates"]}
    assert gates["EXISTING_ROLE_BOUNDED"]["passed"] and gates["EXISTING_ROLE_BOUNDED"]["blocking"]
    assert not {g["name"]: g for g in _lambda_plan("")["gates"]}["EXISTING_ROLE_BOUNDED"]["passed"]


class _S:
    table_name, audit_table_name, enable_writes, partition = "t", "a", False, "aws"


def test_run_start_reads_the_existing_role_boundary_again(monkeypatch):
    plan = _lambda_plan(BOUNDARY)  # bounded when the plan was made
    monkeypatch.setattr(steps, "workload_boundary", lambda sess, name: BOUNDARY)
    monkeypatch.setattr(steps, "client", lambda sess, name, *a: object())
    monkeypatch.setattr(steps, "role_boundary", lambda iam, name: "")  # the customer removed it since
    gate = {g["name"]: g for g in steps._run_start_iam_gates(plan, None, _S)}["EXISTING_ROLE_BOUNDED"]
    assert not gate["passed"] and gate["blocking"]
    monkeypatch.setattr(steps, "role_boundary", lambda iam, name: BOUNDARY)
    assert {g["name"]: g for g in steps._run_start_iam_gates(plan, None, _S)}["EXISTING_ROLE_BOUNDED"]["passed"]


# ---------------------------------------------------------------- finding 2: separation of duties
def test_the_approver_must_differ_from_everyone_who_shaped_the_change():
    reviser = {"user": "bob@example.com", "sub": "sub-bob", "role": "reviewed or changed this plan's policy"}
    by_email = G.separation_of_duties("alice@example.com", "bob@example.com", "sub-alice", "sub-bob", others=[reviser])
    assert not by_email["passed"] and "reviewed or changed this plan's policy" in by_email["detail"]
    by_sub = G.separation_of_duties("alice@example.com", "bob.new@example.com", "sub-alice", "sub-bob", others=[reviser])
    assert not by_sub["passed"]  # changed email, same person
    assert not G.separation_of_duties("alice@example.com", "bob@example.com", "sub-alice", None,
                                      others=[{"user": "carol@example.com", "sub": "sub-carol"}])["passed"]  # no sub: refuse
    ok = G.separation_of_duties("alice@example.com", "carol@example.com", "sub-alice", "sub-carol", others=[reviser])
    assert ok["passed"] and "everyone else" in ok["detail"]
    # Unchanged for callers that pass no others.
    assert G.separation_of_duties("alice", "bob", "s1", "s2")["detail"] == "Approver differs from requester."


def test_a_review_is_recorded_with_the_reviewer_s_user_id():
    plan = _lambda_plan(BOUNDARY)
    apply_reviewed_policy(plan, POLICY, [], "bob@example.com", "t1", no_new_access_result="PASS", reviewer_sub="sub-bob")
    apply_reviewed_policy(plan, POLICY, [], "bob@example.com", "t2", no_new_access_result="PASS", reviewer_sub="sub-bob")
    apply_reviewed_policy(plan, POLICY, [], "dan@example.com", "t3", no_new_access_result="PASS", reviewer_sub="sub-dan")
    assert [(r["user"], r["sub"]) for r in plan["policy_revisers"]] == [("bob@example.com", "sub-bob"), ("dan@example.com", "sub-dan")]
    assert plan["policy_reviewed_by"] == "dan@example.com" and plan["policy_reviewed_by_sub"] == "sub-dan"


class _Req:
    def __init__(self, user, sub, body=None):
        self.user, self.sub, self.body, self.groups = user, sub, body or {}, {"access-key-migration-approvers", "access-key-migration-operators"}


class _HS:
    table_name, audit_table_name, enable_writes = "t", "a", True
    scheduler_group, rotation_state_machine_arn, scheduler_role_arn = "g", "arn:sm", "arn:role"


def _decide(monkeypatch, items, approver, sub):
    sent = []

    class Sfn:
        def send_task_success(self, **kw):
            sent.append(json.loads(kw["output"]))

    monkeypatch.setattr(handler.store, "get", lambda t, pk, sk: dict(items[pk]) if pk in items else None)
    monkeypatch.setattr(handler.store, "update_attrs", lambda *a, **k: None)
    monkeypatch.setattr(handler.audit, "record", lambda *a, **k: None)
    monkeypatch.setattr(handler, "aws", lambda name: Sfn())
    handler.decide(_Req(approver, sub, {"decision": "APPROVE"}), _HS, "a" * 32)
    return sent


def test_a_policy_reviser_or_the_executor_cannot_approve_the_run(monkeypatch):
    approval = {"status": "PENDING", "requested_by": "alice@example.com", "requested_by_sub": "sub-alice", "task_token": "tok",
                "subject": "abc123def456", "plan_id": "abc123def456", "step": "DEPLOY_ROLE"}
    plan = {"plan_id": "abc123def456", "policy_revisers": [{"user": "bob@example.com", "sub": "sub-bob"}],
            "execution_requested_by": "erin@example.com", "execution_requested_by_sub": "sub-erin"}
    items = {f"APPROVAL#{'a' * 32}": approval, "PLAN#abc123def456": plan}
    for who, sub, why in (("bob@example.com", "sub-bob", "policy"), ("erin@example.com", "sub-erin", "started this run")):
        with pytest.raises(handler.ApiError) as err:
            _decide(monkeypatch, items, who, sub)
        assert err.value.status == 403 and why in err.value.message
    assert _decide(monkeypatch, items, "carol@example.com", "sub-carol")[0]["approver_sub"] == "sub-carol"


def test_the_creator_of_a_rotation_policy_cannot_approve_its_scheduled_runs(monkeypatch):
    approval = {"status": "PENDING", "requested_by": None, "task_token": "tok", "step": "ROTATION_RUN",
                "subject": f"rotation:{ACCOUNT}:payments-svc"}  # a scheduled run has no requester
    pol = {"created_by": "op@example.com", "created_by_sub": "sub-op"}
    items = {f"APPROVAL#{'a' * 32}": approval, f"ROTATION#{ACCOUNT}#payments-svc": pol}
    with pytest.raises(handler.ApiError) as err:
        _decide(monkeypatch, items, "op@example.com", "sub-op")
    assert err.value.status == 403 and "created this rotation policy" in err.value.message
    assert _decide(monkeypatch, items, "carol@example.com", "sub-carol")


# ---------------------------------------------------------------- finding 2: rotation opt-out rules
def _pol(**over):
    p = {"require_approval_each_run": False, "policy_approvals": [{"by": "a@x", "sub": "s-a"}, {"by": "b@x", "sub": "s-b"}],
         "approved_successful_runs": G.ROTATION_APPROVED_RUNS_BEFORE_OPT_OUT,
         "approved_at": iso(utcnow())}  # The opt-out lapses after ROTATION_OPT_OUT_MAX_DAYS
    p.update(over)
    return p


def test_when_a_rotation_run_may_skip_its_approval():
    assert G.rotation_run_needs_approval(_pol(), "schedule")[0] is False
    assert G.rotation_run_needs_approval(_pol(require_approval_each_run=True), "schedule")[0] is True
    assert G.rotation_run_needs_approval({}, "schedule")[0] is True  # field missing: safe default
    assert G.rotation_run_needs_approval(_pol(), "manual")[0] is True  # R3: by hand always waits
    one = G.rotation_run_needs_approval(_pol(policy_approvals=[{"by": "a@x"}]), "schedule")  # R1 / a policy with one approver
    assert one[0] is True and "2 approvers" in one[1]
    first = G.rotation_run_needs_approval(_pol(approved_successful_runs=1), "schedule")  # R2
    assert first[0] is True and "1 of the first 2" in first[1]
    assert G.rotation_run_needs_approval(_pol(approved_successful_runs=None), "schedule")[0] is True


@pytest.fixture
def quiet(monkeypatch):
    calls = {"release": [], "update_attrs": []}
    monkeypatch.setattr(rotation, "utcnow", lambda: NOW)
    monkeypatch.setattr(rotation.audit, "record", lambda *a, **k: None)
    monkeypatch.setattr(rotation, "notify", lambda *a, **k: None)
    monkeypatch.setattr(rotation.store, "update_attrs", lambda t, pk, sk, attrs: calls["update_attrs"].append(attrs))
    monkeypatch.setattr(rotation.store, "release_run",
                        lambda t, pk, sk, field, arn, attrs=None: calls["release"].append(attrs) or True)
    return calls


CTX = {"account_id": ACCOUNT, "user_name": "payments-svc", "execution_arn": "arn:aws:states:us-east-1:1:execution:r:1"}


class _RS:
    table_name, audit_table_name, approvals_topic_arn = "t", "a", None



def test_an_approved_successful_run_is_counted(monkeypatch, quiet):
    monkeypatch.setattr(rotation.store, "get", lambda t, pk, sk: {"approved_successful_runs": 1})
    rotation.finalize(dict(CTX, approvals={"run": {"decision": "APPROVED"}}), _RS)
    assert quiet["release"][-1]["approved_successful_runs"] == 2 and quiet["release"][-1]["last_run"]["outcome"] == "SUCCEEDED"
    rotation.finalize(dict(CTX, approvals={}), _RS)  # skipped approval: not counted
    assert "approved_successful_runs" not in quiet["release"][-1]


def test_a_rolled_back_run_turns_the_approval_back_on(monkeypatch, quiet):
    monkeypatch.setattr(rotation, "remediation_session", lambda *a, **k: None)
    monkeypatch.setattr(rotation, "client", lambda *a, **k: object())
    rotation.rollback(dict(CTX, error="health alarm"), _RS)
    assert quiet["release"][-1]["approved_successful_runs"] == 0 and quiet["release"][-1]["last_run"]["outcome"] == "FAILED"


def test_an_opted_out_policy_needs_two_approvers(monkeypatch):
    pol = {"status": "PENDING_APPROVAL", "created_by": "op@example.com", "created_by_sub": "sub-op", "interval_days": 90,
           "require_approval_each_run": False, "approvals_required": 2, "policy_approvals": []}
    made, saved = [], {}

    class Sched:
        def create_schedule(self, **kw):
            made.append(kw)

    monkeypatch.setattr(handler, "utcnow", lambda: NOW)
    monkeypatch.setattr(handler, "aws", lambda name: Sched())
    monkeypatch.setattr(handler.store, "get", lambda t, pk, sk: dict(pol, **saved))
    monkeypatch.setattr(handler.store, "update_attrs", lambda t, pk, sk, d: saved.update(d))
    monkeypatch.setattr(handler.audit, "record", lambda *a, **k: None)
    first = handler.approve_rotation_policy(_Req("ann@example.com", "sub-ann"), _HS, ACCOUNT, "payments-svc")
    assert first["status"] == "PENDING_APPROVAL" and first["approvals"] == 1 and not made
    for who, sub in (("ann@example.com", "sub-ann"), ("ann.new@example.com", "sub-ann"), ("op@example.com", "sub-op")):
        with pytest.raises(handler.ApiError) as err:  # the same approver twice, or the creator
            handler.approve_rotation_policy(_Req(who, sub), _HS, ACCOUNT, "payments-svc")
        assert err.value.status == 403
    second = handler.approve_rotation_policy(_Req("ben@example.com", "sub-ben"), _HS, ACCOUNT, "payments-svc")
    assert second["status"] == "ACTIVE" and len(made) == 1
    assert saved["approved_by"] == "ann@example.com, ben@example.com" and len(saved["policy_approvals"]) == 2


def test_creating_an_opted_out_policy_says_two_approvers_are_needed(monkeypatch):
    class S:
        table_name, audit_table_name, enable_writes = "t", "a", True
        allowed_patterns, observation_window_days = ["MANAGED_ROTATION"], 0.0417

    saved = {}
    monkeypatch.setattr(handler.store, "key_bundle", lambda t, k: {"profile": profile()})
    monkeypatch.setattr(handler.store, "get", lambda t, pk, sk: None)
    monkeypatch.setattr(handler.store, "put", lambda t, pk, sk, d, gsi=None, **k: saved.update(d))
    monkeypatch.setattr(handler.audit, "record", lambda *a, **k: None)
    consumer = {"type": "LAMBDA_FUNCTION", "region": "us-east-1", "resource_arn": f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:f",
                "match_rules": [{"exec_env_prefix": "AWS_Lambda"}]}
    body = {"key_id": profile()["key_id"], "secret_arn": f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:k-AbCdEf",
            "consumers": [consumer], "require_approval_each_run": False}
    out = handler.create_rotation_policy(_Req("op@example.com", "sub-op", body), S)
    assert saved["approvals_required"] == 2 and saved["approved_successful_runs"] == 0 and "Two approvers" in out["next"]


# ---------------------------------------------------------------- CORS: no "*" fallback
def test_no_cors_header_when_no_dashboard_origin_is_configured(monkeypatch):
    monkeypatch.delenv("AKM_WEB_ORIGIN", raising=False)
    monkeypatch.delenv("AKM_ALLOWED_ORIGINS", raising=False)
    origin = handler.pick_origin({"headers": {"Origin": "https://evil.example"}})
    assert origin is None and "Access-Control-Allow-Origin" not in handler.respond(200, {}, origin)["headers"]
    monkeypatch.setenv("AKM_WEB_ORIGIN", "https://d1.cloudfront.net")
    monkeypatch.setenv("AKM_ALLOWED_ORIGINS", "https://d1.cloudfront.net")
    assert handler.pick_origin({"headers": {"Origin": "https://evil.example"}}) == "https://d1.cloudfront.net"
    assert handler.respond(200, {}, "https://d1.cloudfront.net")["headers"]["Access-Control-Allow-Origin"] == "https://d1.cloudfront.net"


def test_version_and_changelog_name_0131():
    v = tuple(int(x) for x in open(os.path.join(ROOT, "VERSION")).read().strip().split("."))
    assert v >= (0, 1, 31)
    log = open(os.path.join(ROOT, "docs", "CHANGELOG.md")).read()
    assert "## " + ".".join(map(str, v)) + " - " in log  # the public changelog starts at the current release
