# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Fixes for the medium findings of the security review: localhost sign-in only on request, PassRole must name the
receiving service, rotation policies belong to one IAM user ID and are written conditionally, the policy-generation
role trusts only its own account, plans carry a hash of what they deploy, unverified user data and tags do not pick
a migration target, logs without validation are unverified, preflight re-runs CheckNoNewAccess, and a reused plan
stack must be the plan's own."""
import base64
import json
from pathlib import Path

import pytest
from botocore.exceptions import ClientError

from akm_common import store
from akm_common.jsonutil import from_ddb, to_ddb
from analysis import queries, sts_model
from analysis.evidence_model import classify
from api import handler
from collectors.coverage_model import assess_coverage
from correlation.config_scan_model import in_credential_assignment, scan_text
from correlation.workload_model import correlate
from fixtures import ACCOUNT, NOW, iso, profile
from remediation import gates as G
from remediation import planner, rotation, steps
from remediation.plan_model import content_sha256

ROOT = Path(__file__).resolve().parents[2]
KEY = profile()["key_id"]
OWN_SECRET = f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:access-key-migration-demo/payments-AbCdEf"
CONSUMER = {"type": "LAMBDA_FUNCTION", "region": "us-east-1", "resource_arn": f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:f",
            "match_rules": [{"exec_env_prefix": "AWS_Lambda"}]}


def _client_error(code):
    return ClientError({"Error": {"Code": code, "Message": code}}, "Op")


# ---------------------------------------------------------------- localhost sign-in addresses only on request
def test_no_localhost_callback_by_default():
    cdk = json.loads((ROOT / "infra/cdk.json").read_text())
    assert cdk["context"]["access-key-migration"]["extraCallbackUrls"] == []
    config = (ROOT / "infra/lib/config.ts").read_text()
    assert "allowLocalhostCallback" in config and "-c allowLocalhostCallback=true" in config
    assert "localhost:5173" not in (ROOT / "web/src/auth.ts").read_text()


# ---------------------------------------------------------------- the policy-generation role trusts only its account
def test_the_policy_generation_role_trusts_access_analyzer_for_this_account_only():
    text = (ROOT / "customer-templates/discovery-role.yaml").read_text()
    block = text[text.index("PolicyGenerationRole:"):text.index("Policies:", text.index("PolicyGenerationRole:"))]
    assert "access-analyzer.amazonaws.com" in block
    assert '"aws:SourceAccount": !Ref AWS::AccountId' in block


# ---------------------------------------------------------------- a rotation policy belongs to one IAM user ID
class _S:
    table_name, audit_table_name, enable_writes = "t", "a", True
    allowed_patterns = ["MANAGED_ROTATION"]
    observation_window_days = 7


class _Req:
    def __init__(self, body):
        self.body, self.query, self.user, self.sub = body, {}, "alice@example.com", "sub-alice"
        self.groups = {"access-key-migration-operators"}


def _create(monkeypatch, prof, existing=None, put=None):
    saved = {}

    def default_put(t, pk, sk, d, gsi=None, **kw):
        saved.update(d)
        saved["_kw"] = kw

    monkeypatch.setattr(handler.store, "key_bundle", lambda t, k: {"profile": prof})
    monkeypatch.setattr(handler.store, "get", lambda t, pk, sk: existing)
    monkeypatch.setattr(handler.store, "put", put or default_put)
    monkeypatch.setattr(handler.audit, "record", lambda *a, **k: None)
    handler.create_rotation_policy(_Req({"key_id": KEY, "secret_arn": OWN_SECRET, "consumers": [CONSUMER]}), _S)
    return saved


def test_the_policy_records_the_users_id_and_needs_one(monkeypatch):
    saved = _create(monkeypatch, profile())
    assert saved["user_id"] == profile()["user_id"]
    no_id = dict(profile())
    no_id.pop("user_id")
    with pytest.raises(handler.ApiError) as e:
        _create(monkeypatch, no_id)
    assert e.value.status == 409 and "user's ID" in e.value.message


def test_the_same_principal_gate():
    assert G.same_principal("AIDA1", "AIDA1")["passed"]
    assert not G.same_principal("AIDA1", "AIDA2")["passed"]
    assert not G.same_principal("AIDA1", None)["passed"]
    assert not G.same_principal(None, "AIDA1")["passed"]


class _RotS:
    table_name, audit_table_name, approvals_topic_arn, enable_writes = "t", "a", "arn:topic", True
    observation_window_days, home_region = 7, "us-east-1"


def test_a_rotation_run_for_a_recreated_user_is_blocked(monkeypatch):
    pol = {"account_id": ACCOUNT, "user_name": "u", "user_id": "AIDAOLDUSER000000001", "status": "ACTIVE",
           "interval_days": 90, "created_by": "op@x", "secret_arn": OWN_SECRET, "secret_region": "us-east-1",
           "consumers": [], "approved_at": iso(NOW)}

    class IAM:
        def get_user(self, UserName):
            return {"User": {"UserName": UserName, "UserId": "AIDANEWUSER000000002"}}

        def list_access_keys(self, UserName):
            return {"AccessKeyMetadata": [{"AccessKeyId": "AKIAOLD000000000OLD1", "Status": "Active"}]}

    class SM:
        def describe_secret(self, SecretId):
            return {"Tags": [{"Key": "access-key-migration:managed", "Value": "true"}]}

    monkeypatch.setattr(rotation, "utcnow", lambda: NOW)
    monkeypatch.setattr(rotation.store, "get", lambda t, pk, sk: pol)
    monkeypatch.setattr(rotation.store, "claim_run", lambda *a, **k: True)
    monkeypatch.setattr(rotation.store, "key_bundle", lambda t, k: {})
    monkeypatch.setattr(rotation.store, "update_run", lambda *a, **k: True)
    monkeypatch.setattr(rotation, "discovery_session", lambda *a, **k: None)
    monkeypatch.setattr(rotation, "client", lambda sess, svc, *a: IAM() if svc == "iam" else SM())
    monkeypatch.setattr(rotation.audit, "record", lambda *a, **k: None)
    monkeypatch.setattr(rotation, "notify", lambda *a, **k: None)
    with pytest.raises(rotation.GateFailed, match="SAME_PRINCIPAL"):
        rotation.preflight({"account_id": ACCOUNT, "user_name": "u", "trigger": "manual", "execution_arn": "arn:x"}, _RotS)


def test_a_deleted_user_reads_as_no_user_id():
    class IAM:
        def get_user(self, UserName):
            raise _client_error("NoSuchEntity")

    assert rotation._live_user_id(IAM(), "u") is None


# ---------------------------------------------------------------- the policy is written only if nothing changed
def test_create_policy_writes_conditionally(monkeypatch):
    assert _create(monkeypatch, profile())["_kw"]["condition"] == "attribute_not_exists(PK)"
    existing = {"status": "ACTIVE", "updated_at": "2026-12-01T00:00:00Z"}
    kw = _create(monkeypatch, profile(), existing=existing)["_kw"]
    assert kw["condition"] == "attribute_not_exists(current_run) AND updated_at = :seen"
    assert kw["values"] == {":seen": "2026-12-01T00:00:00Z"}

    def lost_race(*a, **k):
        raise store.ConditionFailed("changed")

    with pytest.raises(handler.ApiError) as e:
        _create(monkeypatch, profile(), existing=existing, put=lost_race)
    assert e.value.status == 409


def test_store_put_passes_names_and_values_and_reports_a_failed_condition(monkeypatch):
    calls = []

    class Table:
        def put_item(self, **kw):
            calls.append(kw)
            raise _client_error("ConditionalCheckFailedException")

    monkeypatch.setattr(store, "table", lambda name: Table())
    with pytest.raises(store.ConditionFailed):
        store.put("t", "P", "S", {"a": 1}, condition="#x = :v", names={"#x": "x"}, values={":v": 1.5})
    assert calls[0]["ExpressionAttributeNames"] == {"#x": "x"}
    assert str(calls[0]["ExpressionAttributeValues"][":v"]) == "1.5"


# ---------------------------------------------------------------- plans carry a hash of what they deploy
TEMPLATE = {"Resources": {"AccessKeyMigrationRole": {"Type": "AWS::IAM::Role", "Properties": {"RoleName": "r"}}},
            "Outputs": {"RoleArn": {"Value": {"Fn::GetAtt": ["AccessKeyMigrationRole", "Arn"]}}}}
POLICY = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}


def _hashed_plan(**over):
    plan = {"plan_id": "abc123def456", "account_id": ACCOUNT, "target": {"region": "us-east-1"},
            "cfn_template": TEMPLATE, "policy_document": POLICY, "workload_role_arn": "arn:aws:iam::1:role/access-key-migration/r"}
    plan.update(over)
    plan["approved_content_sha256"] = content_sha256(plan)
    return plan


def test_the_hash_survives_storage_and_changes_with_the_content():
    plan = _hashed_plan()
    assert content_sha256(from_ddb(to_ddb(plan))) == plan["approved_content_sha256"]
    changed = json.loads(json.dumps(plan))
    changed["cfn_template"]["Resources"]["AccessKeyMigrationRole"]["Properties"]["RoleName"] = "other"
    assert content_sha256(changed) != plan["approved_content_sha256"]
    assert not G.content_unchanged(plan["approved_content_sha256"], content_sha256(changed))["passed"]
    assert not G.content_unchanged(None, content_sha256(plan))["passed"]
    assert not G.content_unchanged(plan["approved_content_sha256"], plan["approved_content_sha256"], "other")["passed"]


class _DeployS:
    table_name, audit_table_name = "t", "a"


def _deploy(monkeypatch, plan, cfn, run_sha=None):
    monkeypatch.setattr(steps.store, "get", lambda t, pk, sk: plan)
    monkeypatch.setattr(steps.audit, "record", lambda *a, **k: None)
    monkeypatch.setattr(steps, "remediation_session", lambda *a, **k: None)
    monkeypatch.setattr(steps, "client", lambda sess, svc, *a: cfn)
    ctx = {"plan_id": plan["plan_id"], "approvals": {"deploy": {"decision": "APPROVED", "approver": "bob"}},
           "approved_content_sha256": run_sha or plan.get("approved_content_sha256")}
    return steps.deploy_role(ctx, _DeployS)


class _NoCfn:
    def create_stack(self, **kw):
        raise AssertionError("must not create a stack")


def test_a_template_changed_after_review_is_never_deployed(monkeypatch):
    plan = _hashed_plan()
    plan["cfn_template"] = {"Resources": {"Anything": {"Type": "AWS::IAM::User"}}}  # direct table write
    with pytest.raises(steps.ValidationFailed, match="changed"):
        _deploy(monkeypatch, plan, _NoCfn())
    other_run = _hashed_plan()
    with pytest.raises(steps.ValidationFailed, match="after this run started"):
        _deploy(monkeypatch, other_run, _NoCfn(), run_sha="0" * 64)


def test_the_explainer_can_only_read_the_table():
    text = (ROOT / "infra/lib/pipeline-stack.ts").read_text()
    assert "data.table.grantReadData(this.explainer)" in text
    # Every statement that grants read-write access to the table: none of them may include the explainer.
    grant_rw = [line for line in text.splitlines() if "grantReadWriteData" in line]
    assert grant_rw and all("explainer" not in line for line in grant_rw)


# ---------------------------------------------------------------- a reused plan stack must be the plan's own
class _Cfn:
    def __init__(self, stack, template):
        self.stack, self.template, self.created = stack, template, []

    def create_stack(self, **kw):
        raise _client_error("AlreadyExistsException")

    def describe_stacks(self, StackName):
        return {"Stacks": [self.stack]}

    def get_template(self, StackName, TemplateStage):
        assert TemplateStage == "Original" and StackName == self.stack["StackId"]
        return {"TemplateBody": self.template}


def _stack(**over):
    s = {"StackId": "arn:aws:cloudformation:us-east-1:1:stack/access-key-migration-plan-abc123def456/x",
         "StackStatus": "CREATE_IN_PROGRESS",
         "Tags": [{"Key": "access-key-migration:plan-id", "Value": "abc123def456"},
                  {"Key": "access-key-migration:managed", "Value": "true"}]}
    s.update(over)
    return s


def test_a_retried_deploy_reuses_the_plans_own_stack(monkeypatch):
    plan = _hashed_plan()
    for body in (json.dumps(TEMPLATE), TEMPLATE):  # CloudFormation returns a string or parsed JSON
        ctx = _deploy(monkeypatch, plan, _Cfn(_stack(), body))
        assert ctx["stack"]["id"].endswith("/x")
    ctx = _deploy(monkeypatch, plan, _Cfn(_stack(StackStatus="CREATE_COMPLETE"), json.dumps(TEMPLATE)))
    assert ctx["stack"]["id"].endswith("/x")


@pytest.mark.parametrize("stack,template,why", [
    (_stack(Tags=[]), TEMPLATE, "tags"),
    (_stack(Tags=[{"Key": "access-key-migration:plan-id", "Value": "otherplan000"},
                  {"Key": "access-key-migration:managed", "Value": "true"}]), TEMPLATE, "tags"),
    (_stack(StackStatus="ROLLBACK_COMPLETE"), TEMPLATE, "ROLLBACK_COMPLETE"),
    (_stack(StackStatus="UPDATE_COMPLETE"), TEMPLATE, "UPDATE_COMPLETE"),
    (_stack(StackId=None), TEMPLATE, "stack id"),
    (_stack(), {"Resources": {"Other": {"Type": "AWS::IAM::Role"}}}, "template"),
])
def test_a_stack_that_is_not_the_plans_is_refused(monkeypatch, stack, template, why):
    with pytest.raises(steps.ValidationFailed, match=why):
        _deploy(monkeypatch, _hashed_plan(), _Cfn(stack, template))


def test_the_workload_is_pointed_only_at_the_plans_role_and_profile():
    plan = _hashed_plan()
    assert steps._expected_outputs(plan, {"RoleArn": plan["workload_role_arn"]}) == []
    assert steps._expected_outputs(plan, {"RoleArn": "arn:aws:iam::1:role/admin"})
    ec2 = _hashed_plan(cfn_template={"Resources": {
        "AccessKeyMigrationRole": {"Type": "AWS::IAM::Role"},
        "AccessKeyMigrationInstanceProfile": {"Type": "AWS::IAM::InstanceProfile",
                                              "Properties": {"InstanceProfileName": "access-key-migration-web-abc123de"}}}})
    good = {"RoleArn": ec2["workload_role_arn"], "InstanceProfileName": "access-key-migration-web-abc123de"}
    assert steps._expected_outputs(ec2, good) == []
    assert steps._expected_outputs(ec2, dict(good, InstanceProfileName="admin-profile"))
    existing_role = _hashed_plan(cfn_template={"Resources": {"AccessKeyMigrationPermissions": {}}})
    assert steps._expected_outputs(existing_role, {}) == []


def test_update_workload_refuses_outputs_that_are_not_the_plans(monkeypatch):
    plan = _hashed_plan(workload_change={"type": "LAMBDA_ATTACH"})
    monkeypatch.setattr(steps.store, "get", lambda t, pk, sk: plan)
    monkeypatch.setattr(steps, "remediation_session", lambda *a, **k: None)
    with pytest.raises(steps.ValidationFailed, match="not the plan's"):
        steps.update_workload({"plan_id": plan["plan_id"], "stack": {"outputs": {"RoleArn": "arn:aws:iam::1:role/x"}}},
                              _DeployS)


# ---------------------------------------------------------------- user data and tags are unverified
def test_user_data_counts_only_inside_a_credential_assignment():
    assert in_credential_assignment(f"#!/bin/bash\nexport AWS_ACCESS_KEY_ID={KEY}\n", KEY)
    assert in_credential_assignment(f"[default]\naws_access_key_id = {KEY}\n", KEY)
    assert in_credential_assignment(f"AWS_ACCESS_KEY_ID=\"{KEY}\"", KEY)
    for text in (f"# AWS_ACCESS_KEY_ID={KEY}", f"echo {KEY}", f"# old key {KEY}", f"X_AWS_ACCESS_KEY_ID={KEY}"):
        assert not in_credential_assignment(text, KEY), text
    ref = scan_text(f"# {KEY}", [KEY], "EC2 instance", "arn:i", "EC2", "us-east-1", "user data", require_assignment=True)[0]
    assert ref["verified"] is False
    ref = scan_text(f"export AWS_ACCESS_KEY_ID={KEY}", [KEY], "EC2 instance", "arn:i", "EC2", "us-east-1", "user data",
                    require_assignment=True)[0]
    assert ref["verified"] is True


INSTANCE = f"arn:aws:ec2:us-east-1:{ACCOUNT}:instance/i-0123456789abcdef0"


def _user_data_ref(verified):
    return {"key_id": KEY, "resource_type": "EC2 instance", "resource_arn": INSTANCE, "workload_class": "EC2",
            "region": "us-east-1", "location": "user data", "verified": verified}


def test_an_unverified_user_data_match_does_not_pick_the_target_or_the_owner():
    tags = {INSTANCE: {"Owner": "attacker", "remediation-allowed": "true"}}
    corr = correlate(profile(), {"windows": {}}, [_user_data_ref(False)], resource_tags=tags)
    assert corr["primary"]["corroborated"] is False and corr["config_refs"] == []
    assert corr["unverified_config_refs"] and corr["owner"]["value"] != "attacker"
    rec = classify(profile(never_used=True, last_used={}), {"windows": {}}, {"sufficient": True, "covered_days": 120}, corr)
    assert rec["workload"]["resource_arn"] is None and not rec["automation_supported"]
    assert rec["label"] != "LIKELY_DEPENDENCY"
    from remediation.plan_model import normalize_target
    assert normalize_target({}, rec).get("resource_arn") is None

    verified = correlate(profile(), {"windows": {}}, [_user_data_ref(True)], resource_tags=tags)
    assert verified["primary"]["corroborated"] is True and verified["config_refs"]
    assert "self-declared, unverified" in verified["owner"]["source"]


# ---------------------------------------------------------------- logs without validation are unverified
TRAIL = {"TrailARN": "arn:trail", "Name": "org", "HomeRegion": "us-east-1", "IsMultiRegionTrail": True,
         "S3BucketName": "logs", "S3KeyPrefix": ""}


def _coverage(validation):
    sel = {"arn:trail": {"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]}}
    return assess_coverage(ACCOUNT, [dict(TRAIL, LogFileValidationEnabled=validation)], {"arn:trail": {"IsLogging": True}},
                           sel, "2026-01-01T00:00:00Z", None, "logs", ["us-east-1"], [30, 90], NOW, query_prefix="")


def test_a_trail_without_log_file_validation_is_a_coverage_gap():
    off, on = _coverage(False), _coverage(True)
    assert "LOG_FILE_VALIDATION_DISABLED" in {g["code"] for g in off["gaps"]} and off["log_file_validation_enabled"] is False
    assert "LOG_FILE_VALIDATION_DISABLED" not in {g["code"] for g in on["gaps"]} and on["log_file_validation_enabled"] is True


def test_no_retirement_candidate_from_unverified_logs_alone():
    used_long_ago = profile(last_used={"date": "2025-01-01T00:00:00Z", "service": "s3", "region": "us-east-1",
                                       "days_since": 700})
    cov = {"sufficient": True, "covered_days": 200, "log_file_validation_enabled": False}
    rec = classify(used_long_ago, {"windows": {"30": {}, "90": {}, "180": {}}}, cov, {})
    from akm_common.labels import PATH_RETIRE_CANDIDATE
    assert rec["label"] == "INSUFFICIENT_TELEMETRY" and rec["recommended_path"] != PATH_RETIRE_CANDIDATE
    assert any("unverified" in c for c in rec["caveats"])
    verified = classify(used_long_ago, {"windows": {"30": {}, "90": {}, "180": {}}}, dict(cov, log_file_validation_enabled=True), {})
    from akm_common.labels import LOW_OBSERVED_ACTIVITY
    assert verified["label"] == LOW_OBSERVED_ACTIVITY


def test_session_key_links_from_unverified_logs_are_not_proof():
    sts = {KEY: {"chains": [{"link": sts_model.LINK_PROVEN, "role_account": "444455556666"}]}}
    sts_model.mark_unverified_logs(sts, ACCOUNT, {"444455556666"})
    assert sts[KEY]["chains"][0]["link"] == sts_model.LINK_UNVERIFIED
    kept = {KEY: {"chains": [{"link": sts_model.LINK_PROVEN, "role_account": ACCOUNT}]}}
    assert sts_model.mark_unverified_logs(kept, ACCOUNT, set())[KEY]["chains"][0]["link"] == sts_model.LINK_PROVEN


def test_every_per_key_query_checks_the_records_own_account():
    for builder in queries.PER_KEY_QUERIES:
        q = builder("cloudtrail_logs", ACCOUNT, [KEY], NOW, [30, 90, 180])
        assert f"recipientaccountid = '{ACCOUNT}'" in q.sql, builder.__name__
    down = queries.session_downstream("cloudtrail_logs", [ACCOUNT], ["ASIAEXAMPLE000000001"], NOW, 180)
    assert 'recipientaccountid = "account"' in down.sql
    assert f"recipientaccountid = '{ACCOUNT}'" in queries.key_activity_since("cloudtrail_logs", ACCOUNT, KEY,
                                                                              "2026-12-01T00:00:00Z").sql


# ---------------------------------------------------------------- CheckNoNewAccess against the live policies
class _PagedIAM:
    """Two pages of everything; any lookup of a name the scan listed but IAM does not have fails."""

    def __init__(self):
        self.calls = []

    def get_paginator(self, op):
        pages = {
            "list_user_policies": [{"PolicyNames": ["inline-1"]}, {"PolicyNames": ["inline-2"]}],
            "list_attached_user_policies": [{"AttachedPolicies": [{"PolicyArn": "arn:p1"}]},
                                            {"AttachedPolicies": [{"PolicyArn": "arn:p2"}]}],
            "list_groups_for_user": [{"Groups": [{"GroupName": "g1"}]}, {"Groups": []}],
            "list_group_policies": [{"PolicyNames": ["gi"]}],
            "list_attached_group_policies": [{"AttachedPolicies": [{"PolicyArn": "arn:gp"}]}],
        }[op]
        iam = self

        class P:
            def paginate(self, **kw):
                iam.calls.append(op)
                return pages

        return P()

    def _doc(self, action):
        return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}]}

    def get_user_policy(self, UserName, PolicyName):
        return {"PolicyDocument": self._doc(f"s3:{PolicyName}")}

    def get_policy(self, PolicyArn):
        return {"Policy": {"DefaultVersionId": "v1"}}

    def get_policy_version(self, PolicyArn, VersionId):
        return {"PolicyVersion": {"Document": json.dumps(self._doc(f"ec2:{PolicyArn[-2:]}"))}}

    def get_group_policy(self, GroupName, PolicyName):
        return {"PolicyDocument": self._doc("sqs:gi")}


def test_the_users_policies_are_read_live_every_page():
    iam = _PagedIAM()
    stale = {"policies": {"inline": ["deleted-policy"], "attached": ["arn:deleted"], "groups": ["deleted-group"]}}
    doc = planner.existing_user_policy(iam, "u", stale)
    actions = json.dumps(doc)
    for a in ("s3:inline-1", "s3:inline-2", "ec2:p1", "ec2:p2", "ec2:gp", "sqs:gi"):
        assert a in actions, a
    assert "deleted" not in actions
    assert {"list_user_policies", "list_attached_user_policies", "list_groups_for_user"} <= set(iam.calls)


def test_preflight_blocks_when_the_live_no_new_access_check_fails(monkeypatch):
    from test_execute_and_preflight import BOUNDARY, Settings, _plan
    plan = _plan()
    status = {}
    monkeypatch.setattr(steps.store, "get", lambda t, pk, sk: plan)
    monkeypatch.setattr(steps.store, "key_bundle", lambda t, k: {"profile": profile(), "usage": {}})
    monkeypatch.setattr(steps.store, "update_attrs", lambda t, pk, sk, d: status.update(d))
    monkeypatch.setattr(steps.audit, "record", lambda *a, **k: None)
    monkeypatch.setattr(steps.store, "query_gsi", lambda *a, **k: [])
    monkeypatch.setattr(steps, "discovery_session", lambda *a, **k: None)
    monkeypatch.setattr(steps, "workload_boundary", lambda sess, name: BOUNDARY)
    monkeypatch.setattr(steps, "alarm_states", lambda sess, region, names: [{"name": n, "state": "OK"} for n in names])
    monkeypatch.setattr(steps, "live_no_new_access", lambda plan, sess, s: "FAIL")
    with pytest.raises(steps.GateFailed, match="NO_NEW_ACCESS"):
        steps.preflight({"plan_id": plan["plan_id"], "approved_content_sha256": plan["approved_content_sha256"]}, Settings)
    assert [g["name"] for g in status["blocked_gates"]] == ["NO_NEW_ACCESS"]
    # TOO_LARGE stays a non-blocking "compare by hand" result.
    monkeypatch.setattr(steps, "live_no_new_access", lambda plan, sess, s: "TOO_LARGE")
    ctx = steps.preflight({"plan_id": plan["plan_id"], "approved_content_sha256": plan["approved_content_sha256"]}, Settings)
    assert {g["name"]: g for g in ctx["gates"]}["NO_NEW_ACCESS"]["passed"] is False


def test_preflight_blocks_a_plan_whose_content_changed(monkeypatch):
    from test_execute_and_preflight import BOUNDARY, Settings, _plan
    plan = _plan()
    plan["policy_document"] = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    status = {}
    monkeypatch.setattr(steps.store, "get", lambda t, pk, sk: plan)
    monkeypatch.setattr(steps.store, "key_bundle", lambda t, k: {"profile": profile(), "usage": {}})
    monkeypatch.setattr(steps.store, "update_attrs", lambda t, pk, sk, d: status.update(d))
    monkeypatch.setattr(steps.audit, "record", lambda *a, **k: None)
    monkeypatch.setattr(steps.store, "query_gsi", lambda *a, **k: [])
    monkeypatch.setattr(steps, "discovery_session", lambda *a, **k: None)
    monkeypatch.setattr(steps, "workload_boundary", lambda sess, name: BOUNDARY)
    monkeypatch.setattr(steps, "alarm_states", lambda sess, region, names: [{"name": n, "state": "OK"} for n in names])
    monkeypatch.setattr(steps, "live_no_new_access", lambda plan, sess, s: "PASS")
    with pytest.raises(steps.GateFailed, match="CONTENT_UNCHANGED"):
        steps.preflight({"plan_id": plan["plan_id"]}, Settings)


def test_the_user_data_scanner_requires_an_assignment(monkeypatch):
    from correlation import scanners

    class EC2:
        def describe_instance_attribute(self, InstanceId, Attribute):
            return {"UserData": {"Value": base64.b64encode(f"# {KEY}".encode()).decode()}}

    monkeypatch.setattr(scanners, "client", lambda sess, svc, region: EC2())
    monkeypatch.setattr(scanners, "paginate", lambda c, op, key, **kw: [{"Instances": [{"InstanceId": "i-1"}]}])
    refs, _ = scanners.scan_ec2_user_data(None, ACCOUNT, "us-east-1", [KEY])
    assert refs and refs[0]["verified"] is False
