# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Launch follow-ups from the independent security review of the threat model (1 Dec 2026).

T7: a rotation run's "scheduled" trigger comes from who started it (CloudTrail), never from the run's input alone, and
nothing else in the input is used. Opt-out expiry: a rotation policy's opt-out lapses a set number of days after
approval (rotationOptOutDays, default 90). E4/T7 alerts: EventBridge rules on CloudTrail tell the approvals topic when
a run is started, or a task token answered, by anyone other than the Access Key Migration Assistant roles meant to do it. S2: the
customer role templates can pin their trust to the exact Access Key Migration Assistant role ARNs (AccessKeyMigrationRoleArns), and the ExternalId
can live in Secrets Manager (externalIdSecretName) instead of every function's configuration.
"""
import json
import os
from datetime import timedelta

import pytest

from fixtures import NOW, iso
from akm_common import config as C
from remediation import gates as G
from remediation import rotation
from remediation import trigger_check as TC

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
ACCOUNT, USER = "111122223333", "payments-svc"
USER_ID = "AIDAEXAMPLEUSERID0001"  # an IAM user ID (made up)
EXEC = f"arn:aws:states:us-east-1:{ACCOUNT}:execution:access-key-migration-rotation:run-1"
SCHED = f"arn:aws:iam::{ACCOUNT}:role/access-key-migration-remediation-RotationSchedulerRole1A2B3C"
API = f"arn:aws:iam::{ACCOUNT}:role/access-key-migration-api-ApiFunctionServiceRole9Z8Y"


def _read(*parts):
    return open(os.path.join(ROOT, *parts), encoding="utf-8").read()


def _start_record(execution_arn=EXEC, issuer=SCHED, **over):
    r = {"eventSource": "states.amazonaws.com", "eventName": "StartExecution",
         "userIdentity": {"type": "AssumedRole", "arn": issuer.replace(":role/", ":assumed-role/") + "/session",
                          "sessionContext": {"sessionIssuer": {"type": "Role", "arn": issuer}}},
         "responseElements": {"executionArn": execution_arn, "startDate": "Dec 1, 2026, 10:00:00 AM"}}
    r.update(over)
    return r


def _opt_out_policy(**over):
    p = {"account_id": ACCOUNT, "user_name": USER, "status": "ACTIVE", "interval_days": 90, "created_by": "op@example.com",
         "secret_arn": f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:access-key-migration-demo/payments-AbCdEf",
         "secret_region": "us-east-1", "consumers": [{"type": "LAMBDA_FUNCTION", "region": "us-east-1", "name": "fn"}],
         "user_id": USER_ID,  # recorded at creation; preflight compares it with the live IAM user
         "require_approval_each_run": False,
         "policy_approvals": [{"by": "a@x", "sub": "s-a", "at": iso(NOW - timedelta(days=30))},
                              {"by": "b@x", "sub": "s-b", "at": iso(NOW - timedelta(days=30))}],
         "approved_at": iso(NOW - timedelta(days=30)), "approved_successful_runs": G.ROTATION_APPROVED_RUNS_BEFORE_OPT_OUT,
         "last_run": {"outcome": "SUCCEEDED", "at": iso(NOW - timedelta(days=95))}}
    p.update(over)
    return p


class S:
    table_name, audit_table_name, approvals_topic_arn = "t", "a", f"arn:aws:sns:us-east-1:{ACCOUNT}:topic"
    enable_writes, home_region, rotation_opt_out_days, scheduler_role_arn = True, "us-east-1", 90, SCHED


@pytest.fixture
def quiet(monkeypatch):
    calls = {"audit": [], "notify": [], "steps": []}
    monkeypatch.setattr(rotation, "utcnow", lambda: NOW)
    monkeypatch.setattr(rotation.audit, "record", lambda *a, **k: calls["audit"].append(a))
    monkeypatch.setattr(rotation, "notify", lambda *a, **k: calls["notify"].append(a))
    monkeypatch.setattr(rotation.store, "update_run", lambda t, pk, sk, f, arn, attrs: calls["steps"].append(attrs["step"]))
    return calls


# --- CloudTrail record parsing ---------------------------------------------------------------------------------------

def test_the_start_record_is_matched_by_execution_and_its_role_is_the_session_issuer():
    recs = [_start_record(execution_arn=EXEC.replace("run-1", "run-0")), _start_record()]
    assert TC.find_start(recs, EXEC) is recs[1]
    assert TC.classify_start(recs[1], SCHED) == ("SCHEDULER", SCHED)
    assert TC.classify_start(_start_record(issuer=API), SCHED) == ("OTHER", API)
    assert TC.classify_start(None, SCHED) == ("NOT_FOUND", None)
    # An IAM user calls without a session issuer: its own ARN is used.
    user = _start_record()
    user["userIdentity"] = {"type": "IAMUser", "arn": f"arn:aws:iam::{ACCOUNT}:user/alice"}
    assert TC.classify_start(user, SCHED) == ("OTHER", f"arn:aws:iam::{ACCOUNT}:user/alice")


def test_failed_calls_other_events_and_an_empty_scheduler_setting_never_count():
    assert TC.find_start([_start_record(errorCode="AccessDenied")], EXEC) is None
    assert TC.find_start([_start_record(eventName="StopExecution")], EXEC) is None
    assert TC.find_start([_start_record()], "") is None
    assert TC.classify_start(_start_record(), "")[0] == "OTHER"  # no scheduler role configured: not trusted


def test_lookup_reads_every_page_from_before_the_run_started():
    seen = []

    class CT:
        def lookup_events(self, **kw):
            seen.append(kw)
            if "NextToken" not in kw:
                return {"Events": [{"CloudTrailEvent": json.dumps(_start_record(execution_arn="x"))},
                                   {"CloudTrailEvent": "not json"}], "NextToken": "p2"}
            return {"Events": [{"CloudTrailEvent": json.dumps(_start_record())}]}

    recs = TC.lookup_start_records(CT(), NOW, NOW + timedelta(minutes=5))
    assert [r["responseElements"]["executionArn"] for r in recs] == ["x", EXEC]
    assert seen[0]["LookupAttributes"] == [{"AttributeKey": "EventName", "AttributeValue": "StartExecution"}]
    assert seen[0]["StartTime"] < NOW and seen[1]["NextToken"] == "p2"


# --- opt-out expiry --------------------------------------------------------------------------------------------------

def test_the_opt_out_lapses_after_the_set_number_of_days():
    pol = _opt_out_policy(approved_at=iso(NOW - timedelta(days=89)))
    assert G.rotation_run_needs_approval(pol, "schedule", NOW, 90)[0] is False
    late = _opt_out_policy(approved_at=iso(NOW - timedelta(days=91)))
    needs, why = G.rotation_run_needs_approval(late, "schedule", NOW, 90)
    assert needs is True and "lapsed" in why and "create it again" in why
    assert G.rotation_run_needs_approval(late, "schedule", NOW, 365)[0] is False  # a longer setting
    assert G.rotation_run_needs_approval(late, "schedule", NOW)[0] is True  # default: ROTATION_OPT_OUT_MAX_DAYS
    assert G.ROTATION_OPT_OUT_MAX_DAYS == 90


def test_without_an_approval_date_the_opt_out_cannot_apply():
    pol = _opt_out_policy(approved_at=None, policy_approvals=[{"by": "a@x", "sub": "s-a"}, {"by": "b@x", "sub": "s-b"}])
    needs, why = G.rotation_run_needs_approval(pol, "schedule", NOW)
    assert needs is True and "no approval date" in why
    # The latest approval's date is used when approved_at is missing.
    recent = _opt_out_policy(approved_at=None)
    assert G.rotation_run_needs_approval(recent, "schedule", NOW)[0] is False


def test_the_setting_reaches_the_functions(monkeypatch):
    monkeypatch.setenv("AKM_ROTATION_OPT_OUT_DAYS", "365")
    assert C.Settings.load().rotation_opt_out_days == 365
    ts = _read("infra", "lib", "config.ts")
    assert "rotationOptOutDays: number;" in ts and "AKM_ROTATION_OPT_OUT_DAYS: String(cfg.rotationOptOutDays)" in ts
    assert "rotationOptOutDays must be a whole number of days from 1 to 365" in ts
    assert json.loads(_read("infra", "cdk.json"))["context"]["access-key-migration"]["rotationOptOutDays"] == 90


# --- preflight -------------------------------------------------------------------------------------------------------

def _preflight_fakes(monkeypatch, pol):
    class IAM:
        def get_user(self, UserName):
            return {"User": {"UserName": UserName, "UserId": USER_ID}}

        def list_access_keys(self, UserName):
            return {"AccessKeyMetadata": [{"AccessKeyId": "AKIAEXAMPLEOLD00001", "Status": "Active"}]}

    class SM:
        def describe_secret(self, SecretId):
            return {"Tags": [{"Key": "access-key-migration:managed", "Value": "true"}], "RotationEnabled": False}

    monkeypatch.setattr(rotation.store, "get", lambda t, pk, sk: pol)
    monkeypatch.setattr(rotation.store, "claim_run", lambda *a, **k: True)
    monkeypatch.setattr(rotation.store, "key_bundle", lambda t, k: {})
    monkeypatch.setattr(rotation, "discovery_session", lambda *a, **k: object())
    monkeypatch.setattr(rotation, "client", lambda sess, svc, region=None: IAM() if svc == "iam" else SM())
    monkeypatch.setattr(rotation.G, "all_passed", lambda gates: True)


def test_preflight_uses_only_the_known_input_fields(monkeypatch, quiet):
    _preflight_fakes(monkeypatch, _opt_out_policy(require_approval_each_run=True))
    forged = {"account_id": ACCOUNT, "user_name": USER, "trigger": "schedule", "execution_arn": EXEC,
              "approvals": {"run": {"decision": "APPROVED", "approver": "nobody"}}, "require_approval": False,
              "trigger_confirmed": True, "trigger_check": {"retry": False}, "old_key_id": "AKIAEXAMPLEFORGED01"}
    ctx = rotation.preflight(forged, S)
    assert ctx["approvals"] == {} and ctx["require_approval"] is True and ctx["trigger_confirmed"] is False
    assert ctx["old_key_id"] == "AKIAEXAMPLEOLD00001"


def test_a_scheduled_run_that_would_skip_its_approval_first_waits_for_cloudtrail(monkeypatch, quiet):
    _preflight_fakes(monkeypatch, _opt_out_policy())
    ctx = rotation.preflight({"account_id": ACCOUNT, "user_name": USER, "trigger": "schedule", "execution_arn": EXEC}, S)
    assert ctx["verify_trigger"] is True and ctx["require_approval"] is True
    assert "Confirming in CloudTrail" in ctx["approval_reason"]
    assert ctx["trigger_check"] == {"attempts": 0, "max_attempts": rotation.TRIGGER_CHECK_ATTEMPTS, "retry": False}
    assert quiet["steps"][-1] == "CONFIRMING_SCHEDULE"


def test_runs_started_by_hand_or_with_an_unknown_trigger_are_never_checked(monkeypatch, quiet):
    _preflight_fakes(monkeypatch, _opt_out_policy())
    for trig in ("manual", "SCHEDULE", "anything"):
        ctx = rotation.preflight({"account_id": ACCOUNT, "user_name": USER, "trigger": trig, "execution_arn": EXEC}, S)
        assert ctx["verify_trigger"] is False and ctx["require_approval"] is True and ctx["trigger"] == "manual"


# --- verify_trigger --------------------------------------------------------------------------------------------------

def _verify(monkeypatch, records=None, error=None, pol=None, attempts=0):
    class CT:
        def lookup_events(self, **kw):
            if error:
                raise error
            return {"Events": [{"CloudTrailEvent": json.dumps(r)} for r in (records or [])]}

    monkeypatch.setattr(rotation, "local_client", lambda svc, region=None: CT())
    monkeypatch.setattr(rotation.store, "get", lambda t, pk, sk: pol or _opt_out_policy())
    ctx = {"account_id": ACCOUNT, "user_name": USER, "trigger": "schedule", "execution_arn": EXEC,
           "started_at": iso(NOW), "require_approval": True, "verify_trigger": True, "trigger_confirmed": False,
           "trigger_check": {"attempts": attempts, "max_attempts": rotation.TRIGGER_CHECK_ATTEMPTS, "retry": False}}
    return rotation.verify_trigger(ctx, S)


def test_the_approval_is_skipped_only_when_the_scheduler_role_started_the_run(monkeypatch, quiet):
    ctx = _verify(monkeypatch, [_start_record()])
    assert ctx["require_approval"] is False and ctx["trigger_confirmed"] is True
    assert ctx["trigger_check"]["status"] == "SCHEDULER" and ctx["trigger_check"]["retry"] is False
    assert "CloudTrail confirms" in ctx["approval_reason"] and quiet["steps"][-1] == "CREATING_KEY"
    assert quiet["audit"][-1][2] == "ROTATION_TRIGGER_CHECKED"


def test_a_run_started_by_anyone_else_waits_and_is_reported(monkeypatch, quiet):
    ctx = _verify(monkeypatch, [_start_record(issuer=API)])
    assert ctx["require_approval"] is True and ctx["trigger_confirmed"] is False
    assert API in ctx["approval_reason"] and quiet["notify"] and quiet["steps"][-1] == "WAITING_FOR_APPROVAL"


def test_no_record_yet_retries_then_waits_for_an_approver(monkeypatch, quiet):
    first = _verify(monkeypatch, [])
    assert first["trigger_check"]["retry"] is True and first["trigger_check"]["attempts"] == 1
    assert first["require_approval"] is True and not quiet["audit"]
    last = _verify(monkeypatch, [], attempts=rotation.TRIGGER_CHECK_ATTEMPTS - 1)
    assert last["trigger_check"]["retry"] is False and last["require_approval"] is True
    assert "did not show who started this run within about 30 minutes" in last["approval_reason"]


def test_a_cloudtrail_error_never_skips_the_approval(monkeypatch, quiet):
    from botocore.exceptions import ClientError
    err = ClientError({"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "LookupEvents")
    ctx = _verify(monkeypatch, error=err)
    assert ctx["trigger_check"]["status"] == "ERROR" and ctx["trigger_check"]["retry"] is True
    ctx = _verify(monkeypatch, error=err, attempts=rotation.TRIGGER_CHECK_ATTEMPTS - 1)
    assert ctx["require_approval"] is True and ctx["trigger_check"]["retry"] is False


def test_the_policy_is_read_again_after_the_wait(monkeypatch, quiet):
    lapsed = _opt_out_policy(approved_at=iso(NOW - timedelta(days=120)))
    assert _verify(monkeypatch, [_start_record()], pol=lapsed)["require_approval"] is True
    disabled = _opt_out_policy(status="DISABLED")
    ctx = _verify(monkeypatch, [_start_record()], pol=disabled)
    assert ctx["require_approval"] is True and "disabled" in ctx["approval_reason"]


def test_the_execution_id_always_comes_from_the_state_machine(monkeypatch):
    got = {}
    monkeypatch.setattr(rotation, "ACTIONS", {"probe": lambda ctx, s: got.update(ctx) or ctx})
    monkeypatch.setattr(rotation.Settings, "load", staticmethod(lambda: S))
    rotation.handler({"action": "probe", "ctx": {"execution_arn": "forged"}, "execution_arn": EXEC}, None)
    assert got["execution_arn"] == EXEC


# --- workflow and infrastructure -------------------------------------------------------------------------------------

def test_the_rotation_workflow_checks_the_trigger_before_the_approval_choice():
    st = json.loads(_read("infra", "statemachines", "rotation.asl.json"))["States"]
    assert st["Preflight"]["Next"] == "ConfirmTrigger"
    assert st["ConfirmTrigger"]["Choices"][0]["Next"] == "WaitForTrail" and st["ConfirmTrigger"]["Default"] == "NeedApproval"
    assert st["WaitForTrail"]["Seconds"] == rotation.TRIGGER_CHECK_WAIT_SECONDS
    v = st["VerifyTrigger"]
    assert v["Parameters"]["Payload"] == {"action": "verify_trigger", "ctx.$": "$", "execution_arn.$": "$$.Execution.Id"}
    assert v["Catch"][0]["Next"] == "RecordBlocked" and v["Next"] == "TriggerChecked"
    assert st["TriggerChecked"]["Choices"][0]["Next"] == "WaitForTrail" and st["TriggerChecked"]["Default"] == "NeedApproval"
    targets = {c["Next"] for s in st.values() for c in s.get("Choices", []) + s.get("Catch", [])}
    targets |= {s[k] for s in st.values() for k in ("Next", "Default") if k in s}
    assert targets <= set(st), targets - set(st)
    assert "verify_trigger" in rotation.ACTIONS


def test_the_rotation_function_may_look_up_cloudtrail_and_knows_the_scheduler_role():
    ts = _read("infra", "lib", "remediation-stack.ts")
    assert "rotation.addEnvironment('AKM_SCHEDULER_ROLE_ARN', this.schedulerRole.roleArn);" in ts
    assert "actions: ['cloudtrail:LookupEvents'], resources: ['*']" in ts


# --- E4/T7 alerts ----------------------------------------------------------------------------------------------------

def test_alert_rules_cover_both_workflows_and_task_tokens():
    ts = _read("infra", "lib", "alerts.ts")
    assert "eventName: ['StartExecution']" in ts and "requestParameters: { stateMachineArn: [stateMachineArn] }" in ts
    assert "eventName: ['SendTaskSuccess', 'SendTaskFailure', 'SendTaskHeartbeat']" in ts
    # Anyone except the allowed roles: other assumed roles, and callers that are not assumed roles (users, root).
    assert "sessionIssuer: { arn: [{ 'anything-but': allowed }] }" in ts
    assert "type: [{ 'anything-but': ['AssumedRole'] }]" in ts
    assert "startedByOthersPattern(p.rotationStateMachineArn, [p.schedulerRoleArn, p.apiRoleArn])" in ts
    assert "startedByOthersPattern(p.migrationStateMachineArn, [p.apiRoleArn])" in ts
    assert "taskTokenByOthersPattern([p.apiRoleArn])" in ts
    assert "sns.Topic.fromTopicArn(" in ts  # imported: the API stack never edits the topic policy (no stack cycle)


def test_alerts_say_what_they_do_not_cover_and_have_no_empty_error_field():
    ts = _read("infra", "lib", "alerts.ts")
    # Found in the live test (1 Dec 2026): a made-up token is refused and CloudTrail does not record the call.
    assert "only for a valid task token" in ts and "is not recorded, so it raises no alert" in ts
    assert "(error: " not in ts and "Error code (empty if the call succeeded)" in ts


def test_0132_release_documents():
    version = _read("VERSION").strip()
    assert tuple(int(x) for x in version.split(".")) >= (0, 1, 32)
    log = _read("docs", "CHANGELOG.md")
    assert "## " + version + " - " in log and "TESTCOUNT" not in log
    tm = _read("docs", "THREAT_MODEL.md")
    assert "Version **" + version + "**" in tm and "(open: detection)" not in tm and "(open: derive the trigger)" not in tm
    assert tm.count("| Done:") >= 2
    assert "task token is answered, by anyone other than the assistant's own roles" in _read("SECURITY.md")


def test_alert_rules_are_wired_to_the_real_roles_and_the_topic_allows_them():
    api = _read("infra", "lib", "api-stack.ts")
    assert "addRunAlerts(this, {" in api and "apiRoleArn: fn.role!.roleArn" in api
    assert "schedulerRoleArn: remediation.schedulerRole.roleArn" in api and "topicArn: remediation.topic.topicArn" in api
    rem = _read("infra", "lib", "remediation-stack.ts")
    assert "sid: 'AllowEventBridgeRulesInThisAccount'" in rem and "actions: ['sns:Publish']" in rem
    data = _read("infra", "lib", "data-stack.ts")
    assert "AllowEventBridgeRulesInThisAccountToPublishToEncryptedTopics" in data
    assert "actions: ['kms:GenerateDataKey*', 'kms:Decrypt']" in data
    for src in (rem, data):
        assert "StringEquals: { 'aws:SourceAccount': this.account }" in src
    # Only Access Key Migration Assistant's own alert rules may publish, not any EventBridge rule in the account (code review comment).
    assert "ArnLike: { 'aws:SourceArn': `arn:${this.partition}:events:${this.region}:${this.account}:rule/${cfg.prefix}-alert-*` }" in rem
    alerts = _read("infra", "lib", "alerts.ts")
    assert "ruleName: `${p.prefix}-alert-" in alerts


# --- detach without the tag, and the documents ----------------------------------------------------------------------

def _statement_block(code, sid):
    return next(b for b in code.split("- Sid:")[1:] if b.split("\n", 1)[0].strip() == sid)


def test_removing_the_opt_in_tag_never_blocks_detaching_an_akm_policy():
    code = "\n".join(l for l in _read("customer-templates", "remediation-role.yaml").splitlines()
                     if not l.strip().startswith("#"))
    b = _statement_block(code, "DetachAccessKeyMigrationPoliciesFromOptedInRoles")
    assert "iam:DetachRolePolicy" in b and "policy/access-key-migration/*" in b
    assert "remediation-allowed" not in b and "PermissionsBoundary" not in b
    # Attaching still needs both the tag and the boundary.
    a = _statement_block(code, "AttachAccessKeyMigrationPoliciesToBoundedOptedInRoles")
    assert '"aws:ResourceTag/access-key-migration:remediation-allowed": "true"' in a and '"iam:PermissionsBoundary"' in a


def test_the_documents_carry_the_review_follow_ups():
    sec, readme, tm = _read("SECURITY.md"), _read("README.md"), _read("docs", "THREAT_MODEL.md")
    for text in (sec, readme):
        assert "permission to deploy code as" in text and "one workload at a time" in text
        assert "rolled back" in text
    assert "ECS returns them in plaintext" in sec and "environment variables (plaintext)" in readme
    assert "covered by unit tests" in sec and "rotationOptOutDays" in sec
    assert "T1 and E2 for the first" in tm and "T2 and T5 for the second" in tm
    assert "section 7, T5 and E2" not in tm
    t1 = next(l for l in tm.splitlines() if l.startswith("| **T1** |"))
    assert "limits privilege escalation, not data access" in t1


# --- S2: ExternalId in Secrets Manager, trust pinned to role ARNs ------------------------------------------------------

import re as _re

from akm_common import aws as AWS

# Name of the (fake) Secrets Manager secret that holds the ExternalId in these tests. Not a secret value.
EXT_ID_REF = "access-key-migration/external-id"


class _Settings:
    partition = "aws"

    def __init__(self, external_id="", id_ref=""):
        self.external_id, self.external_id_secret = external_id, id_ref


def _fake_boto(monkeypatch, stored="0123456789abcdef0123", fail=None):
    calls = {"sm_reads": 0, "assume_role": []}

    class SM:
        def get_secret_value(self, SecretId):
            calls["sm_reads"] += 1
            calls["secret_id"] = SecretId
            if fail:
                raise fail
            return {"SecretString": stored}

    class STS:
        def assume_role(self, **kw):
            calls["assume_role"].append(kw)
            return {"Credentials": {"AccessKeyId": "AKIAEXAMPLETEMP00001", "SecretAccessKey": "x", "SessionToken": "y"}}  # gitleaks:allow (fake key ID)

    monkeypatch.setattr(AWS.boto3, "client", lambda svc, **kw: SM() if svc == "secretsmanager" else STS())
    monkeypatch.setattr(AWS.boto3, "Session", lambda **kw: object())
    monkeypatch.setattr(AWS, "_external_id_cache", {})
    monkeypatch.setattr(AWS, "_cache", {})
    return calls


def test_the_external_id_is_read_from_the_secret_once_and_sent_with_assume_role(monkeypatch):
    calls = _fake_boto(monkeypatch, stored="  0123456789abcdef0123\n")
    st = _Settings(id_ref=EXT_ID_REF)
    assert AWS.external_id(st) == "0123456789abcdef0123" and AWS.external_id(st) == "0123456789abcdef0123"
    assert calls["sm_reads"] == 1 and calls["secret_id"] == EXT_ID_REF  # cached
    AWS.discovery_session(ACCOUNT, type("S", (), {"partition": "aws", "external_id": "",
                                                  "external_id_secret": EXT_ID_REF,
                                                  "discovery_role_name": "AccessKeyMigrationDiscoveryRole"})(), "test")
    assert calls["assume_role"][0]["ExternalId"] == "0123456789abcdef0123"


def test_an_external_id_in_the_environment_still_works_without_secrets_manager(monkeypatch):
    calls = _fake_boto(monkeypatch)
    assert AWS.external_id(_Settings(external_id="fromenv-0123456789")) == "fromenv-0123456789"
    assert AWS.external_id(_Settings()) == "" and calls["sm_reads"] == 0


def test_an_unreadable_or_invalid_secret_stops_the_call(monkeypatch):
    from botocore.exceptions import ClientError
    _fake_boto(monkeypatch, fail=ClientError({"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "GetSecretValue"))
    with pytest.raises(AWS.ExternalIdError) as e:
        AWS.external_id(_Settings(id_ref=EXT_ID_REF))
    assert "Could not read" in str(e.value) and str(e.value).endswith("ClientError")  # no error text leaked
    for bad in ("short", '{"externalId": "0123456789abcdef0123"}', ""):
        _fake_boto(monkeypatch, stored=bad)
        with pytest.raises(AWS.ExternalIdError):
            AWS.external_id(_Settings(id_ref=EXT_ID_REF))


def test_settings_load_the_secret_name(monkeypatch):
    monkeypatch.setenv("AKM_EXTERNAL_ID_SECRET", EXT_ID_REF)
    monkeypatch.delenv("AKM_EXTERNAL_ID", raising=False)
    st = C.Settings.load()
    assert st.external_id_secret == EXT_ID_REF and st.external_id == ""


def test_the_cdk_setting_keeps_the_value_out_of_the_functions():
    ts = _read("infra", "lib", "config.ts")
    assert "externalIdSecretName: string;" in ts and "'externalIdSecretName'" in ts
    assert "...(cfg.externalIdSecretName ? {} : { AKM_EXTERNAL_ID: cfg.externalId })" in ts
    assert "AKM_EXTERNAL_ID_SECRET" not in ts  # not in every function: only those that assume customer roles
    assert "set either externalIdSecretName (recommended) or externalId, not both" in ts
    assert json.loads(_read("infra", "cdk.json"))["context"]["access-key-migration"]["externalIdSecretName"] == ""
    lam = _read("infra", "lib", "lambda.ts")
    assert "export function allowAssumeCustomerRole(" in lam
    assert "secret:${cfg.externalIdSecretName}-??????" in lam and "secretsmanager:GetSecretValue" in lam
    assert "fn.addEnvironment('AKM_EXTERNAL_ID_SECRET', cfg.externalIdSecretName);" in lam
    for stack in ("pipeline-stack.ts", "remediation-stack.ts", "api-stack.ts"):
        src = _read("infra", "lib", stack)
        assert "allowAssumeCustomerRole(" in src and "assumeRoleStatement(" not in src, stack
        assert "'DiscoveryCallerRoleArns'" in src, stack
    assert "'RemediationCallerRoleArns'" in _read("infra", "lib", "remediation-stack.ts")


def _yaml_pattern(template, param):
    """The AllowedPattern of `param`, unescaped the way YAML reads a double-quoted string."""
    after = template.split(f"  {param}:\n", 1)[1]
    raw = _re.search(r'AllowedPattern: "(.+)"', after).group(1)
    return raw.replace("\\\\", "\\")


@pytest.mark.parametrize("name", ["discovery-role.yaml", "remediation-role.yaml"])
def test_both_customer_roles_require_their_trust_pinned_to_exact_role_arns(name):
    t = _read("customer-templates", name)
    assert "Default" not in t.split("  AccessKeyMigrationRoleArns:\n", 1)[1].split("Description", 1)[0]  # required
    assert "PinRoleArns" not in t and "!If" not in t.split("AssumeRolePolicyDocument", 1)[1].split("Tags:", 1)[0]
    assert 'ArnEquals: { "aws:PrincipalArn": !Ref AccessKeyMigrationRoleArns }' in t
    assert t.count('StringEquals: { "sts:ExternalId": !Ref ExternalId }') == 1
    pat = _re.compile(_yaml_pattern(t, "AccessKeyMigrationRoleArns"))
    ok = [f"arn:aws:iam::{ACCOUNT}:role/access-key-migration-pipeline-InventoryServiceRoleA1B2C3-AbCdEfGhIjKl"]
    bad = ["", f"arn:aws:iam::{ACCOUNT}:user/alice", "*", f"arn:aws:iam::{ACCOUNT}:role/*x y", "access-key-migration-api"]
    assert all(pat.fullmatch(v) for v in ok) and not any(pat.fullmatch(v) for v in bad)


def test_the_role_arn_script_reads_the_stack_outputs():
    sh = _read("tools", "akm_role_arns.sh")
    assert "set -euo pipefail" in sh and "DiscoveryCallerRoleArns" in sh and "RemediationCallerRoleArns" in sh
    for pair in ("pipeline:DiscoveryCallerRoleArns", "remediation:DiscoveryCallerRoleArns", "api:DiscoveryCallerRoleArns",
                 "remediation:RemediationCallerRoleArns"):
        assert pair in sh


def _run_role_arn_script(tmp_path, fake_aws):
    import stat, subprocess
    fake = tmp_path / "aws"
    fake.write_text("#!/bin/bash\n" + fake_aws)
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    env = dict(os.environ, PATH=f"{tmp_path}:{os.environ.get('PATH', '')}")
    # Fixed argument list: runs the repo's own script, with a fake `aws` first on PATH.
    return subprocess.run(["bash", os.path.join(ROOT, "tools", "akm_role_arns.sh")], env=env,  # nosec B603 B607
                          capture_output=True, text=True)


# A fake `aws`: prints a role ARN for each stack named in --stack-name, except the stacks listed in $SKIP.
FAKE_AWS = (
    'stack=""; while [ $# -gt 0 ]; do [ "$1" = --stack-name ] && stack="$2"; shift; done\n'
    'for s in $SKIP; do [ "$s" = "$stack" ] && { echo None; exit 0; }; done\n'
    'echo "arn:aws:iam::111122223333:role/$stack-Fn"\n'
)


def test_the_role_arn_script_explains_missing_outputs_instead_of_stopping(tmp_path):
    """With set -euo pipefail, a missing output must reach the error message, not end the script silently."""
    import shutil
    if not shutil.which("bash"):
        pytest.skip("bash not available")
    r = _run_role_arn_script(tmp_path, "echo None\n")
    assert r.returncode == 1 and "Could not read the role ARNs" in r.stderr
    r = _run_role_arn_script(tmp_path, "exit 254\n")  # no such stack
    assert r.returncode == 1 and "Could not read the role ARNs" in r.stderr


def test_the_role_arn_script_refuses_a_partial_list(tmp_path):
    """One stack missing its output must fail and name it, not print the other stacks' roles (code review comment)."""
    import shutil
    if not shutil.which("bash"):
        pytest.skip("bash not available")
    r = _run_role_arn_script(tmp_path, "SKIP=access-key-migration-api\n" + FAKE_AWS)
    assert r.returncode == 1 and "access-key-migration-api DiscoveryCallerRoleArns" in r.stderr and "arn:" not in r.stdout
    r = _run_role_arn_script(tmp_path, "SKIP=\n" + FAKE_AWS)
    assert r.returncode == 0, r.stderr
    lines = r.stdout.splitlines()
    assert lines[1] == ",".join(f"arn:aws:iam::111122223333:role/access-key-migration-{s}-Fn" for s in ("api", "pipeline", "remediation"))
    assert lines[4] == "arn:aws:iam::111122223333:role/access-key-migration-remediation-Fn"


def test_remediation_callers_have_fixed_role_names_the_fallback_trust_rule_matches():
    """Found in the 0.2.0 sandbox deploy: with the longer prefix, CloudFormation cut the generated role names to
    access-key-migration-remed-StepsServiceRole... and access-key-migration-reme-RotationStepsServiceRole..., which
    the remediation role's fallback rule (<prefix>-remediation-*) does not match, so every write step would have
    been refused unless the ARNs were pinned. The two callers now have fixed names under that rule."""
    import re
    src = open(os.path.join(ROOT, "infra/lib/remediation-stack.ts")).read()
    names = {}
    for fn in ("Steps", "RotationSteps"):
        m = re.search(r"pyFn\(this, '" + fn + r"', \{[^}]*roleName: `([^`]+)`", src, re.S)
        assert m, f"{fn} must have a fixed roleName"
        names[fn] = m.group(1)
        assert names[fn].startswith("${cfg.prefix}-remediation-"), names[fn]
    tpl = open(os.path.join(ROOT, "customer-templates/remediation-role.yaml")).read()
    assert "ArnEquals" in tpl  # the remediation role trusts exactly these ARNs
    # Longest case: a 21-character prefix (the CDK limit) and the longest Region names fit IAM's 64 characters.
    for name in names.values():
        worst = name.replace("${cfg.prefix}", "p" * 21).replace("${this.region}", "ap-southeast-5")
        assert len(worst) <= 64, worst
    # Both still appear in the outputs the role ARN script reads.
    assert "RemediationCallerRoleArns" in src and "[steps, rotation]" in src
