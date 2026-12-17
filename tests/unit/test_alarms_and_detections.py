# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Health alarms, security detections and the daily alert canary.

The CDK code is read as text, so these tests run without Node.js; the rules' live patterns are checked against the
canary's sample events in a test account (EventBridge TestEventPattern), not here.
"""
import json
import logging
import os
import re

import pytest

from api import handler
from akm_common.token_verify import TokenError, TokenExpiredError
from monitoring import alert_canary as canary

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")


def _read(rel):
    with open(os.path.join(ROOT, rel)) as f:
        return f.read()


ALERTS = _read("infra/lib/alerts.ts")
ALARMS = _read("infra/lib/alarms.ts")
API = _read("infra/lib/api-stack.ts")
DATA = _read("infra/lib/data-stack.ts")
REMEDIATION = _read("infra/lib/remediation-stack.ts")
PIPELINE = _read("infra/lib/pipeline-stack.ts")
TEMPLATE = _read("customer-templates/remediation-role.yaml")
MAX_PREFIX = 21  # config.ts allows prefixes of 2-21 characters


def _kebab(rule_id):
    return re.sub(r"([a-z])([A-Z])", r"\1-\2", rule_id).lower()


def _rule_ids():
    return re.findall(r"\[\s*'([A-Z][A-Za-z]+)', [`'][^,]*(?:the |a |one |an )", ALERTS)


ENV = {
    "AKM_PREFIX": "access-key-migration", "AKM_HOME_ACCOUNT": "111122223333", "AWS_REGION": "us-east-1",
    "AKM_APPROVALS_TOPIC_ARN": "arn:aws:sns:us-east-1:111122223333:access-key-migration-approvals",
    "AKM_DISCOVERY_ROLE": "AccessKeyMigrationDiscoveryRole", "AKM_REMEDIATION_ROLE": "AccessKeyMigrationRemediationRole",
    "AKM_API_ROLE_ARN": "arn:aws:iam::111122223333:role/access-key-migration-api-ApiServiceRole-EXAMPLE",
    "AKM_SCHEDULER_ROLE_ARN": "arn:aws:iam::111122223333:role/access-key-migration-remed-RotationSchedulerRole-EXAMPLE",
    "AKM_REMEDIATION_CALLER_ROLE_ARNS": "arn:aws:iam::111122223333:role/access-key-migration-remediation-steps-us-east-1,"
                                        "arn:aws:iam::111122223333:role/access-key-migration-remediation-rotation-us-east-1",
    "AKM_MIGRATION_SM_ARN": "arn:aws:states:us-east-1:111122223333:stateMachine:access-key-migration-migration",
    "AKM_ROTATION_SM_ARN": "arn:aws:states:us-east-1:111122223333:stateMachine:access-key-migration-rotation",
    "AKM_STACK_NAMES": "access-key-migration-data,access-key-migration-api", "AKM_ENABLE_WRITES": "false",
}


# ---------------------------------------------------------------- rules
def test_every_alert_rule_name_fits_the_64_character_limit_with_the_longest_prefix():
    ids = _rule_ids()
    assert len(ids) >= 8, ids
    for rid in ids:
        assert len("x" * MAX_PREFIX + "-alert-" + _kebab(rid)) <= 64, rid


def test_the_canary_checks_exactly_the_rules_that_exist():
    expected = {_kebab(r) for r in _rule_ids()}
    with_writes_off = {c[0] for c in canary.cases(canary.Ctx(ENV))}
    with_writes_on = {c[0] for c in canary.cases(canary.Ctx(dict(ENV, AKM_ENABLE_WRITES="true")))}
    assert with_writes_off == expected
    assert with_writes_on == expected - {"remediation-role-used-writes-off"}
    assert "if (!p.enableWrites)" in ALERTS  # that rule exists only while write mode is off


def test_assume_role_rules_receive_read_only_management_events():
    # sts:AssumeRole is a read-only management event: a rule in the plain ENABLED state never sees it.
    assert "ALL_MANAGEMENT_EVENTS = 'ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS'" in ALERTS
    assert "addPropertyOverride('State', ALL_MANAGEMENT_EVENTS)" in ALERTS
    for rid, needs_all in (("DiscoveryRoleAssumedByOthers", True), ("RemediationRoleAssumedByOthers", True),
                           ("StacksChangedOutsideDeploys", False), ("IamChangesToAssistantRoles", False),
                           ("RemediationRoleUsedWritesOff", False)):
        start = ALERTS.index("['%s'," % rid)
        entry = ALERTS[start:ALERTS.index("\n", ALERTS.index("Pattern(", start))]
        assert entry.rstrip().endswith("true]," if needs_all else ("false],", "false]);")), (rid, entry[-40:])
    states = {c[0]: c[1] for c in canary.cases(canary.Ctx(ENV))}
    assert states["discovery-role-assumed-by-others"] == states["remediation-role-assumed-by-others"] == canary.ALL_MANAGEMENT_EVENTS
    assert {s for k, s in states.items() if "assumed" not in k} == {"ENABLED"}


def test_stack_and_iam_detections_exclude_deployments_only():
    assert "anything-but': { prefix: 'cdk-' }" in ALERTS  # CDK bootstrap roles deploy the stacks
    assert "invokedBy: [{ exists: false }, { 'anything-but': ['cloudformation.amazonaws.com'] }]" in ALERTS
    assert "WORKLOAD_BOUNDARY_POLICY_NAME = 'AccessKeyMigrationWorkloadBoundary'" in API
    assert "ManagedPolicyName: AccessKeyMigrationWorkloadBoundary" in TEMPLATE


def test_the_remediation_rule_allows_only_the_two_fixed_caller_roles():
    assert "`arn:${Aws.PARTITION}:iam::${this.account}:role/${cfg.prefix}-remediation-${s}-${this.region}`" in API
    assert "roleName: `${cfg.prefix}-remediation-steps-${this.region}`" in REMEDIATION
    assert "roleName: `${cfg.prefix}-remediation-rotation-${this.region}`" in REMEDIATION


# ---------------------------------------------------------------- alarms and who may publish
def test_alarms_are_named_with_the_prefix_and_only_those_may_publish():
    assert "export const ALARM_NAME_PART = 'alarm'" in ALARMS
    arn = ":alarm:${cfg.prefix}-alarm-*"
    assert "principals: [new iam.ServicePrincipal('cloudwatch.amazonaws.com')]" in REMEDIATION and arn in REMEDIATION
    assert "principals: [new iam.ServicePrincipal('cloudwatch.amazonaws.com')]" in DATA and arn in DATA
    for text in (REMEDIATION, DATA):
        block = text[text.index("cloudwatch.amazonaws.com"):][:600]
        assert "'aws:SourceAccount': this.account" in block


def test_each_stack_alarms_on_its_functions_and_the_api_on_errors_and_floods():
    assert "addFunctionAlarms(this, cfg.prefix, 'pipeline', all)" in PIPELINE
    assert "addStateMachineAlarm(this, cfg.prefix, 'scan-failed'" in PIPELINE
    assert "addFunctionAlarms(this, cfg.prefix, 'remediation', [...fns, reconcile])" in REMEDIATION
    assert "addTopicDeliveryAlarm(this, cfg.prefix, this.topic)" in REMEDIATION
    assert "addFunctionAlarms(this, cfg.prefix, 'api', [fn, canary])" in API
    assert "addApiAlarms(this, cfg.prefix, api.restApiName" in API
    assert "MAX_METRICS_PER_ALARM = 10" in ALARMS and "fns.length > MAX_METRICS_PER_ALARM" in ALARMS
    pipeline_fns = re.search(r"const all = \[([^\]]*)\]", PIPELINE).group(1).split(",")
    assert len(pipeline_fns) <= 10


def test_the_canary_has_read_only_permissions_and_its_own_namespace():
    block = API[API.index("pyFn(this, 'AlertCanary'"):API.index("new events.Rule(this, 'AlertCanarySchedule'")]
    assert "commonEnv(" not in block  # no ExternalId or other settings it does not need
    assert re.findall(r"actions: \[([^\]]*)\]", block) == [
        "'events:DescribeRule', 'events:ListTargetsByRule'", "'events:TestEventPattern'", "'cloudwatch:PutMetricData'"]
    assert ":rule/${cfg.prefix}-alert-*" in block and "'cloudwatch:namespace': cfg.prefix" in block


# ---------------------------------------------------------------- direct invocation
def test_the_metric_filter_counts_the_text_the_function_logs():
    assert "TOKEN_REFUSED_LOG_TEXT = 'api sign-in refused'" in API
    assert "logs.FilterPattern.literal(`\"${TOKEN_REFUSED_LOG_TEXT}\"`)" in API


def _claims_log(monkeypatch, verify, event=None):
    seen = []
    monkeypatch.setattr(handler, "warn", lambda msg, **f: seen.append((msg, f)))
    with pytest.raises(handler.ApiError) as e:
        handler.verified_claims(event or {"headers": {"Authorization": "x.y.z"}}, verify)
    assert e.value.status == 401
    return seen


def _raise(msg, cls=TokenError):
    def verify(token):
        raise cls(msg)
    return verify


def test_a_refused_token_is_logged_with_the_text_the_alarm_counts(monkeypatch):
    seen = _claims_log(monkeypatch, _raise("token signature is not valid"),
                       {"headers": {"Authorization": "x.y.z"}, "requestContext": {"identity": {"sourceIp": "192.0.2.7"}}})
    assert seen == [("api sign-in refused", {"reason": "token signature is not valid", "api_id": None,
                                             "request_id": None, "source_ip": "192.0.2.7"})]


def test_an_expired_token_is_logged_apart_so_it_raises_no_alarm(monkeypatch):
    seen = _claims_log(monkeypatch, _raise("token has expired", TokenExpiredError))
    assert [m for m, _ in seen] == ["api sign-in expired"]


def test_expiry_is_told_by_the_exception_type_not_its_message(monkeypatch):
    # Security review: the handler used to compare the message text, so a reworded message changed the log line.
    assert [m for m, _ in _claims_log(monkeypatch, _raise("token has expired"))] == ["api sign-in refused"]
    assert [m for m, _ in _claims_log(monkeypatch, _raise("reworded", TokenExpiredError))] == ["api sign-in expired"]


def test_a_forged_user_is_logged_as_refused(monkeypatch):
    event = {"headers": {"Authorization": "x.y.z"}, "requestContext": {"authorizer": {"claims": {"sub": "someone-else"}}}}
    seen = _claims_log(monkeypatch, lambda token: {"sub": "sub-alice"}, event)
    assert [m for m, _ in seen] == ["api sign-in refused"]


# ---------------------------------------------------------------- canary logic
class FakeEvents:
    """describe_rule / list_targets_by_rule / test_event_pattern for one rule set, with matching decided by the
    test: here a rule "matches" an event when the event's caller is not the allowed one, as the real patterns do."""

    def __init__(self, ctx, state=None, targets=None, broken=None, missing=()):
        self.ctx, self.state, self.targets, self.broken, self.missing = ctx, state, targets, broken or set(), set(missing)

    def describe_rule(self, Name):
        if Name in self.missing:
            from botocore.exceptions import ClientError
            raise ClientError({"Error": {"Code": "ResourceNotFoundException", "Message": "x"}}, "DescribeRule")
        suffix = Name.split("-alert-", 1)[1]
        want = {c[0]: c[1] for c in canary.cases(self.ctx)}[suffix]
        return {"Name": Name, "State": self.state or want, "EventPattern": json.dumps({"rule": suffix})}

    def list_targets_by_rule(self, Rule):
        return {"Targets": [{"Arn": a} for a in (self.targets if self.targets is not None else [self.ctx.topic_arn])]}

    def test_event_pattern(self, EventPattern, Event):
        suffix = json.loads(EventPattern)["rule"]
        key = lambda e: json.dumps([e["detail"]["userIdentity"], e["detail"]["requestParameters"],  # noqa: E731
                                    e["detail"].get("errorMessage")], sort_keys=True)
        positives = {key(c[2]) for c in canary.cases(self.ctx) if c[0] == suffix}
        hit = key(json.loads(Event)) in positives
        return {"Result": (not hit) if suffix in self.broken else hit}


class FakeCloudWatch:
    def __init__(self):
        self.data = []

    def put_metric_data(self, Namespace, MetricData):
        self.data.append((Namespace, {m["MetricName"]: m["Value"] for m in MetricData}))


def test_a_healthy_rule_set_reports_no_failures():
    ctx, cw = canary.Ctx(ENV), FakeCloudWatch()
    out = canary.run(ctx, FakeEvents(ctx), cw)
    checks = len(canary.cases(ctx))
    assert checks == 10  # 8 rules; the two AssumeRole rules are checked for a refused call too
    assert out["failures"] == [] and out["rules_checked"] == checks
    assert cw.data == [("access-key-migration", {"AlertCanaryFailures": 0.0, "AlertCanaryRulesChecked": float(checks)})]


@pytest.mark.parametrize("fake, expect", [
    (lambda ctx: FakeEvents(ctx, state="DISABLED"), "state is DISABLED"),
    (lambda ctx: FakeEvents(ctx, targets=["arn:aws:sns:us-east-1:111122223333:other"]), "does not notify the approvals topic"),
    (lambda ctx: FakeEvents(ctx, broken={"task-token-by-others"}), "no longer matches the call"),
    (lambda ctx: FakeEvents(ctx, missing={"access-key-migration-alert-iam-changes-to-assistant-roles"}), "cannot read the rule"),
])
def test_each_kind_of_broken_rule_is_reported_and_counted(fake, expect):
    ctx, cw = canary.Ctx(ENV), FakeCloudWatch()
    out = canary.run(ctx, fake(ctx), cw)
    assert out["failures"] and all(expect in p or "matches the allowed caller" in p for p in out["failures"])
    assert any(expect in p for p in out["failures"])
    assert cw.data[0][1]["AlertCanaryFailures"] == float(len(out["failures"]))


def test_a_refused_assume_role_sample_looks_like_cloudtrail_records_it():
    # Checked live on 5 Dec 2026: requestParameters is null and the role ARN is only in errorMessage.
    refused = [c[2] for c in canary.cases(canary.Ctx(ENV)) if c[2]["detail"].get("errorCode")]
    assert len(refused) == 2
    for ev in refused:
        assert ev["detail"]["requestParameters"] is None
        assert "is not authorized to perform: sts:AssumeRole on resource: arn:aws:iam::111122223333:role/" in ev["detail"]["errorMessage"]
    assert "{ errorMessage: [{ suffix: `:role/${roleName}` }, { wildcard: `*:role/${roleName}. *` }] }" in ALERTS
    # one wildcard value only: EventBridge refused a pattern with several ("Rule is too complex")
    block = ALERTS[ALERTS.index("export function assumedByOthersPattern"):ALERTS.index("export function usedByRolePattern")]
    assert block.count("wildcard:") == 1


def test_sample_events_are_complete_cloudtrail_events():
    for suffix, state, yes, no in canary.cases(canary.Ctx(ENV)):
        for ev in (yes, no):
            assert {"id", "source", "detail-type", "account", "time", "region", "resources", "detail"} <= set(ev), suffix
            assert ev["detail"]["userIdentity"]["sessionContext"]["sessionIssuer"]["arn"].startswith("arn:aws:iam::111122223333:role/")
        assert yes != no


def test_the_canary_logs_failures_without_secrets(monkeypatch, caplog):
    ctx = canary.Ctx(ENV)
    with caplog.at_level(logging.ERROR, logger="access-key-migration"):
        canary.run(ctx, FakeEvents(ctx, state="DISABLED"), FakeCloudWatch())
    assert "alert canary check failed" in caplog.text and "secret" not in caplog.text.lower()
