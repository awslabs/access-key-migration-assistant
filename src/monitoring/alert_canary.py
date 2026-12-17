# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Daily canary for the security alert rules.

For each `<prefix>-alert-*` rule it checks that the rule exists, is enabled in the state it needs (rules on
sts:AssumeRole must also receive read-only management events), still notifies the approvals topic, and, with
EventBridge's TestEventPattern, that its live pattern matches an event it is meant to catch and does not match
the same call made by the role that is allowed to make it. The sample events are built here from the deployment's
own names, not copied from the rules, so a rule whose pattern drifts is caught.

It publishes AlertCanaryFailures (number of failed checks) to the `<prefix>` CloudWatch namespace; an alarm
notifies the approvals topic when it is 1 or more. It reads rule settings only and changes nothing.
"""
import json
import os
import uuid
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

from akm_common.log import error, info

ALL_MANAGEMENT_EVENTS = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
OTHER_ROLE_NAME = "someone-else-canary"  # a role name no deployment uses
METRIC = "AlertCanaryFailures"


class Ctx:
    """The deployment's names, from the function's environment."""

    def __init__(self, env=None):
        e = os.environ if env is None else env
        self.prefix = e["AKM_PREFIX"]
        self.account = e["AKM_HOME_ACCOUNT"]
        self.region = e.get("AWS_REGION") or e.get("AKM_REGION", "us-east-1")
        self.partition = e.get("AKM_PARTITION", "aws")
        self.topic_arn = e["AKM_APPROVALS_TOPIC_ARN"]
        self.discovery_role = e["AKM_DISCOVERY_ROLE"]
        self.remediation_role = e["AKM_REMEDIATION_ROLE"]
        self.api_role_arn = e["AKM_API_ROLE_ARN"]
        self.scheduler_role_arn = e["AKM_SCHEDULER_ROLE_ARN"]
        self.remediation_caller_arns = [a for a in e["AKM_REMEDIATION_CALLER_ROLE_ARNS"].split(",") if a]
        self.migration_sm_arn = e["AKM_MIGRATION_SM_ARN"]
        self.rotation_sm_arn = e["AKM_ROTATION_SM_ARN"]
        self.stack_names = [n for n in e["AKM_STACK_NAMES"].split(",") if n]
        self.enable_writes = e.get("AKM_ENABLE_WRITES", "false").lower() == "true"

    def role_arn(self, name):
        return "arn:%s:iam::%s:role/%s" % (self.partition, self.account, name)

    @property
    def other_role_arn(self):
        return self.role_arn(OTHER_ROLE_NAME)


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def cloudtrail_event(ctx, source, event_source, event_name, caller_role_arn, request=None, invoked_by=None, error=None):
    """An "AWS API Call via CloudTrail" event as EventBridge delivers it, made from a session of `caller_role_arn`.
    With `error` (code, message) it is a refused call: CloudTrail then records requestParameters as null."""
    name = caller_role_arn.rsplit("/", 1)[-1]
    identity = {
        "type": "AssumedRole", "accountId": ctx.account,
        "arn": "arn:%s:sts::%s:assumed-role/%s/canary" % (ctx.partition, ctx.account, name),
        "sessionContext": {"sessionIssuer": {"type": "Role", "arn": caller_role_arn, "userName": name,
                                             "accountId": ctx.account}},
    }
    if invoked_by:
        identity["invokedBy"] = invoked_by
    now = _now()
    event = {
        "version": "0", "id": str(uuid.uuid4()), "detail-type": "AWS API Call via CloudTrail", "source": source,
        "account": ctx.account, "time": now, "region": ctx.region, "resources": [],
        "detail": {"eventVersion": "1.08", "userIdentity": identity, "eventTime": now, "eventSource": event_source,
                   "eventName": event_name, "awsRegion": ctx.region, "sourceIPAddress": "192.0.2.10",
                   "requestParameters": None if error else (request or {})},
    }
    if error:
        event["detail"]["errorCode"], event["detail"]["errorMessage"] = error
    return event


def cases(ctx):
    """(rule suffix, required state, event the rule must match, event it must not match). The rules on AssumeRole are
    checked twice: for a call that succeeded and for one that was refused."""
    ev = lambda *a, **k: cloudtrail_event(ctx, *a, **k)  # noqa: E731
    states = ("aws.states", "states.amazonaws.com")
    sts = ("aws.sts", "sts.amazonaws.com")
    cfn = ("aws.cloudformation", "cloudformation.amazonaws.com")
    iam = ("aws.iam", "iam.amazonaws.com")
    start = lambda sm, who: ev(*states, "StartExecution", who, {"stateMachineArn": sm})  # noqa: E731
    assume = lambda role, who: ev(*sts, "AssumeRole", who, {"roleArn": role, "roleSessionName": "x"})  # noqa: E731
    # CloudTrail writes the refusal either ending with the role ARN or with ". Go to <console link>" after it.
    refused = lambda role, who, tail="": ev(*sts, "AssumeRole", who, error=(  # noqa: E731
        "AccessDenied", "User: arn:%s:sts::%s:assumed-role/%s/canary is not authorized to perform: sts:AssumeRole on "
        "resource: %s%s" % (ctx.partition, ctx.account, who.rsplit("/", 1)[-1], role, tail)))
    go_to = ". Go to https://us-east-1.console.aws.amazon.com/iam/home?region=us-east-1#/authorization-detail"
    own_role = ctx.role_arn(ctx.prefix + "-pipeline-InventoryRole-CANARY")
    stack = ctx.stack_names[-1] if ctx.stack_names else ctx.prefix + "-api"
    cdk_role = ctx.role_arn("cdk-hnb659fds-deploy-role-%s-%s" % (ctx.account, ctx.region))
    own_policy_change = {"roleName": ctx.prefix + "-api-ApiServiceRole-CANARY", "policyName": "x"}
    out = [
        ("rotation-started-by-others", "ENABLED",
         start(ctx.rotation_sm_arn, ctx.other_role_arn), start(ctx.rotation_sm_arn, ctx.scheduler_role_arn)),
        ("migration-started-by-others", "ENABLED",
         start(ctx.migration_sm_arn, ctx.other_role_arn), start(ctx.migration_sm_arn, ctx.api_role_arn)),
        ("task-token-by-others", "ENABLED",
         ev(*states, "SendTaskSuccess", ctx.other_role_arn), ev(*states, "SendTaskSuccess", ctx.api_role_arn)),
        ("discovery-role-assumed-by-others", ALL_MANAGEMENT_EVENTS,
         assume(ctx.role_arn(ctx.discovery_role), ctx.other_role_arn), assume(ctx.role_arn(ctx.discovery_role), own_role)),
        ("discovery-role-assumed-by-others", ALL_MANAGEMENT_EVENTS,
         refused(ctx.role_arn(ctx.discovery_role), ctx.other_role_arn, go_to),
         refused(ctx.role_arn(ctx.discovery_role), own_role, go_to)),
        ("remediation-role-assumed-by-others", ALL_MANAGEMENT_EVENTS,
         assume(ctx.role_arn(ctx.remediation_role), ctx.other_role_arn),
         assume(ctx.role_arn(ctx.remediation_role), ctx.remediation_caller_arns[0] if ctx.remediation_caller_arns else own_role)),
        ("remediation-role-assumed-by-others", ALL_MANAGEMENT_EVENTS,
         refused(ctx.role_arn(ctx.remediation_role), ctx.other_role_arn),
         refused(ctx.role_arn(ctx.remediation_role), ctx.remediation_caller_arns[0] if ctx.remediation_caller_arns else own_role)),
        ("stacks-changed-outside-deploys", "ENABLED",
         ev(*cfn, "UpdateStack", ctx.other_role_arn, {"stackName": stack}), ev(*cfn, "UpdateStack", cdk_role, {"stackName": stack})),
        ("iam-changes-to-assistant-roles", "ENABLED",
         ev(*iam, "PutRolePolicy", ctx.other_role_arn, own_policy_change),
         ev(*iam, "PutRolePolicy", ctx.other_role_arn, own_policy_change, invoked_by="cloudformation.amazonaws.com")),
    ]
    if not ctx.enable_writes:
        out.append(("remediation-role-used-writes-off", "ENABLED",
                    ev(*iam, "AttachRolePolicy", ctx.role_arn(ctx.remediation_role), {"roleName": "workload"}),
                    ev(*iam, "AttachRolePolicy", ctx.other_role_arn, {"roleName": "workload"})))
    return out


def check_rule(ctx, events_client, suffix, state, must_match, must_not_match):
    """The failed checks for one rule (an empty list when the rule is fine)."""
    name = "%s-alert-%s" % (ctx.prefix, suffix)
    try:
        rule = events_client.describe_rule(Name=name)
    except ClientError as e:
        return ["%s: cannot read the rule (%s)" % (name, e.response["Error"]["Code"])]
    problems = []
    if rule.get("State") != state:
        problems.append("%s: state is %s, expected %s" % (name, rule.get("State"), state))
    targets = events_client.list_targets_by_rule(Rule=name).get("Targets", [])
    if not any(t.get("Arn") == ctx.topic_arn for t in targets):
        problems.append("%s: does not notify the approvals topic" % name)
    pattern = rule.get("EventPattern") or "{}"
    if not events_client.test_event_pattern(EventPattern=pattern, Event=json.dumps(must_match))["Result"]:
        problems.append("%s: no longer matches the call it is meant to catch" % name)
    if events_client.test_event_pattern(EventPattern=pattern, Event=json.dumps(must_not_match))["Result"]:
        problems.append("%s: now also matches the allowed caller" % name)
    return problems


def run(ctx, events_client, cloudwatch_client):
    problems, checked = [], 0
    for suffix, state, yes, no in cases(ctx):
        checked += 1
        try:
            problems += check_rule(ctx, events_client, suffix, state, yes, no)
        except ClientError as e:  # a throttled or denied call is a failed check, not a silent pass
            problems.append("%s-alert-%s: %s" % (ctx.prefix, suffix, e.response["Error"]["Code"]))
    cloudwatch_client.put_metric_data(Namespace=ctx.prefix, MetricData=[
        {"MetricName": METRIC, "Value": float(len(problems)), "Unit": "Count"},
        {"MetricName": "AlertCanaryRulesChecked", "Value": float(checked), "Unit": "Count"},
    ])
    for p in problems:
        error("alert canary check failed", problem=p)
    info("alert canary finished", rules_checked=checked, failures=len(problems))
    return {"rules_checked": checked, "failures": problems}


def handler(event, context):
    return run(Ctx(), boto3.client("events"), boto3.client("cloudwatch"))
