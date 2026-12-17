// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import { Annotations, Stack, Token } from 'aws-cdk-lib';
import * as events from 'aws-cdk-lib/aws-events';
import * as targets from 'aws-cdk-lib/aws-events-targets';
import * as sns from 'aws-cdk-lib/aws-sns';
import { Construct } from 'constructs';

/**
 * Threat model E4, T7: alerts when an Access Key Migration Assistant workflow is started, or an approval's task token is used,
 * by anyone other than the Access Key Migration Assistant roles that are meant to do it.
 *
 * The approval gates rely on two things: only the API function answers a task token (after its own approvers-group
 * and separation-of-duties checks), and only the API or the rotation schedule starts a run. IAM cannot scope
 * states:SendTaskSuccess to a state machine, so anyone in the account allowed to call it on "*" could answer a
 * pending approval if they had the token. These rules make such calls visible.
 *
 * Source: CloudTrail management events (StartExecution, SendTaskSuccess/Failure/Heartbeat are management events)
 * delivered to the default event bus. EventBridge receives them only while a CloudTrail trail with logging is enabled
 * in the Access Key Migration Assistant account, which Access Key Migration Assistant already requires.
 *
 * What is not covered: CloudTrail records SendTaskSuccess/Failure/Heartbeat only for a valid task token. A call with
 * a made-up or garbled token is refused with InvalidToken and is not recorded, so it raises no alert; it cannot
 * answer an approval either (checked live, 1 Dec 2026). In an account where other Step Functions workflows also
 * answer task tokens, the task-token rule alerts for those calls too.
 */

/** Matches a call made by anyone except the given IAM roles: an assumed role whose role (the session issuer) is not
 *  in `allowed`, or a caller that is not an assumed role at all (an IAM user, the root user). */
export function notCalledBy(allowed: string[]): Record<string, unknown>[] {
  return [
    { userIdentity: { sessionContext: { sessionIssuer: { arn: [{ 'anything-but': allowed }] } } } },
    { userIdentity: { type: [{ 'anything-but': ['AssumedRole'] }] } },
  ];
}

const RUN_ADVICE = 'if it was not expected, stop the run from the dashboard and review the Access Key Migration Assistant audit trail and CloudTrail.';
export const CHANGE_ADVICE = 'if it was not expected, treat it as a possible compromise: review CloudTrail for that principal and '
  + 'the Access Key Migration Assistant audit trail, and stop any running migration from the dashboard.';

/** The SNS message for an alert: what happened, then the call, caller, source address and error code from the
 *  CloudTrail event (the error code is empty for a call that succeeded). */
export function alertMessage(what: string, advice: string = RUN_ADVICE): events.RuleTargetInput {
  const f = events.EventField;
  return events.RuleTargetInput.fromText(
    `Access Key Migration Assistant security alert: ${what}. Call ${f.fromPath('$.detail.eventName')} at ${f.fromPath('$.detail.eventTime')} ` +
    `by ${f.fromPath('$.detail.userIdentity.arn')} from ${f.fromPath('$.detail.sourceIPAddress')}` +
    `. Error code (empty if the call succeeded): ${f.fromPath('$.detail.errorCode')}. Check who made this call; ${advice}`);
}

export function startedByOthersPattern(stateMachineArn: string, allowed: string[]): events.EventPattern {
  return {
    source: ['aws.states'],
    detailType: ['AWS API Call via CloudTrail'],
    detail: {
      eventSource: ['states.amazonaws.com'],
      eventName: ['StartExecution'],
      requestParameters: { stateMachineArn: [stateMachineArn] },
      $or: notCalledBy(allowed),
    },
  };
}

export function taskTokenByOthersPattern(allowed: string[]): events.EventPattern {
  return {
    source: ['aws.states'],
    detailType: ['AWS API Call via CloudTrail'],
    detail: {
      eventSource: ['states.amazonaws.com'],
      eventName: ['SendTaskSuccess', 'SendTaskFailure', 'SendTaskHeartbeat'],
      $or: notCalledBy(allowed),
    },
  };
}

/** CloudTrail calls that only these callers make: AssumeRole, and changes to the assistant's own stacks and roles.
 *  The rule state EventBridge needs to receive read-only management events such as sts:AssumeRole (no extra cost).
 *  https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail-management.html */
export const ALL_MANAGEMENT_EVENTS = 'ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS';

/** IAM calls that change a role, its policies or its boundary, or the boundary policy itself. */
export const IAM_CHANGE_EVENTS = [
  'AttachRolePolicy', 'DetachRolePolicy', 'PutRolePolicy', 'DeleteRolePolicy', 'UpdateAssumeRolePolicy', 'UpdateRole',
  'DeleteRole', 'PutRolePermissionsBoundary', 'DeleteRolePermissionsBoundary',
  'CreatePolicyVersion', 'DeletePolicyVersion', 'SetDefaultPolicyVersion', 'DeletePolicy',
];
/** CloudFormation calls that change or delete a stack. */
export const STACK_CHANGE_EVENTS = [
  'CreateChangeSet', 'ExecuteChangeSet', 'UpdateStack', 'DeleteStack', 'CancelUpdateStack', 'ContinueUpdateRollback',
  'RollbackStack', 'SetStackPolicy', 'UpdateTerminationProtection',
];

/** A call by anyone except a role whose ARN starts with `rolePrefix` (the deployment's own roles). */
export function notCalledByRolesStartingWith(rolePrefix: string): Record<string, unknown>[] {
  return [
    { userIdentity: { sessionContext: { sessionIssuer: { arn: [{ 'anything-but': { prefix: rolePrefix } }] } } } },
    { userIdentity: { type: [{ 'anything-but': ['AssumedRole'] }] } },
  ];
}

/** sts:AssumeRole on a customer role (by name, in any account) by a caller outside `callers`, whether it succeeded
 *  or was refused. CloudTrail records a refused AssumeRole with `requestParameters` set to null; the role ARN is then
 *  only in `errorMessage` ("... is not authorized to perform: sts:AssumeRole on resource: arn:aws:iam::...:role/
 *  <name>", sometimes followed by ". Go to <console link>"), so the pattern matches either field. Checked live,
 *  5 Dec 2026, against the real refused calls. */
export function assumedByOthersPattern(roleName: string, callers: Record<string, unknown>[]): events.EventPattern {
  const targets: Record<string, unknown>[] = [
    { requestParameters: { roleArn: [{ suffix: `:role/${roleName}` }] } },
    // A suffix, plus a single wildcard for the ". Go to <console link>" form: EventBridge refused a longer
    // wildcard pattern as too complex (5 Dec 2026). Both forms seen in CloudTrail that day.
    { errorMessage: [{ suffix: `:role/${roleName}` }, { wildcard: `*:role/${roleName}. *` }] },
  ];
  return {
    source: ['aws.sts'],
    detailType: ['AWS API Call via CloudTrail'],
    detail: {
      eventSource: ['sts.amazonaws.com'],
      eventName: ['AssumeRole'],
      // Every (target, caller) combination, because an event pattern can have only one $or per level.
      $or: targets.flatMap((t) => callers.map((c) => ({ ...t, ...c }))),
    },
  };
}

/** Any change (EventBridge receives only write events here) made with the remediation role's session. */
export function usedByRolePattern(roleName: string): events.EventPattern {
  return {
    detailType: ['AWS API Call via CloudTrail'],
    detail: { userIdentity: { sessionContext: { sessionIssuer: { userName: [roleName] } } } },
  };
}

/** A change to one of the assistant's stacks by anyone other than a CDK deployment (the CDK bootstrap roles are
 *  named cdk-...). Stacks are named in requests by name or by stack ARN. */
export function stacksChangedPattern(stackNames: string[], stackArnBase: string): events.EventPattern {
  return {
    source: ['aws.cloudformation'],
    detailType: ['AWS API Call via CloudTrail'],
    detail: {
      eventSource: ['cloudformation.amazonaws.com'],
      eventName: STACK_CHANGE_EVENTS,
      requestParameters: { stackName: stackNames.flatMap((n) => [n, { prefix: `${stackArnBase}${n}/` }]) },
      $or: [
        { userIdentity: { sessionContext: { sessionIssuer: { userName: [{ 'anything-but': { prefix: 'cdk-' } }] } } } },
        { userIdentity: { type: [{ 'anything-but': ['AssumedRole'] }] } },
      ],
    },
  };
}

/** An IAM change to one of the assistant's roles or to the workload boundary, made directly rather than by
 *  CloudFormation (stack deployments set userIdentity.invokedBy to cloudformation.amazonaws.com). */
export function iamChangesPattern(rolePrefix: string, roleNames: string[], boundaryPolicyName: string): events.EventPattern {
  return {
    source: ['aws.iam'],
    detailType: ['AWS API Call via CloudTrail'],
    detail: {
      eventSource: ['iam.amazonaws.com'],
      eventName: IAM_CHANGE_EVENTS,
      requestParameters: {
        $or: [
          { roleName: [{ prefix: rolePrefix }, ...roleNames] },
          { policyArn: [{ suffix: `:policy/${boundaryPolicyName}` }] },
        ],
      },
      userIdentity: { invokedBy: [{ exists: false }, { 'anything-but': ['cloudformation.amazonaws.com'] }] },
    },
  };
}

export interface SecurityDetectionsProps {
  prefix: string;
  topicArn: string;
  discoveryRoleName: string;
  remediationRoleName: string;
  policyGenerationRoleName: string;
  /** The two functions allowed to assume the remediation role (fixed role names, see remediation-stack.ts). */
  remediationCallerRoleArns: string[];
  stackNames: string[];
  boundaryPolicyName: string;
  enableWrites: boolean;
}

/** Security review item "Implement CloudTrail-based detections": customer roles assumed by others, the remediation role used while
 *  write mode is off, the assistant's stacks or roles changed outside a deployment. Rules see this account and this
 *  Region only; IAM (and STS through its global endpoint) records its events in us-east-1. */
export function addSecurityDetections(scope: Construct, p: SecurityDetectionsProps): events.Rule[] {
  const s = Stack.of(scope);
  const rolePrefix = `arn:${s.partition}:iam::${s.account}:role/${p.prefix}-`;
  const rules: [string, string, events.EventPattern, boolean][] = [
    ['DiscoveryRoleAssumedByOthers', `the discovery role ${p.discoveryRoleName} was assumed, or an attempt was made, by a principal that is not one of this deployment's roles`,
      assumedByOthersPattern(p.discoveryRoleName, notCalledByRolesStartingWith(rolePrefix)), true],
    ['RemediationRoleAssumedByOthers', `the remediation role ${p.remediationRoleName} was assumed, or an attempt was made, by a principal other than the migration and rotation steps`,
      assumedByOthersPattern(p.remediationRoleName, notCalledBy(p.remediationCallerRoleArns)), true],
    ['StacksChangedOutsideDeploys', 'one of the Access Key Migration Assistant stacks was changed or deleted by someone other than a CDK deployment',
      stacksChangedPattern(p.stackNames, `arn:${s.partition}:cloudformation:${s.region}:${s.account}:stack/`), false],
    ['IamChangesToAssistantRoles', 'an Access Key Migration Assistant role or the workload permissions boundary was changed directly, not through CloudFormation',
      iamChangesPattern(`${p.prefix}-`, [p.discoveryRoleName, p.remediationRoleName, p.policyGenerationRoleName], p.boundaryPolicyName), false],
  ];
  if (!p.enableWrites) {
    rules.push(['RemediationRoleUsedWritesOff', `the remediation role ${p.remediationRoleName} made a change while write mode is off`,
      usedByRolePattern(p.remediationRoleName), false]);
  }
  if (!Token.isUnresolved(s.region) && s.region !== 'us-east-1') {
    Annotations.of(scope).addWarning(`IAM records its CloudTrail events in us-east-1, so the IamChangesToAssistantRoles detection in ${s.region} `
      + 'sees no IAM changes. Use an organization trail with a central detection, or deploy in us-east-1.');
  }
  const topic = (s.node.tryFindChild('RunAlertsTopic') as sns.ITopic | undefined) ?? sns.Topic.fromTopicArn(s, 'RunAlertsTopic', p.topicArn);
  return rules.map(([id, what, pattern, allManagementEvents]) => {
    const rule = new events.Rule(scope, id, {
      ruleName: `${p.prefix}-alert-${id.replace(/([a-z])([A-Z])/g, '$1-$2').toLowerCase()}`,
      description: `Access Key Migration Assistant: ${what}`,
      eventPattern: pattern,
      targets: [new targets.SnsTopic(topic, { message: alertMessage(what, CHANGE_ADVICE) })],
    });
    if (allManagementEvents) (rule.node.defaultChild as events.CfnRule).addPropertyOverride('State', ALL_MANAGEMENT_EVENTS);
    return rule;
  });
}

export interface RunAlertsProps {
  prefix: string;
  /** The approvals SNS topic (encrypted; its key and topic policies allow events.amazonaws.com in this account). */
  topicArn: string;
  apiRoleArn: string;
  schedulerRoleArn: string;
  rotationStateMachineArn: string;
  migrationStateMachineArn: string;
}

export function addRunAlerts(scope: Construct, p: RunAlertsProps): events.Rule[] {
  // Imported, so this stack never edits the topic's policy (that is done where the topic is defined).
  const topic = sns.Topic.fromTopicArn(scope, 'RunAlertsTopic', p.topicArn);
  const message = alertMessage;
  const rules: [string, string, events.EventPattern][] = [
    ['RotationStartedByOthers', 'a rotation run was started by someone other than the rotation schedule or the Access Key Migration Assistant API',
      startedByOthersPattern(p.rotationStateMachineArn, [p.schedulerRoleArn, p.apiRoleArn])],
    ['MigrationStartedByOthers', 'a migration run was started by someone other than the Access Key Migration Assistant API',
      startedByOthersPattern(p.migrationStateMachineArn, [p.apiRoleArn])],
    ['TaskTokenByOthers', 'a Step Functions task token was answered by someone other than the Access Key Migration Assistant API',
      taskTokenByOthersPattern([p.apiRoleArn])],
  ];
  return rules.map(([id, what, pattern]) => new events.Rule(scope, id, {
    ruleName: `${p.prefix}-alert-${id.replace(/([a-z])([A-Z])/g, '$1-$2').toLowerCase()}`,
    description: `Access Key Migration Assistant: ${what}`,
    eventPattern: pattern,
    targets: [new targets.SnsTopic(topic, { message: message(what) })],
  }));
}
