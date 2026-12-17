// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import * as path from 'path';
import { CfnOutput, Duration, Fn, RemovalPolicy, Stack, StackProps } from 'aws-cdk-lib';
import * as events from 'aws-cdk-lib/aws-events';
import * as targets from 'aws-cdk-lib/aws-events-targets';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as scheduler from 'aws-cdk-lib/aws-scheduler';
import * as sns from 'aws-cdk-lib/aws-sns';
import * as subs from 'aws-cdk-lib/aws-sns-subscriptions';
import * as sfn from 'aws-cdk-lib/aws-stepfunctions';
import { Construct } from 'constructs';
import { AccessKeyMigrationConfig, commonEnv } from './config';
import { DataStack } from './data-stack';
import { PipelineStack } from './pipeline-stack';
import { allowAssumeCustomerRole, pyFn } from './lambda';
import { addFunctionAlarms, addTopicDeliveryAlarm } from './alarms';

export interface RemediationStackProps extends StackProps { cfg: AccessKeyMigrationConfig; data: DataStack; pipeline: PipelineStack }

/**
 * The accounts the workflow may invoke a health-check Lambda in: the targetAccounts list, otherwise this account,
 * never an excluded account. Write mode in organization mode requires targetAccounts (config.ts), and migration
 * runs (the only callers of a health check) need write mode, so an organization without the list gets this
 * account only.
 */
export function healthCheckAccounts(cfg: AccessKeyMigrationConfig, homeAccount: string): string[] {
  const listed = cfg.targetAccounts.length ? cfg.targetAccounts : [homeAccount];
  return listed.filter((a) => !cfg.excludeAccounts.includes(a));
}

/**
 * Phases 4-5: plan generation (read-only), approval-gated role migration and managed rotation.
 * All write steps are additionally gated by AKM_ENABLE_WRITES in code and assume the separate
 * customer-owned AccessKeyMigrationRemediationRole, which only exists in accounts that opted in.
 */
export class RemediationStack extends Stack {
  readonly planSm: sfn.StateMachine;
  readonly migrationSm: sfn.StateMachine;
  readonly rotationSm: sfn.StateMachine;
  readonly schedulerRole: iam.Role;
  readonly scheduleGroupName: string;
  readonly topic: sns.Topic;

  constructor(scope: Construct, id: string, props: RemediationStackProps) {
    super(scope, id, props);
    const { cfg, data, pipeline } = props;

    this.topic = new sns.Topic(this, 'ApprovalTopic', { topicName: `${cfg.prefix}-approvals`, masterKey: data.key, enforceSSL: true });
    if (cfg.adminEmail) this.topic.addSubscription(new subs.EmailSubscription(cfg.adminEmail));
    // The security alert rules (alerts.ts, in the API stack) publish here. Allowed only for Access Key Migration Assistant's own
    // alert rules (<prefix>-alert-*) in this account; the rules import the topic by ARN, so the API stack never edits
    // this policy.
    this.topic.addToResourcePolicy(new iam.PolicyStatement({
      sid: 'AllowEventBridgeRulesInThisAccount',
      principals: [new iam.ServicePrincipal('events.amazonaws.com')],
      actions: ['sns:Publish'],
      resources: [this.topic.topicArn],
      conditions: {
        StringEquals: { 'aws:SourceAccount': this.account },
        ArnLike: { 'aws:SourceArn': `arn:${this.partition}:events:${this.region}:${this.account}:rule/${cfg.prefix}-alert-*` },
      },
    }));
    // The health alarms (alarms.ts) publish here too, only alarms named <prefix>-alarm-* in this account.
    this.topic.addToResourcePolicy(new iam.PolicyStatement({
      sid: 'AllowCloudWatchAlarmsInThisAccount',
      principals: [new iam.ServicePrincipal('cloudwatch.amazonaws.com')],
      actions: ['sns:Publish'],
      resources: [this.topic.topicArn],
      conditions: {
        StringEquals: { 'aws:SourceAccount': this.account },
        ArnLike: { 'aws:SourceArn': `arn:${this.partition}:cloudwatch:${this.region}:${this.account}:alarm:${cfg.prefix}-alarm-*` },
      },
    }));
    addTopicDeliveryAlarm(this, cfg.prefix, this.topic);
    this.scheduleGroupName = `${cfg.prefix}-rotation`;
    new scheduler.CfnScheduleGroup(this, 'RotationGroup', { name: this.scheduleGroupName });

    const env = commonEnv(cfg, {
      AKM_HOME_ACCOUNT: this.account,
      AKM_TABLE: data.table.tableName,
      AKM_AUDIT_TABLE: data.auditTable.tableName,
      AKM_APPROVALS_TOPIC_ARN: this.topic.topicArn,
    });

    // Construct IDs must be unique per stack: functions use *Steps/*Requests names so they never clash
    // with the state machines ('Plan', 'Migration', 'Rotation') or their log groups created by mk() below.
    // The customer roles trust only exact role ARNs (AccessKeyMigrationRoleArns, printed by tools/akm_role_arns.sh).
    const planner = pyFn(this, 'Planner', { handler: 'remediation.planner.handler', environment: env, timeout: Duration.minutes(5), description: 'Migration plan generation (read-only)' });
    // The two functions that assume the customer remediation role get fixed role names, so their ARNs (which the
    // customer's remediation role trusts exactly) stay the same when this stack is updated.
    const steps = pyFn(this, 'Steps', { handler: 'remediation.steps.handler', environment: env, timeout: Duration.minutes(5), description: 'Role migration steps',
      roleName: `${cfg.prefix}-remediation-steps-${this.region}` });
    const rotation = pyFn(this, 'RotationSteps', { handler: 'remediation.rotation.handler', environment: env, timeout: Duration.minutes(5), description: 'Managed key rotation steps',
      roleName: `${cfg.prefix}-remediation-rotation-${this.region}` });
    const approvals = pyFn(this, 'ApprovalRequests', { handler: 'remediation.approvals.handler', environment: env, timeout: Duration.seconds(30), description: 'Approval requests' });

    const fns: lambda.Function[] = [planner, steps, rotation, approvals];
    for (const fn of fns) {
      data.table.grantReadWriteData(fn);
      data.auditTable.grant(fn, 'dynamodb:PutItem', 'dynamodb:Query');
      data.key.grantEncryptDecrypt(fn);
      this.topic.grantPublish(fn);
    }
    for (const fn of [planner, steps, rotation]) allowAssumeCustomerRole(fn, cfg, cfg.discoveryRoleName);
    for (const fn of [steps, rotation]) allowAssumeCustomerRole(fn, cfg, cfg.remediationRoleName);
    // Threat model S2: the exact role ARNs for the customer templates' AccessKeyMigrationRoleArns (tools/akm_role_arns.sh).
    new CfnOutput(this, 'DiscoveryCallerRoleArns', { value: Fn.join(',', [planner, steps, rotation].map((f) => f.role!.roleArn)) });
    new CfnOutput(this, 'RemediationCallerRoleArns', { value: Fn.join(',', [steps, rotation].map((f) => f.role!.roleArn)) });
    // Optional customer health-check Lambdas (customer grants invoke via resource policy). Security review item
    // (CSE F-9): only in the accounts this deployment works on and its configured Regions. The code also checks,
    // before every invoke, that the function is in the plan's own account and Region (gates.health_check_lambda).
    const healthAccounts = healthCheckAccounts(cfg, this.account);
    if (healthAccounts.length) {
      steps.addToRolePolicy(new iam.PolicyStatement({ actions: ['lambda:InvokeFunction'],
        resources: healthAccounts.map((a) => `arn:${this.partition}:lambda:*:${a}:function:${cfg.prefix}-health-*`),
        conditions: { StringEquals: { 'aws:RequestedRegion': cfg.regions } } }));
    }

    const mk = (name: string, file: string, subs: Record<string, string>, invoke: lambda.IFunction[]) => {
      const lg = new logs.LogGroup(this, `${name}Logs`, { retention: logs.RetentionDays.ONE_YEAR, removalPolicy: RemovalPolicy.RETAIN });
      const sm = new sfn.StateMachine(this, name, {
        stateMachineName: `${cfg.prefix}-${name.toLowerCase()}`,
        definitionBody: sfn.DefinitionBody.fromFile(path.join(__dirname, '..', 'statemachines', file)),
        definitionSubstitutions: subs,
        tracingEnabled: true,
        logs: { destination: lg, level: sfn.LogLevel.ERROR },
      });
      for (const f of invoke) f.grantInvoke(sm);
      return sm;
    };
    this.planSm = mk('Plan', 'plan.asl.json', { PlannerFn: planner.functionArn, ExplainerFn: pipeline.explainer.functionArn },
      [planner, pipeline.explainer]);
    this.migrationSm = mk('Migration', 'migration.asl.json', { StepsFn: steps.functionArn, ApprovalsFn: approvals.functionArn },
      [steps, approvals]);
    this.rotationSm = mk('Rotation', 'rotation.asl.json', { RotationFn: rotation.functionArn, ApprovalsFn: approvals.functionArn },
      [rotation, approvals]);

    // Close plans whose run was stopped, timed out or failed outside the workflow. Access Key Migration Assistant records only.
    const reconcile = pyFn(this, 'RunReconcile', { handler: 'remediation.reconcile.handler', environment: {
      ...env, AKM_MIGRATION_SM_ARN: this.migrationSm.stateMachineArn, AKM_ROTATION_SM_ARN: this.rotationSm.stateMachineArn },
      timeout: Duration.seconds(60), description: 'Close plans whose migration run was stopped or ended unexpectedly' });
    // Only what closing a run needs: read the plan and pending approvals, update their status.
    data.table.grant(reconcile, 'dynamodb:GetItem', 'dynamodb:Query', 'dynamodb:UpdateItem');
    data.auditTable.grant(reconcile, 'dynamodb:PutItem', 'dynamodb:Query');
    data.key.grantEncryptDecrypt(reconcile);
    this.topic.grantPublish(reconcile);
    new events.Rule(this, 'RunEndedRule', {
      description: 'Access Key Migration Assistant migration or rotation run ended ABORTED, TIMED_OUT or FAILED',
      eventPattern: { source: ['aws.states'], detailType: ['Step Functions Execution Status Change'],
        detail: { status: ['ABORTED', 'TIMED_OUT', 'FAILED'],
          stateMachineArn: [this.migrationSm.stateMachineArn, this.rotationSm.stateMachineArn] } },
      targets: [new targets.LambdaFunction(reconcile, { retryAttempts: 4 })],
    });
    addFunctionAlarms(this, cfg.prefix, 'remediation', [...fns, reconcile]);

    this.schedulerRole = new iam.Role(this, 'RotationSchedulerRole', { assumedBy: new iam.ServicePrincipal('scheduler.amazonaws.com') });
    this.rotationSm.grantStartExecution(this.schedulerRole);
    // Threat model T7: before a scheduled run may skip its approval, the rotation steps confirm in
    // CloudTrail event history that this role started it. LookupEvents has no resource-level permissions.
    rotation.addEnvironment('AKM_SCHEDULER_ROLE_ARN', this.schedulerRole.roleArn);
    rotation.addToRolePolicy(new iam.PolicyStatement({ actions: ['cloudtrail:LookupEvents'], resources: ['*'] }));

    new CfnOutput(this, 'WritesEnabled', { value: String(cfg.enableWrites) });
    new CfnOutput(this, 'ApprovalsTopic', { value: this.topic.topicArn });
  }
}
