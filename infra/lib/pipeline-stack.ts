// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import * as path from 'path';
import { Aws, CfnOutput, Duration, Fn, RemovalPolicy, Stack, StackProps } from 'aws-cdk-lib';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as scheduler from 'aws-cdk-lib/aws-scheduler';
import * as sfn from 'aws-cdk-lib/aws-stepfunctions';
import { Construct } from 'constructs';
import { AccessKeyMigrationConfig, commonEnv } from './config';
import { DataStack } from './data-stack';
import { allowAssumeCustomerRole, pyFn } from './lambda';
import { bedrockResources } from './bedrock';
import { addFunctionAlarms, addStateMachineAlarm } from './alarms';

export interface PipelineStackProps extends StackProps { cfg: AccessKeyMigrationConfig; data: DataStack }

/** Phases 1-3 (read-only): inventory, coverage, Athena usage analysis, correlation. Plus the AI explainer. */
export class PipelineStack extends Stack {
  readonly collection: sfn.StateMachine;
  readonly explainer: lambda.Function;

  constructor(scope: Construct, id: string, props: PipelineStackProps) {
    super(scope, id, props);
    const { cfg, data } = props;
    const env = commonEnv(cfg, {
      AKM_HOME_ACCOUNT: this.account,
      AKM_TABLE: data.table.tableName,
      AKM_AUDIT_TABLE: data.auditTable.tableName,
      AKM_ATHENA_WORKGROUP: data.workgroupName,
      AKM_ATHENA_DATABASE: data.databaseName,
      AKM_CLOUDTRAIL_TABLE: 'cloudtrail_logs',
    });

    const accounts = pyFn(this, 'Accounts', { handler: 'collectors.accounts.handler', environment: env, timeout: Duration.minutes(2), description: 'Resolve in-scope accounts' });
    const inventory = pyFn(this, 'Inventory', { handler: 'collectors.inventory.handler', environment: env, timeout: Duration.minutes(15), description: 'IAM key inventory' });
    const coverage = pyFn(this, 'Coverage', { handler: 'collectors.coverage.handler', environment: env, timeout: Duration.minutes(5), description: 'CloudTrail coverage' });
    const usage = pyFn(this, 'Usage', { handler: 'analysis.usage.handler', environment: env, timeout: Duration.minutes(15), memorySize: 1024, description: 'Athena usage analysis' });
    const correlate = pyFn(this, 'Correlate', { handler: 'correlation.handler.handler', environment: env, timeout: Duration.minutes(15), memorySize: 1024, description: 'Workload correlation and recommendation' });
    this.explainer = pyFn(this, 'Explainer', { handler: 'explainer.handler.handler', environment: env, timeout: Duration.seconds(60), description: 'Bedrock Converse explainer' });

    const all = [accounts, inventory, coverage, usage, correlate, this.explainer];
    for (const fn of [accounts, inventory, coverage, usage, correlate]) data.table.grantReadWriteData(fn);
    // The explainer only reads (the planner saves its answer). It sends text from the account's data to a model,
    // so it gets no way to change a plan; plans also carry a hash of what they deploy (approved_content_sha256).
    data.table.grantReadData(this.explainer);
    const discoveryCallers = [inventory, coverage, correlate];
    for (const fn of discoveryCallers) allowAssumeCustomerRole(fn, cfg, cfg.discoveryRoleName);
    // Threat model S2: the exact role ARNs for the customer templates' AccessKeyMigrationRoleArns (tools/akm_role_arns.sh).
    new CfnOutput(this, 'DiscoveryCallerRoleArns', { value: Fn.join(',', discoveryCallers.map((f) => f.role!.roleArn)) });

    accounts.addToRolePolicy(new iam.PolicyStatement({
      actions: ['organizations:ListAccounts', 'organizations:ListAccountsForParent',
        'organizations:ListOrganizationalUnitsForParent', 'organizations:DescribeOrganization'],
      resources: ['*'],
    }));

    if (cfg.orgUnusedAnalyzerArn) {
      inventory.addToRolePolicy(new iam.PolicyStatement({
        // The ListFindingsV2 / GetFindingV2 APIs are authorized by the ListFindings / GetFinding IAM actions.
        actions: ['access-analyzer:ListFindings', 'access-analyzer:GetFinding'],
        resources: [cfg.orgUnusedAnalyzerArn, `${cfg.orgUnusedAnalyzerArn}/*`],
      }));
    }

    const trailBucketArn = `arn:${Aws.PARTITION}:s3:::${cfg.cloudTrail.bucketName}`;
    coverage.addToRolePolicy(new iam.PolicyStatement({
      actions: ['s3:ListBucket', 's3:GetLifecycleConfiguration', 's3:GetBucketLocation'], resources: [trailBucketArn],
    }));

    // Athena over the CloudTrail bucket
    usage.addToRolePolicy(new iam.PolicyStatement({
      actions: ['athena:StartQueryExecution', 'athena:GetQueryExecution', 'athena:GetQueryResults', 'athena:StopQueryExecution'],
      resources: [`arn:${Aws.PARTITION}:athena:${this.region}:${this.account}:workgroup/${data.workgroupName}`],
    }));
    usage.addToRolePolicy(new iam.PolicyStatement({
      actions: ['glue:GetDatabase', 'glue:GetDatabases', 'glue:GetTable', 'glue:GetTables', 'glue:CreateTable', 'glue:UpdateTable',
        'glue:GetPartition', 'glue:GetPartitions', 'glue:BatchGetPartition'],
      resources: [
        `arn:${Aws.PARTITION}:glue:${this.region}:${this.account}:catalog`,
        `arn:${Aws.PARTITION}:glue:${this.region}:${this.account}:database/${data.databaseName}`,
        `arn:${Aws.PARTITION}:glue:${this.region}:${this.account}:table/${data.databaseName}/*`,
      ],
    }));
    usage.addToRolePolicy(new iam.PolicyStatement({
      actions: ['s3:GetObject', 's3:ListBucket', 's3:GetBucketLocation'], resources: [trailBucketArn, `${trailBucketArn}/*`],
    }));
    data.athenaResults.grantReadWrite(usage);
    data.key.grantEncryptDecrypt(usage);
    if (cfg.cloudTrail.kmsKeyArn) {
      usage.addToRolePolicy(new iam.PolicyStatement({ actions: ['kms:Decrypt'], resources: [cfg.cloudTrail.kmsKeyArn] }));
    }

    // Explainer: one Converse call path. Bedrock permission is scoped to the configured model or profile.
    if (cfg.bedrockModelId) {
      this.explainer.addToRolePolicy(new iam.PolicyStatement({
        actions: ['bedrock:InvokeModel'],
        // Only the configured model/profile (was every model and profile in the account)
        resources: bedrockResources({ partition: Aws.PARTITION, region: this.region, account: this.account },
          cfg.bedrockModelId, cfg.bedrockFoundationModelId || undefined),
      }));
    }

    const smLogs = new logs.LogGroup(this, 'CollectionLogs', { retention: logs.RetentionDays.THREE_MONTHS, removalPolicy: RemovalPolicy.DESTROY });
    this.collection = new sfn.StateMachine(this, 'Collection', {
      stateMachineName: `${cfg.prefix}-collection`,
      definitionBody: sfn.DefinitionBody.fromFile(path.join(__dirname, '..', 'statemachines', 'collection.asl.json')),
      definitionSubstitutions: {
        AccountsFn: accounts.functionArn, InventoryFn: inventory.functionArn, CoverageFn: coverage.functionArn,
        UsageFn: usage.functionArn, CorrelateFn: correlate.functionArn,
      },
      tracingEnabled: true,
      logs: { destination: smLogs, level: sfn.LogLevel.ERROR },
      timeout: Duration.hours(6),
    });
    for (const fn of [accounts, inventory, coverage, usage, correlate]) fn.grantInvoke(this.collection);
    addFunctionAlarms(this, cfg.prefix, 'pipeline', all);
    addStateMachineAlarm(this, cfg.prefix, 'scan-failed', this.collection.stateMachineArn,
      'a scan failed, timed out or was stopped, so the evidence was not refreshed. Check the collection state machine '
      + 'execution history and the pipeline function log groups.');

    const schedRole = new iam.Role(this, 'ScanSchedulerRole', { assumedBy: new iam.ServicePrincipal('scheduler.amazonaws.com') });
    this.collection.grantStartExecution(schedRole);
    new scheduler.CfnSchedule(this, 'ScheduledScan', {
      name: `${cfg.prefix}-scheduled-scan`,
      scheduleExpression: cfg.scanScheduleExpression,
      flexibleTimeWindow: { mode: 'FLEXIBLE', maximumWindowInMinutes: 60 },
      target: { arn: this.collection.stateMachineArn, roleArn: schedRole.roleArn, input: JSON.stringify({ requested_by: 'schedule' }) },
      state: 'ENABLED',
    });

    new CfnOutput(this, 'CollectionStateMachine', { value: this.collection.stateMachineArn });
  }
}
