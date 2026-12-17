// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import { Duration, RemovalPolicy, Stack, StackProps, CfnOutput } from 'aws-cdk-lib';
import * as athena from 'aws-cdk-lib/aws-athena';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import * as glue from 'aws-cdk-lib/aws-glue';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as kms from 'aws-cdk-lib/aws-kms';
import * as s3 from 'aws-cdk-lib/aws-s3';
import { Construct } from 'constructs';
import { AccessKeyMigrationConfig } from './config';

/** Days to keep S3 server access logs (Athena results bucket here, dashboard bucket in the web stack). */
export const ACCESS_LOG_RETENTION_DAYS = 90;

/** Denied on the audit table to every role of this deployment (finding F-8). The code only adds records
 *  (PutItem with attribute_not_exists(PK)) and reads them (Query); none of these is ever needed. IAM cannot require
 *  that condition, so a role holding PutItem could still overwrite a record by calling PutItem directly: the
 *  trail is append-only for this code, not against a compromised role of this deployment. */
export const AUDIT_TABLE_DENIED_ACTIONS = [
  'dynamodb:UpdateItem', 'dynamodb:DeleteItem', 'dynamodb:BatchWriteItem', 'dynamodb:PartiQLUpdate', 'dynamodb:PartiQLDelete',
];

export interface DataStackProps extends StackProps { cfg: AccessKeyMigrationConfig }

/** Evidence store (DynamoDB), audit table (add and read only), Athena workgroup and Glue database. */
export class DataStack extends Stack {
  readonly key: kms.Key;
  /** Encrypts every CloudWatch Logs log group of this deployment (applied by EncryptLogGroups in log-encryption.ts). */
  readonly logsKey: kms.Key;
  readonly table: dynamodb.Table;
  readonly auditTable: dynamodb.Table;
  readonly athenaResults: s3.Bucket;
  readonly workgroupName: string;
  readonly databaseName: string;

  constructor(scope: Construct, id: string, props: DataStackProps) {
    super(scope, id, props);
    const { cfg } = props;

    this.key = new kms.Key(this, 'Key', {
      alias: `alias/${cfg.prefix}`,
      enableKeyRotation: true,
      description: 'Access Key Migration Assistant on AWS evidence, audit and query results',
      removalPolicy: RemovalPolicy.RETAIN,
    });
    // The security alert rules (alerts.ts) publish to the approvals topic, which is encrypted with this key.
    // SNS needs EventBridge to be allowed to use the key; only for EventBridge in this account. Which rules may
    // publish is decided by the topic policy (remediation-stack.ts), which also checks aws:SourceArn; the key grant
    // alone lets no one publish.
    this.key.addToResourcePolicy(new iam.PolicyStatement({
      sid: 'AllowEventBridgeRulesInThisAccountToPublishToEncryptedTopics',
      principals: [new iam.ServicePrincipal('events.amazonaws.com')],
      actions: ['kms:GenerateDataKey*', 'kms:Decrypt'],
      resources: ['*'],
      conditions: { StringEquals: { 'aws:SourceAccount': this.account } },
    }));
    // The health alarms (alarms.ts) notify the same topic. CloudWatch may use the key only for this deployment's
    // alarms (<prefix>-alarm-*) in this account.
    // https://docs.aws.amazon.com/sns/latest/dg/sns-key-management.html
    this.key.addToResourcePolicy(new iam.PolicyStatement({
      sid: 'AllowCloudWatchAlarmsOfThisDeploymentToPublishToEncryptedTopics',
      principals: [new iam.ServicePrincipal('cloudwatch.amazonaws.com')],
      actions: ['kms:GenerateDataKey*', 'kms:Decrypt'],
      resources: ['*'],
      conditions: {
        StringEquals: { 'aws:SourceAccount': this.account },
        ArnLike: { 'aws:SourceArn': `arn:${this.partition}:cloudwatch:${this.region}:${this.account}:alarm:${cfg.prefix}-alarm-*` },
      },
    }));

    // A separate key for logs, so that reading the evidence table and reading log data are granted separately.
    // CloudWatch Logs may use it only for this deployment's log groups: their CloudFormation-generated names start
    // with the stack name, and so with the prefix. The log group ARN is the encryption context CloudWatch Logs sends.
    // https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html
    this.logsKey = new kms.Key(this, 'LogsKey', {
      alias: `alias/${cfg.prefix}-logs`,
      enableKeyRotation: true,
      description: 'Access Key Migration Assistant on AWS log groups (Lambda, Step Functions, API access logs)',
      removalPolicy: RemovalPolicy.RETAIN,
    });
    this.logsKey.addToResourcePolicy(new iam.PolicyStatement({
      sid: 'AllowCloudWatchLogsForThisDeploymentsLogGroups',
      principals: [new iam.ServicePrincipal(`logs.${this.region}.amazonaws.com`)],
      actions: ['kms:Encrypt', 'kms:Decrypt', 'kms:ReEncrypt*', 'kms:GenerateDataKey*', 'kms:Describe*'],
      resources: ['*'],
      conditions: {
        ArnLike: {
          'kms:EncryptionContext:aws:logs:arn':
            `arn:${this.partition}:logs:${this.region}:${this.account}:log-group:${cfg.prefix}-*`,
        },
      },
    }));

    this.table = new dynamodb.Table(this, 'Table', {
      tableName: `${cfg.prefix}-data`,
      partitionKey: { name: 'PK', type: dynamodb.AttributeType.STRING },
      sortKey: { name: 'SK', type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      encryption: dynamodb.TableEncryption.CUSTOMER_MANAGED,
      encryptionKey: this.key,
      pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true },
      removalPolicy: RemovalPolicy.RETAIN,
    });
    this.table.addGlobalSecondaryIndex({
      indexName: 'GSI1',
      partitionKey: { name: 'GSI1PK', type: dynamodb.AttributeType.STRING },
      sortKey: { name: 'GSI1SK', type: dynamodb.AttributeType.STRING },
    });

    // Add and read only: writers get only dynamodb:PutItem and dynamodb:Query. The code writes with
    // attribute_not_exists(PK), so it never overwrites a record, but IAM cannot enforce that condition: a role that
    // holds PutItem and calls it without the condition can replace a record (an accepted risk). The table policy
    // below denies updates and deletes to every role of this deployment, so a later broader
    // grant can't add those either.
    this.auditTable = new dynamodb.Table(this, 'AuditTable', {
      tableName: `${cfg.prefix}-audit`,
      partitionKey: { name: 'PK', type: dynamodb.AttributeType.STRING },
      sortKey: { name: 'SK', type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      encryption: dynamodb.TableEncryption.CUSTOMER_MANAGED,
      encryptionKey: this.key,
      pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true },
      deletionProtection: true,
      removalPolicy: RemovalPolicy.RETAIN,
    });
    // Table resource policy. The ARN is built from the fixed table name: a reference to the table's own Arn
    // attribute would be circular. CloudFormation-generated role names start with the stack name, and the fixed
    // remediation role names with "<prefix>-remediation-", so "role/<prefix>-*" matches every role this app creates.
    // Customer administrators are not matched, so they can still manage the table (and must, to delete it).
    // https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/access-control-resource-based.html
    const auditTableArn = `arn:${this.partition}:dynamodb:${this.region}:${this.account}:table/${cfg.prefix}-audit`;
    (this.auditTable.node.defaultChild as dynamodb.CfnTable).resourcePolicy = {
      policyDocument: {
        Version: '2012-10-17',
        Statement: [{
          Sid: 'DenyChangingOrDeletingAuditRecordsToThisDeploymentsRoles',
          Effect: 'Deny',
          Principal: '*',
          Action: AUDIT_TABLE_DENIED_ACTIONS,
          Resource: auditTableArn,
          Condition: {
            ArnLike: { 'aws:PrincipalArn': `arn:${this.partition}:iam::${this.account}:role/${cfg.prefix}-*` },
          },
        }],
      },
    };

    // S3 server access logs for the Athena results bucket. A log destination must use SSE-S3: S3 can't deliver
    // server access logs to a bucket whose default encryption is SSE-KMS. The logs hold request metadata only.
    const accessLogs = new s3.Bucket(this, 'AccessLogs', {
      encryption: s3.BucketEncryption.S3_MANAGED,
      enforceSSL: true,
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      objectOwnership: s3.ObjectOwnership.BUCKET_OWNER_ENFORCED,
      lifecycleRules: [{ expiration: Duration.days(ACCESS_LOG_RETENTION_DAYS) }],
      removalPolicy: RemovalPolicy.RETAIN,
    });

    // No versioning: query results are temporary (deleted after 30 days) and are recreated by running the query
    // again, so earlier versions would only keep copies of data the scan already stores in the evidence table.
    this.athenaResults = new s3.Bucket(this, 'AthenaResults', {
      encryption: s3.BucketEncryption.KMS,
      encryptionKey: this.key,
      bucketKeyEnabled: true,
      enforceSSL: true,
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      lifecycleRules: [{ expiration: Duration.days(30) }],
      serverAccessLogsBucket: accessLogs,
      serverAccessLogsPrefix: 'athena-results/',
      removalPolicy: RemovalPolicy.RETAIN,
    });

    this.databaseName = cfg.prefix.replace(/-/g, '_');
    new glue.CfnDatabase(this, 'Database', {
      catalogId: this.account,
      databaseInput: { name: this.databaseName, description: 'Access Key Migration Assistant on AWS CloudTrail analysis' },
    });

    this.workgroupName = `${cfg.prefix}-wg`;
    new athena.CfnWorkGroup(this, 'WorkGroup', {
      name: this.workgroupName,
      state: 'ENABLED',
      recursiveDeleteOption: true,
      workGroupConfiguration: {
        enforceWorkGroupConfiguration: true,
        publishCloudWatchMetricsEnabled: true,
        bytesScannedCutoffPerQuery: cfg.athenaBytesScannedCutoff, // cost guardrail
        engineVersion: { selectedEngineVersion: 'AUTO' },
        resultConfiguration: {
          outputLocation: `s3://${this.athenaResults.bucketName}/results/`,
          encryptionConfiguration: { encryptionOption: 'SSE_KMS', kmsKey: this.key.keyArn },
        },
      },
    });

    new CfnOutput(this, 'TableName', { value: this.table.tableName });
    new CfnOutput(this, 'AthenaWorkgroup', { value: this.workgroupName });
  }
}
