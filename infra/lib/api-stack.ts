// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import * as fs from 'fs';
import * as path from 'path';
import { Aws, CfnOutput, Duration, RemovalPolicy, Stack, StackProps } from 'aws-cdk-lib';
import * as apigw from 'aws-cdk-lib/aws-apigateway';
import * as cloudwatch from 'aws-cdk-lib/aws-cloudwatch';
import * as cwActions from 'aws-cdk-lib/aws-cloudwatch-actions';
import * as cognito from 'aws-cdk-lib/aws-cognito';
import * as events from 'aws-cdk-lib/aws-events';
import * as targets from 'aws-cdk-lib/aws-events-targets';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as s3deploy from 'aws-cdk-lib/aws-s3-deployment';
import { Construct } from 'constructs';
import { AccessKeyMigrationConfig, commonEnv } from './config';
import { DataStack } from './data-stack';
import { PipelineStack } from './pipeline-stack';
import { RemediationStack } from './remediation-stack';
import { WebStack } from './web-stack';
import { allowAssumeCustomerRole, pyFn } from './lambda';
import { addRunAlerts, addSecurityDetections } from './alerts';
import { addApiAlarms, addFunctionAlarms, alarmName, approvalsTopic } from './alarms';

/** API Gateway enhanced TLS security policy for the REST API, and the endpoint access mode it requires. */
export const API_SECURITY_POLICY = 'SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09';
export const API_ENDPOINT_ACCESS_MODE = 'BASIC';
/** The default workload boundary the remediation role template creates (customer-templates/remediation-role.yaml). */
export const WORKLOAD_BOUNDARY_POLICY_NAME = 'AccessKeyMigrationWorkloadBoundary';
/** Logged by the API function when it refuses a token API Gateway would have rejected (src/api/handler.py). */
export const TOKEN_REFUSED_LOG_TEXT = 'api sign-in refused';
export const TOKEN_REFUSED_METRIC = 'ApiTokenRefused';

/** API Gateway access log record (finding F-13). Who called (Cognito user ID, not the email address), from where,
 *  what and the result, plus the TLS version and cipher and the Host the client used, which show whether the
 *  endpoint access mode can move from BASIC to STRICT. */
export const API_ACCESS_LOG_FIELDS: Record<string, string> = {
  requestId: '$context.requestId',
  requestTime: '$context.requestTime',
  sourceIp: '$context.identity.sourceIp',
  userAgent: '$context.identity.userAgent',
  sub: '$context.authorizer.claims.sub',
  httpMethod: '$context.httpMethod',
  resourcePath: '$context.resourcePath',
  status: '$context.status',
  responseLength: '$context.responseLength',
  domainName: '$context.domainName',
  tlsVersion: '$context.tlsVersion',
  cipherSuite: '$context.cipherSuite',
};

export interface ApiStackProps extends StackProps {
  cfg: AccessKeyMigrationConfig; data: DataStack; pipeline: PipelineStack; remediation: RemediationStack; web: WebStack;
}

/** Cognito-protected REST API and dashboard asset deployment. */
export class ApiStack extends Stack {
  constructor(scope: Construct, id: string, props: ApiStackProps) {
    super(scope, id, props);
    const { cfg, data, pipeline, remediation, web } = props;
    const webOrigin = web.url;

    const userPool = new cognito.UserPool(this, 'Users', {
      userPoolName: `${cfg.prefix}-users`,
      selfSignUpEnabled: false,
      signInAliases: { email: true },
      // MFA required by default. Managed login asks each user to set up an authenticator
      // app (TOTP) at their next sign-in. SMS stays off.
      mfa: cfg.requireMfa ? cognito.Mfa.REQUIRED : cognito.Mfa.OPTIONAL,
      mfaSecondFactor: { otp: true, sms: false },
      passwordPolicy: { minLength: 12, requireDigits: true, requireLowercase: true, requireUppercase: true, requireSymbols: true },
      accountRecovery: cognito.AccountRecovery.EMAIL_ONLY,
      removalPolicy: RemovalPolicy.RETAIN,
    });
    for (const [name, desc] of [
      ['access-key-migration-viewers', 'Read inventory, evidence and plans'],
      ['access-key-migration-operators', 'Run scans, register consumers, create and execute plans'],
      ['access-key-migration-approvers', 'Approve production changes (must differ from requester)'],
    ]) {
      new cognito.CfnUserPoolGroup(this, `Group-${name}`, { userPoolId: userPool.userPoolId, groupName: name, description: desc });
    }
    const domainPrefix = cfg.cognitoDomainPrefix || `${cfg.prefix}-${this.account}`;
    userPool.addDomain('Domain', { cognitoDomain: { domainPrefix } });
    const callbacks = [`${webOrigin}/`, ...cfg.extraCallbackUrls];
    const client = userPool.addClient('Web', {
      generateSecret: false,
      authFlows: { userSrp: true },
      oAuth: {
        flows: { authorizationCodeGrant: true },
        scopes: [cognito.OAuthScope.OPENID, cognito.OAuthScope.EMAIL, cognito.OAuthScope.PROFILE],
        callbackUrls: callbacks,
        logoutUrls: callbacks,
      },
      preventUserExistenceErrors: true,
      // Users cannot change their own email address through the app client. Approvals also
      // compare the Cognito user ID (sub), so a changed email could not let one person approve their own request.
      writeAttributes: new cognito.ClientAttributes().withStandardAttributes({ fullname: true }),
      idTokenValidity: Duration.hours(1),
      accessTokenValidity: Duration.hours(1),
    });

    const fn = pyFn(this, 'Api', {
      handler: 'api.handler.handler',
      timeout: Duration.seconds(29),
      description: 'Access Key Migration Assistant REST API',
      environment: commonEnv(cfg, {
        AKM_HOME_ACCOUNT: this.account,
        AKM_TABLE: data.table.tableName,
        AKM_AUDIT_TABLE: data.auditTable.tableName,
        AKM_COLLECTION_SM_ARN: pipeline.collection.stateMachineArn,
        AKM_PLAN_SM_ARN: remediation.planSm.stateMachineArn,
        AKM_MIGRATION_SM_ARN: remediation.migrationSm.stateMachineArn,
        AKM_ROTATION_SM_ARN: remediation.rotationSm.stateMachineArn,
        AKM_SCHEDULER_ROLE_ARN: remediation.schedulerRole.roleArn,
        AKM_SCHEDULER_GROUP: remediation.scheduleGroupName,
        AKM_EXPLAINER_FUNCTION: pipeline.explainer.functionName,
        AKM_APPROVALS_TOPIC_ARN: remediation.topic.topicArn,
        AKM_WEB_ORIGIN: webOrigin,
        AKM_ALLOWED_ORIGINS: [webOrigin, ...cfg.extraCallbackUrls.map((u) => u.replace(/\/$/, ''))].join(','),
        // The function verifies each request's ID token against this pool and app client
        // itself, instead of trusting the claims in the event, which a direct invocation could forge.
        AKM_USER_POOL_ID: userPool.userPoolId,
        AKM_USER_POOL_CLIENT_ID: client.userPoolClientId,
      }),
    });
    data.table.grantReadWriteData(fn);
    data.auditTable.grant(fn, 'dynamodb:PutItem', 'dynamodb:Query');
    data.key.grantEncryptDecrypt(fn);
    pipeline.explainer.grantInvoke(fn);
    pipeline.collection.grantStartExecution(fn);
    pipeline.collection.grant(fn, 'states:ListExecutions'); // POST /scan refuses to start a second concurrent scan
    remediation.planSm.grantStartExecution(fn);
    remediation.migrationSm.grantStartExecution(fn);
    remediation.rotationSm.grantStartExecution(fn);
    // Emergency stop from the dashboard (POST /plans/{id}/stop): migration runs only.
    fn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['states:StopExecution'],
      resources: [`arn:${Aws.PARTITION}:states:${this.region}:${this.account}:execution:${cfg.prefix}-migration:*`],
    }));
    // SendTaskSuccess/SendTaskFailure cannot be scoped: AWS's Service Authorization Reference lists no resource types
    // and no condition keys for them, so a state machine ARN here would deny every approval. The task token is the
    // control: tokens only work from principals in the same account, are stored server-side only (never returned by
    // the API or sent in notifications), and decide() checks the approvers group and separation of duties first.
    fn.addToRolePolicy(new iam.PolicyStatement({ actions: ['states:SendTaskSuccess', 'states:SendTaskFailure'], resources: ['*'] }));
    fn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['scheduler:CreateSchedule', 'scheduler:DeleteSchedule', 'scheduler:GetSchedule'],
      resources: [`arn:${Aws.PARTITION}:scheduler:${this.region}:${this.account}:schedule/${remediation.scheduleGroupName}/*`],
    }));
    fn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['iam:PassRole'], resources: [remediation.schedulerRole.roleArn],
      conditions: { StringEquals: { 'iam:PassedToService': 'scheduler.amazonaws.com' } },
    }));
    allowAssumeCustomerRole(fn, cfg, cfg.discoveryRoleName); // policy re-validation
    // Threat model S2: the exact role ARN for the discovery template's AccessKeyMigrationRoleArns (tools/akm_role_arns.sh).
    new CfnOutput(this, 'DiscoveryCallerRoleArns', { value: fn.role!.roleArn });
    // Threat model E4, T7: alert when a run is started, or an approval's task token answered, by anyone
    // other than this function (and, for rotation runs, the rotation schedule's role).
    addRunAlerts(this, {
      prefix: cfg.prefix,
      topicArn: remediation.topic.topicArn,
      apiRoleArn: fn.role!.roleArn,
      schedulerRoleArn: remediation.schedulerRole.roleArn,
      rotationStateMachineArn: remediation.rotationSm.stateMachineArn,
      migrationStateMachineArn: remediation.migrationSm.stateMachineArn,
    });
    // Security review item "Implement CloudTrail-based detections": customer roles assumed by others, the remediation role used
    // while write mode is off, and the assistant's stacks or roles changed outside a deployment.
    const stackNames = ['data', 'pipeline', 'remediation', 'web', 'api'].map((s) => `${cfg.prefix}-${s}`);
    const remediationCallerRoleArns = ['steps', 'rotation'].map((s) =>
      `arn:${Aws.PARTITION}:iam::${this.account}:role/${cfg.prefix}-remediation-${s}-${this.region}`);
    addSecurityDetections(this, {
      prefix: cfg.prefix,
      topicArn: remediation.topic.topicArn,
      discoveryRoleName: cfg.discoveryRoleName,
      remediationRoleName: cfg.remediationRoleName,
      policyGenerationRoleName: cfg.policyGenerationRoleName,
      remediationCallerRoleArns,
      stackNames,
      boundaryPolicyName: WORKLOAD_BOUNDARY_POLICY_NAME,
      enableWrites: cfg.enableWrites,
    });
    // Daily check that every alert rule is enabled, notifies the topic and still matches what it should
    // (src/monitoring/alert_canary.py). It gets only the names it needs, not the common settings.
    const canary = pyFn(this, 'AlertCanary', {
      handler: 'monitoring.alert_canary.handler',
      timeout: Duration.minutes(2),
      memorySize: 256,
      description: 'Daily check of the Access Key Migration Assistant security alert rules',
      environment: {
        AKM_PREFIX: cfg.prefix,
        AKM_HOME_ACCOUNT: this.account,
        AKM_PARTITION: Aws.PARTITION,
        AKM_APPROVALS_TOPIC_ARN: remediation.topic.topicArn,
        AKM_DISCOVERY_ROLE: cfg.discoveryRoleName,
        AKM_REMEDIATION_ROLE: cfg.remediationRoleName,
        AKM_API_ROLE_ARN: fn.role!.roleArn,
        AKM_SCHEDULER_ROLE_ARN: remediation.schedulerRole.roleArn,
        AKM_REMEDIATION_CALLER_ROLE_ARNS: remediationCallerRoleArns.join(','),
        AKM_MIGRATION_SM_ARN: remediation.migrationSm.stateMachineArn,
        AKM_ROTATION_SM_ARN: remediation.rotationSm.stateMachineArn,
        AKM_STACK_NAMES: stackNames.join(','),
        AKM_ENABLE_WRITES: String(cfg.enableWrites),
      },
    });
    canary.addToRolePolicy(new iam.PolicyStatement({
      actions: ['events:DescribeRule', 'events:ListTargetsByRule'],
      resources: [`arn:${Aws.PARTITION}:events:${this.region}:${this.account}:rule/${cfg.prefix}-alert-*`],
    }));
    canary.addToRolePolicy(new iam.PolicyStatement({ actions: ['events:TestEventPattern'], resources: ['*'] }));
    canary.addToRolePolicy(new iam.PolicyStatement({
      actions: ['cloudwatch:PutMetricData'], resources: ['*'],
      conditions: { StringEquals: { 'cloudwatch:namespace': cfg.prefix } },
    }));
    new events.Rule(this, 'AlertCanarySchedule', {
      ruleName: `${cfg.prefix}-canary-daily`,
      description: 'Access Key Migration Assistant: run the alert canary once a day',
      schedule: events.Schedule.rate(Duration.days(1)),
      targets: [new targets.LambdaFunction(canary, { retryAttempts: 2 })],
    });
    new cloudwatch.Alarm(this, 'AlertCanaryAlarm', {
      alarmName: alarmName(cfg.prefix, 'alert-canary-failed'),
      alarmDescription: 'Access Key Migration Assistant: the daily alert canary found a security alert rule that is missing, '
        + 'disabled, no longer notifies the approvals topic, or no longer matches what it should. See the AlertCanary log group.',
      metric: new cloudwatch.Metric({ namespace: cfg.prefix, metricName: 'AlertCanaryFailures', statistic: 'Maximum', period: Duration.days(1) }),
      threshold: 1, evaluationPeriods: 1,
      comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    }).addAlarmAction(new cwActions.SnsAction(approvalsTopic(this, cfg.prefix)));

    // API Gateway access logs (finding F-13), kept a year and kept when the stack is deleted, like the
    // remediation workflow logs. Encrypted with the logs key by EncryptLogGroups. API Gateway writes them with the
    // Region's API Gateway CloudWatch role, which this RestApi sets up (cloudWatchRole, the CDK default).
    const accessLogs = new logs.LogGroup(this, 'ApiAccessLogs', {
      retention: logs.RetentionDays.ONE_YEAR,
      removalPolicy: RemovalPolicy.RETAIN,
    });
    const api = new apigw.RestApi(this, 'RestApi', {
      restApiName: `${cfg.prefix}-api`,
      endpointTypes: [apigw.EndpointType.REGIONAL],
      deployOptions: {
        stageName: 'v1', throttlingRateLimit: 20, throttlingBurstLimit: 40, metricsEnabled: true,
        accessLogDestination: new apigw.LogGroupLogDestination(accessLogs),
        accessLogFormat: apigw.AccessLogFormat.custom(JSON.stringify(API_ACCESS_LOG_FIELDS)),
      },
      defaultCorsPreflightOptions: {
        allowOrigins: [webOrigin, ...cfg.extraCallbackUrls.map((u) => u.replace(/\/$/, ''))],
        allowHeaders: ['Authorization', 'Content-Type'],
        allowMethods: apigw.Cors.ALL_METHODS,
      },
    });
    // TLS on the API endpoint: without a security policy, API Gateway uses its legacy default, which still accepts
    // TLS 1.0 and 1.1 and offers RSA key exchange. This enhanced policy is the one recommended for Regional REST
    // APIs: TLS 1.3 and 1.2 only, with post-quantum key exchange. Enhanced policies also need an endpoint access
    // mode. BASIC is API Gateway's suggested first step; STRICT (Host header must match SNI) can follow once
    // access logs confirm every caller uses the API's own host name.
    // https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies.html
    const cfnApi = api.node.defaultChild as apigw.CfnRestApi;
    cfnApi.addPropertyOverride('SecurityPolicy', API_SECURITY_POLICY);
    cfnApi.addPropertyOverride('EndpointAccessMode', API_ENDPOINT_ACCESS_MODE);
    const authorizer = new apigw.CognitoUserPoolsAuthorizer(this, 'Authorizer', { cognitoUserPools: [userPool] });
    const integration = new apigw.LambdaIntegration(fn);
    const proxy = api.root.addProxy({ anyMethod: false });
    proxy.addMethod('ANY', integration, { authorizer, authorizationType: apigw.AuthorizationType.COGNITO });
    for (const [rid, type] of [['Default4xx', apigw.ResponseType.DEFAULT_4XX], ['Default5xx', apigw.ResponseType.DEFAULT_5XX]] as const) {
      api.addGatewayResponse(rid, { type, responseHeaders: { 'Access-Control-Allow-Origin': `'${webOrigin}'` } });
    }

    // Health and denial-of-service alarms: API server errors, a flood of refused requests (throttling is set on the
    // stage above: 20 requests a second, bursts of 40), and errors or throttles in this stack's functions.
    addApiAlarms(this, cfg.prefix, api.restApiName, api.deploymentStage.stageName);
    addFunctionAlarms(this, cfg.prefix, 'api', [fn, canary]);
    // A token API Gateway would have rejected reached the function: most likely a direct invocation (F-12).
    const refused = new logs.MetricFilter(this, 'TokenRefusedFilter', {
      logGroup: fn.logGroup,
      metricNamespace: cfg.prefix,
      metricName: TOKEN_REFUSED_METRIC,
      filterPattern: logs.FilterPattern.literal(`"${TOKEN_REFUSED_LOG_TEXT}"`),
      metricValue: '1',
    });
    new cloudwatch.Alarm(this, 'TokenRefusedAlarm', {
      alarmName: alarmName(cfg.prefix, 'api-direct-invocation'),
      alarmDescription: 'Access Key Migration Assistant: the API function refused a request whose sign-in API Gateway would have '
        + 'rejected, which usually means someone invoked the function directly instead of through the API. Check CloudTrail '
        + `for lambda:InvokeFunction on the API function, and its log group for "${TOKEN_REFUSED_LOG_TEXT}".`,
      metric: refused.metric({ statistic: 'Sum', period: Duration.minutes(5) }),
      threshold: 1, evaluationPeriods: 1,
      comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    }).addAlarmAction(new cwActions.SnsAction(approvalsTopic(this, cfg.prefix)));

    // Dashboard assets + runtime config.json (built with: cd web && npm run build)
    const dist = path.join(__dirname, '..', '..', 'web', 'dist');
    const runtimeConfig = s3deploy.Source.jsonData('config.json', {
      apiUrl: api.url,
      region: this.region,
      userPoolId: userPool.userPoolId,
      userPoolClientId: client.userPoolClientId,
      cognitoDomain: `${domainPrefix}.auth.${this.region}.amazoncognito.com`,
      redirectUrl: `${webOrigin}/`,
    });
    const hasDist = fs.existsSync(path.join(dist, 'index.html'));
    if (!hasDist) console.warn('[access-key-migration] web/dist not found: deploying config.json only. Run "npm run build" in web/ first.');
    new s3deploy.BucketDeployment(this, 'WebAssets', {
      destinationBucket: web.bucket,
      sources: hasDist ? [s3deploy.Source.asset(dist), runtimeConfig] : [runtimeConfig],
      prune: hasDist,
      distribution: web.distribution,
      distributionPaths: ['/*'],
    });

    new CfnOutput(this, 'ApiUrl', { value: api.url });
    new CfnOutput(this, 'UserPoolId', { value: userPool.userPoolId });
    new CfnOutput(this, 'DashboardUrl', { value: webOrigin });
  }
}
