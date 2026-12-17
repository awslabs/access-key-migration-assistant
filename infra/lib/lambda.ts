// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import * as path from 'path';
import { Aws, Duration, RemovalPolicy } from 'aws-cdk-lib';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as logs from 'aws-cdk-lib/aws-logs';
import { Construct } from 'constructs';
import { AccessKeyMigrationConfig } from './config';

const SRC = path.join(__dirname, '..', '..', 'src');

export interface PyFnProps {
  handler: string;
  environment: Record<string, string>;
  timeout?: Duration;
  memorySize?: number;
  description?: string;
  /** Fixed IAM role name, for functions whose role ARN customers pin in their remediation role's trust policy: a
   *  fixed name keeps the ARN the same across stack updates. */
  roleName?: string;
}

/** Python 3.12 Lambda packaged from ../src (boto3 comes from the runtime; no bundling needed). */
export function pyFn(scope: Construct, id: string, props: PyFnProps): lambda.Function {
  const logGroup = new logs.LogGroup(scope, `${id}Logs`, {
    retention: logs.RetentionDays.THREE_MONTHS,
    removalPolicy: RemovalPolicy.DESTROY,
  });
  const role = props.roleName ? new iam.Role(scope, `${id}Role`, {
    roleName: props.roleName,
    assumedBy: new iam.ServicePrincipal('lambda.amazonaws.com'),
    managedPolicies: [iam.ManagedPolicy.fromAwsManagedPolicyName('service-role/AWSLambdaBasicExecutionRole')],
  }) : undefined;
  return new lambda.Function(scope, id, {
    runtime: lambda.Runtime.PYTHON_3_12,
    architecture: lambda.Architecture.ARM_64,
    code: lambda.Code.fromAsset(SRC, { exclude: ['**/__pycache__', '**/*.pyc', '**/.pytest_cache'] }),
    handler: props.handler,
    timeout: props.timeout ?? Duration.minutes(5),
    memorySize: props.memorySize ?? 512,
    environment: props.environment,
    description: props.description,
    tracing: lambda.Tracing.ACTIVE,
    logGroup,
    role,
  });
}

export function assumeRoleStatement(roleName: string): iam.PolicyStatement {
  return new iam.PolicyStatement({
    actions: ['sts:AssumeRole'],
    resources: [`arn:${Aws.PARTITION}:iam::*:role/${roleName}`],
  });
}

/** Lets `fn` assume the customer role `roleName`, and read the ExternalId secret when externalIdSecretName is set.
 *  Only these functions get the secret's name in their environment. Secrets Manager adds a six-character suffix to a secret's ARN, hence the "-??????". A secret encrypted
 *  with the AWS managed key needs no KMS grant; with a customer managed key, its key policy must allow these roles. */
export function allowAssumeCustomerRole(fn: lambda.Function, cfg: AccessKeyMigrationConfig, roleName: string): void {
  fn.addToRolePolicy(assumeRoleStatement(roleName));
  if (cfg.externalIdSecretName) {
    fn.addEnvironment('AKM_EXTERNAL_ID_SECRET', cfg.externalIdSecretName);
    fn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['secretsmanager:GetSecretValue'],
      resources: [`arn:${Aws.PARTITION}:secretsmanager:${Aws.REGION}:${Aws.ACCOUNT_ID}:secret:${cfg.externalIdSecretName}-??????`],
    }));
  }
}
