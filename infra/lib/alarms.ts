// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import { Duration, Stack } from 'aws-cdk-lib';
import * as cloudwatch from 'aws-cdk-lib/aws-cloudwatch';
import * as cwActions from 'aws-cdk-lib/aws-cloudwatch-actions';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as sns from 'aws-cdk-lib/aws-sns';
import { Construct } from 'constructs';

/**
 * Health alarms (security review items "Harden against denial of service" and "Implement CloudTrail-based detections").
 *
 * Every alarm is named `<prefix>-alarm-...` and notifies the approvals topic. The topic policy and the KMS key policy
 * allow CloudWatch to publish only for alarms with that name in this account.
 *
 * Cost: CloudWatch bills each metric an alarm references (an alarm over N functions counts N times), so these alarms
 * come to roughly 30 alarm-metrics, about US$3 a month at list price.
 */

/** Alarm names start with this, after the prefix. The topic policy and the KMS key policy match on it. */
export const ALARM_NAME_PART = 'alarm';
/** Refused (4XX) API responses in 5 minutes that raise an alarm: sign-in failures, throttling (429) or probing. */
export const API_4XX_THRESHOLD = 100;
/** CloudWatch metric math allows at most this many metrics in one alarm. */
export const MAX_METRICS_PER_ALARM = 10;

/** The approvals topic, by its fixed name. A reference by name, not by construct, so any stack can use it without
 *  depending on the remediation stack (the pipeline stack is created before it). */
export function approvalsTopic(scope: Construct, prefix: string): sns.ITopic {
  const s = Stack.of(scope);
  const existing = s.node.tryFindChild('ApprovalsTopicForAlarms') as sns.ITopic | undefined;
  return existing ?? sns.Topic.fromTopicArn(s, 'ApprovalsTopicForAlarms',
    `arn:${s.partition}:sns:${s.region}:${s.account}:${prefix}-approvals`);
}

export function alarmName(prefix: string, name: string): string {
  return `${prefix}-${ALARM_NAME_PART}-${name}`;
}

function notify(alarm: cloudwatch.Alarm, topic: sns.ITopic): cloudwatch.Alarm {
  alarm.addAlarmAction(new cwActions.SnsAction(topic));
  return alarm;
}

/** One alarm for errors and one for throttles across a group of functions (a stack's functions). */
export function addFunctionAlarms(scope: Construct, prefix: string, group: string, fns: lambda.IFunction[]): cloudwatch.Alarm[] {
  if (fns.length > MAX_METRICS_PER_ALARM) throw new Error(`${group}: at most ${MAX_METRICS_PER_ALARM} functions per alarm`);
  const topic = approvalsTopic(scope, prefix);
  const sum = (kind: 'errors' | 'throttles') => new cloudwatch.MathExpression({
    expression: 'SUM(METRICS())',
    usingMetrics: Object.fromEntries(fns.map((f, i) => [`m${i}`, kind === 'errors'
      ? f.metricErrors({ period: Duration.minutes(5), statistic: 'Sum' })
      : f.metricThrottles({ period: Duration.minutes(5), statistic: 'Sum' })])),
    period: Duration.minutes(5),
    label: `${group} function ${kind}`,
  });
  const mk = (id: string, kind: 'errors' | 'throttles', what: string) => notify(new cloudwatch.Alarm(scope, id, {
    alarmName: alarmName(prefix, `${group}-function-${kind}`),
    alarmDescription: `Access Key Migration Assistant: ${what} in the ${group} functions. Check their log groups (${prefix}-${group}-*).`,
    metric: sum(kind),
    threshold: 1,
    evaluationPeriods: 1,
    comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
    treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
  }), topic);
  return [
    mk('FunctionErrorsAlarm', 'errors', 'a function invocation failed'),
    mk('FunctionThrottlesAlarm', 'throttles', 'Lambda throttled an invocation (account concurrency exhausted or a flood of requests)'),
  ];
}

/** Server errors and an unusual number of refused requests on the REST API stage. */
export function addApiAlarms(scope: Construct, prefix: string, apiName: string, stage: string): cloudwatch.Alarm[] {
  const topic = approvalsTopic(scope, prefix);
  const m = (metricName: string) => new cloudwatch.Metric({
    namespace: 'AWS/ApiGateway', metricName, dimensionsMap: { ApiName: apiName, Stage: stage },
    period: Duration.minutes(5), statistic: 'Sum',
  });
  return [
    notify(new cloudwatch.Alarm(scope, 'Api5xxAlarm', {
      alarmName: alarmName(prefix, 'api-5xx'),
      alarmDescription: 'Access Key Migration Assistant: the API returned server errors (5XX). Check the API function log group and the API access logs.',
      metric: m('5XXError'), threshold: 1, evaluationPeriods: 1,
      comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    }), topic),
    notify(new cloudwatch.Alarm(scope, 'Api4xxAlarm', {
      alarmName: alarmName(prefix, 'api-4xx-high'),
      alarmDescription: `Access Key Migration Assistant: at least ${API_4XX_THRESHOLD} API requests were refused in 5 minutes `
        + '(sign-in failures, throttling or probing). Check sourceIp and status in the API access logs.',
      metric: m('4XXError'), threshold: API_4XX_THRESHOLD, evaluationPeriods: 1,
      comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    }), topic),
  ];
}

/** A scan that failed, timed out or was stopped. */
export function addStateMachineAlarm(scope: Construct, prefix: string, name: string, stateMachineArn: string, what: string): cloudwatch.Alarm {
  const m = (metricName: string) => new cloudwatch.Metric({
    namespace: 'AWS/States', metricName, dimensionsMap: { StateMachineArn: stateMachineArn },
    period: Duration.minutes(5), statistic: 'Sum',
  });
  return notify(new cloudwatch.Alarm(scope, `StateMachineAlarm-${name}`, {
    alarmName: alarmName(prefix, name),
    alarmDescription: `Access Key Migration Assistant: ${what}`,
    metric: new cloudwatch.MathExpression({
      expression: 'f + t + a', usingMetrics: { f: m('ExecutionsFailed'), t: m('ExecutionsTimedOut'), a: m('ExecutionsAborted') },
      period: Duration.minutes(5), label: name,
    }),
    threshold: 1, evaluationPeriods: 1,
    comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
    treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
  }), approvalsTopic(scope, prefix));
}

/** A notification the approvals topic could not deliver (for example an unconfirmed or broken subscription). It
 *  notifies the same topic, so it is mainly for the CloudWatch console and any other subscriber. */
export function addTopicDeliveryAlarm(scope: Construct, prefix: string, topic: sns.ITopic): cloudwatch.Alarm {
  return notify(new cloudwatch.Alarm(scope, 'TopicDeliveryAlarm', {
    alarmName: alarmName(prefix, 'notification-delivery-failed'),
    alarmDescription: 'Access Key Migration Assistant: the approvals topic failed to deliver a notification. Check its subscriptions.',
    metric: topic.metricNumberOfNotificationsFailed({ period: Duration.minutes(5), statistic: 'Sum' }),
    threshold: 1, evaluationPeriods: 1,
    comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
    treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
  }), topic);
}
