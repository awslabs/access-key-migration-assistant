// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import { IAspect } from 'aws-cdk-lib';
import * as kms from 'aws-cdk-lib/aws-kms';
import * as logs from 'aws-cdk-lib/aws-logs';
import { IConstruct } from 'constructs';

/**
 * Encrypts every CloudWatch Logs log group in the app with the deployment's logs key (finding F-10).
 *
 * An aspect, rather than a setting on each log group, so that a log group added later can't be left on the default
 * encryption by mistake. A log group that already names a key keeps it.
 */
export class EncryptLogGroups implements IAspect {
  constructor(private readonly key: kms.IKey) {}

  visit(node: IConstruct): void {
    if (node instanceof logs.CfnLogGroup && !node.kmsKeyId) {
      node.kmsKeyId = this.key.keyArn;
    }
  }
}
