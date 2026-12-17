#!/usr/bin/env node
// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import * as cdk from 'aws-cdk-lib';
import { loadConfig } from '../lib/config';
import { DataStack } from '../lib/data-stack';
import { PipelineStack } from '../lib/pipeline-stack';
import { RemediationStack } from '../lib/remediation-stack';
import { WebStack } from '../lib/web-stack';
import { ApiStack } from '../lib/api-stack';
import { EncryptLogGroups } from '../lib/log-encryption';

const app = new cdk.App();
const cfg = loadConfig(app);
const env = { account: process.env.CDK_DEFAULT_ACCOUNT, region: process.env.CDK_DEFAULT_REGION };

const data = new DataStack(app, `${cfg.prefix}-data`, { env, cfg });
const pipeline = new PipelineStack(app, `${cfg.prefix}-pipeline`, { env, cfg, data });
const remediation = new RemediationStack(app, `${cfg.prefix}-remediation`, { env, cfg, data, pipeline });
const web = new WebStack(app, `${cfg.prefix}-web`, { env, cfg });
new ApiStack(app, `${cfg.prefix}-api`, { env, cfg, data, pipeline, remediation, web });

cdk.Aspects.of(app).add(new EncryptLogGroups(data.logsKey));
cdk.Tags.of(app).add('project', 'access-key-migration-assistant');
