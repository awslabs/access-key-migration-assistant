// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import { App } from 'aws-cdk-lib';

export interface CloudTrailConfig {
  bucketName: string;
  prefix: string;
  organizationId: string;
  trailArn: string;
  kmsKeyArn: string;
}

export interface AccessKeyMigrationConfig {
  prefix: string;
  mode: 'single-account' | 'organization';
  targetAccounts: string[];
  includeOus: string[];
  excludeAccounts: string[];
  regions: string[];
  externalId: string;
  /** Name of a Secrets Manager secret (Access Key Migration Assistant account, home Region) that holds the ExternalId. Use this
   *  instead of externalId, which ends up in every function's configuration and in the CloudFormation template. */
  externalIdSecretName: string;
  discoveryRoleName: string;
  remediationRoleName: string;
  policyGenerationRoleName: string;
  cloudTrail: CloudTrailConfig;
  orgUnusedAnalyzerArn: string;
  bedrockModelId: string;
  /** Only for an application inference profile in bedrockModelId: the foundation model it calls. */
  bedrockFoundationModelId: string;
  enableWrites: boolean;
  enableConfigScan: boolean;
  /** TOTP MFA is required for every dashboard user (default). false only for a short-lived lab. */
  requireMfa: boolean;
  scanScheduleExpression: string;
  windows: number[];
  observationWindowDays: number;
  observationCheckSeconds: number;
  /** Days after approval that a rotation policy's opt-out (no approval before scheduled runs) lapses. 1-365. */
  rotationOptOutDays: number;
  /** Patterns the remediation workflows may execute. Only list patterns tested end to end (default: Lambda only). */
  allowedMigrationPatterns: string[];
  /** Sandbox testing only: allows observationWindowDays below 1 (deletion after less than a day). */
  allowShortObservation: boolean;
  athenaPricePerTb: number;
  athenaBytesScannedCutoff: number;
  adminEmail: string;
  cognitoDomainPrefix: string;
  /** Extra dashboard addresses allowed as sign-in callbacks and API origins. Empty by default. */
  extraCallbackUrls: string[];
  /** Development only: lets extraCallbackUrls include http://localhost addresses (-c allowLocalhostCallback=true). */
  allowLocalhostCallback: boolean;
  /** Optional custom dashboard domain. Needed for CloudFront to enforce TLS 1.2 (set together with webCertificateArn). */
  webDomainName: string;
  /** ACM certificate ARN for webDomainName. Must be in us-east-1 (a CloudFront requirement). */
  webCertificateArn: string;
}

const SCALAR_OVERRIDES = ['prefix', 'mode', 'externalId', 'externalIdSecretName', 'bedrockModelId', 'bedrockFoundationModelId', 'orgUnusedAnalyzerArn', 'adminEmail',
  'cognitoDomainPrefix', 'scanScheduleExpression', 'webDomainName', 'webCertificateArn'] as const;
const LIST_OVERRIDES = ['targetAccounts', 'includeOus', 'excludeAccounts', 'regions', 'extraCallbackUrls'] as const;
const BOOL_OVERRIDES = ['enableWrites', 'enableConfigScan', 'allowShortObservation', 'requireMfa', 'allowLocalhostCallback'] as const;
const NUM_OVERRIDES = ['observationWindowDays', 'observationCheckSeconds', 'athenaPricePerTb', 'athenaBytesScannedCutoff',
  'rotationOptOutDays'] as const;

/**
 * Reads the "access-key-migration" block from cdk.json. Any top-level field can be overridden on the command line,
 * so secrets such as externalId never need to be committed:
 *   npx cdk synth -c externalId=<random> -c bucket=<trail-bucket> -c regions=us-east-1,ap-south-1
 */
export function loadConfig(app: App): AccessKeyMigrationConfig {
  const raw = app.node.tryGetContext('access-key-migration');
  if (!raw) throw new Error('Missing "access-key-migration" context in cdk.json');
  const cfg = JSON.parse(JSON.stringify(raw)) as AccessKeyMigrationConfig;
  // cdk.json may omit some cloudTrail fields, so treat the raw block as partial and fill in defaults.
  const rawTrail = (cfg.cloudTrail ?? {}) as Partial<CloudTrailConfig>;
  cfg.cloudTrail = { bucketName: '', prefix: '', organizationId: '', trailArn: '', kmsKeyArn: '', ...rawTrail };
  if (typeof cfg.bedrockFoundationModelId !== 'string') cfg.bedrockFoundationModelId = '';
  const ctx = (k: string): unknown => app.node.tryGetContext(k);
  const str = (v: unknown) => String(v).trim();
  const list = (v: unknown) => (Array.isArray(v) ? v.map(str) : str(v).split(',')).map((x) => x.trim()).filter(Boolean);
  const mut = cfg as unknown as Record<string, unknown>;

  for (const k of SCALAR_OVERRIDES) if (ctx(k) !== undefined) mut[k] = str(ctx(k));
  for (const k of LIST_OVERRIDES) if (ctx(k) !== undefined) mut[k] = list(ctx(k));
  for (const k of BOOL_OVERRIDES) if (ctx(k) !== undefined) mut[k] = str(ctx(k)) === 'true';
  for (const k of NUM_OVERRIDES) if (ctx(k) !== undefined) mut[k] = Number(ctx(k));
  if (ctx('windows') !== undefined) cfg.windows = list(ctx('windows')).map(Number);
  if (ctx('allowedMigrationPatterns') !== undefined) cfg.allowedMigrationPatterns = list(ctx('allowedMigrationPatterns'));
  if (!Array.isArray(cfg.allowedMigrationPatterns)) cfg.allowedMigrationPatterns = ['LAMBDA_EXECUTION_ROLE'];
  cfg.allowShortObservation = cfg.allowShortObservation === true;
  cfg.allowLocalhostCallback = cfg.allowLocalhostCallback === true;
  if (!Array.isArray(cfg.extraCallbackUrls)) cfg.extraCallbackUrls = [];
  cfg.requireMfa = cfg.requireMfa !== false; // on unless explicitly turned off
  if (cfg.rotationOptOutDays === undefined) cfg.rotationOptOutDays = 90;
  cfg.externalId = cfg.externalId ?? '';
  cfg.externalIdSecretName = (cfg.externalIdSecretName ?? '').trim();
  if (ctx('bucket') !== undefined) cfg.cloudTrail.bucketName = str(ctx('bucket'));
  if (ctx('trailPrefix') !== undefined) cfg.cloudTrail.prefix = str(ctx('trailPrefix'));
  if (ctx('organizationId') !== undefined) cfg.cloudTrail.organizationId = str(ctx('organizationId'));
  if (ctx('trailArn') !== undefined) cfg.cloudTrail.trailArn = str(ctx('trailArn'));
  if (ctx('trailKmsKeyArn') !== undefined) cfg.cloudTrail.kmsKeyArn = str(ctx('trailKmsKeyArn'));
  for (const k of LIST_OVERRIDES) if (!Array.isArray(mut[k])) mut[k] = [];
  if (!Array.isArray(cfg.windows)) cfg.windows = [30, 90, 180];
  cfg.webDomainName = (cfg.webDomainName ?? '').toLowerCase();
  cfg.webCertificateArn = cfg.webCertificateArn ?? '';

  const errors: string[] = [];
  if (!/^[a-z][a-z0-9-]{1,20}$/.test(cfg.prefix)) errors.push('prefix must be lowercase letters, digits, dashes (2-21 chars, starting with a letter)');
  if (cfg.mode !== 'single-account' && cfg.mode !== 'organization') errors.push('mode must be single-account or organization');
  if (!cfg.cloudTrail.bucketName) errors.push('cloudTrail.bucketName is required (the S3 bucket your trail delivers to). Pass -c bucket=<name>');
  else if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(cfg.cloudTrail.bucketName)) errors.push(`cloudTrail.bucketName "${cfg.cloudTrail.bucketName}" is not a valid S3 bucket name`);
  if (cfg.cloudTrail.organizationId && !/^o-[a-z0-9]{10,32}$/.test(cfg.cloudTrail.organizationId)) errors.push('cloudTrail.organizationId must look like o-xxxxxxxxxx');
  if (!cfg.regions.length) errors.push('regions must list the enabled Regions to analyse');
  for (const r of cfg.regions) if (!/^[a-z]{2}(-[a-z]+)+-\d$/.test(r)) errors.push(`bad Region "${r}"`);
  const placeholderId = !cfg.externalId || cfg.externalId.startsWith('CHANGE-ME');
  if (cfg.externalIdSecretName) {
    // Threat model S2: the functions read the ExternalId from this secret at run time.
    if (!placeholderId) errors.push('set either externalIdSecretName (recommended) or externalId, not both');
    if (!/^[\w/+=.@-]{1,512}$/.test(cfg.externalIdSecretName)) errors.push('externalIdSecretName must be a Secrets Manager secret name (letters, digits and /_+=.@-), not an ARN');
  } else if (placeholderId) errors.push('externalIdSecretName must name the Secrets Manager secret that holds the ExternalId (see README), or pass -c externalId=<value>');
  else if (cfg.externalId.length < 16 || !/^[\w+=,.@:\/-]+$/.test(cfg.externalId)) errors.push('externalId must be at least 16 characters (the customer role templates enforce this) and use only letters, digits and +=,.@:/-');
  for (const a of [...cfg.targetAccounts, ...cfg.excludeAccounts]) if (!/^\d{12}$/.test(a)) errors.push(`bad account id "${a}"`);
  for (const ou of cfg.includeOus) if (!/^ou-[a-z0-9]{4,32}-[a-z0-9]{8,32}$/.test(ou)) errors.push(`bad OU id "${ou}"`);
  if (!cfg.windows.length || cfg.windows.some((w) => !Number.isInteger(w) || w < 1 || w > 3650)) errors.push('windows must be whole numbers of days, e.g. [30, 90, 180]');
  if (cfg.cognitoDomainPrefix && (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(cfg.cognitoDomainPrefix) || /aws|amazon|cognito/.test(cfg.cognitoDomainPrefix)))
    errors.push('cognitoDomainPrefix must be lowercase letters, digits and dashes and must not contain "aws", "amazon" or "cognito"');
  if (/aws|amazon|cognito/.test(cfg.prefix) && !cfg.cognitoDomainPrefix) errors.push('prefix contains a word Cognito reserves (aws/amazon/cognito); set cognitoDomainPrefix explicitly');
  // A plain-HTTP local address is a valid sign-in redirect for the user pool, so it is allowed only when asked for
  // explicitly, for a development deployment.
  for (const u of cfg.extraCallbackUrls) {
    const local = /^http:\/\/localhost(:\d+)?\/$/.test(u);
    if (!local && !/^https:\/\/\S+$/.test(u)) errors.push(`extraCallbackUrls entry "${u}" must be https:// (or http://localhost with -c allowLocalhostCallback=true)`);
    if (local && !cfg.allowLocalhostCallback) errors.push(`extraCallbackUrls entry "${u}" is a local development address; it needs -c allowLocalhostCallback=true (development deployments only)`);
  }
  for (const [k, v] of Object.entries({ observationWindowDays: cfg.observationWindowDays, observationCheckSeconds: cfg.observationCheckSeconds,
    athenaPricePerTb: cfg.athenaPricePerTb, athenaBytesScannedCutoff: cfg.athenaBytesScannedCutoff })) {
    if (!Number.isFinite(v) || v <= 0) errors.push(`${k} must be a positive number`);
  }
  if (!Number.isInteger(cfg.rotationOptOutDays) || cfg.rotationOptOutDays < 1 || cfg.rotationOptOutDays > 365)
    errors.push('rotationOptOutDays must be a whole number of days from 1 to 365');
  if (cfg.athenaBytesScannedCutoff < 10_000_000) errors.push('athenaBytesScannedCutoff must be at least 10000000 (10 MB, the Athena minimum)');
  if (cfg.observationCheckSeconds > 0 && cfg.observationCheckSeconds < 60) errors.push('observationCheckSeconds must be at least 60');
  if (cfg.observationWindowDays < 1 && !cfg.allowShortObservation)
    errors.push('observationWindowDays below 1 deletes keys after less than a day of observation; it needs -c allowShortObservation=true (sandbox testing only)');
  if (cfg.observationCheckSeconds > cfg.observationWindowDays * 86400)
    errors.push('observationCheckSeconds must not be longer than the observation window');
  const KNOWN_PATTERNS = ['LAMBDA_EXECUTION_ROLE', 'ECS_TASK_ROLE', 'EC2_INSTANCE_PROFILE', 'MANAGED_ROTATION'];
  for (const p of cfg.allowedMigrationPatterns) if (!KNOWN_PATTERNS.includes(p))
    errors.push(`allowedMigrationPatterns: unknown pattern "${p}" (known: ${KNOWN_PATTERNS.join(', ')})`);
  if (cfg.enableWrites && cfg.mode === 'organization' && !cfg.targetAccounts.length)
    errors.push('enableWrites in organization mode requires an explicit targetAccounts allow-list');
  if (!!cfg.webDomainName !== !!cfg.webCertificateArn) errors.push('webDomainName and webCertificateArn must be set together (or both left empty)');
  if (cfg.webDomainName && !/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(cfg.webDomainName))
    errors.push(`webDomainName "${cfg.webDomainName}" is not a valid domain name`);
  if (cfg.webCertificateArn && !/^arn:aws[a-z-]*:acm:us-east-1:\d{12}:certificate\/[0-9a-f-]{36}$/.test(cfg.webCertificateArn))
    errors.push('webCertificateArn must be an ACM certificate ARN in us-east-1 (CloudFront only accepts certificates from that Region)');
  if (errors.length) throw new Error('Access Key Migration Assistant configuration errors:\n - ' + errors.join('\n - '));
  if (cfg.mode === 'organization' && !cfg.cloudTrail.organizationId)
    console.warn('[access-key-migration] organization mode without cloudTrail.organizationId: logs are expected at AWSLogs/<account>/ (not an organization trail).');
  if (!cfg.webDomainName) console.warn('[access-key-migration] No webDomainName/webCertificateArn: CloudFront uses the default *.cloudfront.net certificate, which still accepts TLS 1.0. Set both to enforce TLS 1.2.');
  if (!cfg.externalIdSecretName) console.warn('[access-key-migration] externalId is passed in the CDK context: it is stored in every Access Key Migration Assistant function\'s configuration and in the CloudFormation template. Put it in a Secrets Manager secret and set externalIdSecretName instead.');
  if (!cfg.bedrockModelId) console.warn('[access-key-migration] bedrockModelId is empty: the explainer will use deterministic summaries only.');
  if (!cfg.requireMfa) console.warn('[access-key-migration] requireMfa=false: dashboard users, approvers included, can sign in without MFA. Use only for a short-lived lab.');
  if (cfg.enableWrites) console.warn(`[access-key-migration] enableWrites=true: remediation workflows can change customer IAM after approval (enabled: ${cfg.allowedMigrationPatterns.join(', ') || 'none'}).`);
  if (cfg.observationWindowDays < 1) console.warn(`[access-key-migration] observationWindowDays=${cfg.observationWindowDays}: keys can be deleted after ${Math.round(cfg.observationWindowDays * 1440)} minutes of observation. Sandbox testing only.`);
  return cfg;
}

export function commonEnv(cfg: AccessKeyMigrationConfig, extra: Record<string, string> = {}): Record<string, string> {
  return {
    AKM_PREFIX: cfg.prefix,
    AKM_MODE: cfg.mode,
    AKM_TARGET_ACCOUNTS: cfg.targetAccounts.join(','),
    AKM_INCLUDE_OUS: cfg.includeOus.join(','),
    AKM_EXCLUDE_ACCOUNTS: cfg.excludeAccounts.join(','),
    AKM_REGIONS: cfg.regions.join(','),
    AKM_DISCOVERY_ROLE: cfg.discoveryRoleName,
    AKM_REMEDIATION_ROLE: cfg.remediationRoleName,
    AKM_POLICY_GEN_ROLE: cfg.policyGenerationRoleName,
    // With externalIdSecretName the value itself is never in the environment, and only the functions that
    // assume customer roles get the secret's name (allowAssumeCustomerRole in lambda.ts), with read access to it.
    ...(cfg.externalIdSecretName ? {} : { AKM_EXTERNAL_ID: cfg.externalId }),
    AKM_CLOUDTRAIL_BUCKET: cfg.cloudTrail.bucketName,
    AKM_CLOUDTRAIL_PREFIX: cfg.cloudTrail.prefix,
    AKM_ORGANIZATION_ID: cfg.cloudTrail.organizationId,
    AKM_TRAIL_ARN: cfg.cloudTrail.trailArn,
    AKM_ORG_UNUSED_ANALYZER_ARN: cfg.orgUnusedAnalyzerArn,
    AKM_WINDOWS: cfg.windows.join(','),
    AKM_ENABLE_WRITES: String(cfg.enableWrites),
    AKM_ENABLE_CONFIG_SCAN: String(cfg.enableConfigScan),
    AKM_BEDROCK_MODEL_ID: cfg.bedrockModelId,
    AKM_OBSERVATION_DAYS: String(cfg.observationWindowDays),
    AKM_OBSERVATION_CHECK_SECONDS: String(cfg.observationCheckSeconds),
    AKM_ROTATION_OPT_OUT_DAYS: String(cfg.rotationOptOutDays),
    AKM_ALLOWED_PATTERNS: cfg.allowedMigrationPatterns.join(','),
    AKM_ATHENA_PRICE_PER_TB: String(cfg.athenaPricePerTb),
    AKM_ATHENA_BYTES_SCANNED_CUTOFF: String(cfg.athenaBytesScannedCutoff),
    LOG_LEVEL: 'INFO',
    ...extra,
  };
}
