# Access Key Migration Assistant on AWS

**From long-lived IAM access keys to confident, controlled remediation.**

Version **0.2.0** (see [VERSION](VERSION) and [docs/CHANGELOG.md](docs/CHANGELOG.md)).

> **Before you start.** Access Key Migration Assistant on AWS is not an AWS service and is not covered by
> AWS Support. Deploy it in a test account first, keep write actions off until the read-only results look right,
> and read [SECURITY.md](SECURITY.md) and [docs/SAFETY.md](docs/SAFETY.md) before you turn them on. It is licensed
> under Apache-2.0: see [LICENSE](LICENSE).

> **Disclaimer.** You should work with your security and legal
> teams to meet your organizational security, regulatory and compliance requirements before you deploy it, and you
> are responsible for testing it in your own environment before relying on it.

Access Key Migration Assistant on AWS ("the assistant" in these documents) discovers every IAM user access key in scope, builds an evidence profile of how each key is
actually used (CloudTrail via Athena), correlates that evidence to likely workloads and owners, recommends
a workload-appropriate move to temporary credentials, and runs **approval-gated** migration or rotation workflows
for supported patterns that can be rolled back until the old key is deleted.

CloudTrail evidence shows how a key was used during the period your trail covers. It can't show that a key is
unused, so the assistant never treats an absence of events as proof.

The dashboard is the system of record. An optional Amazon Bedrock Converse call explains the evidence; ordinary,
tested code does all collection, counting, scoring and validation. **No key is ever labelled "safe to
delete".** Each key gets one of four evidence labels: *Active dependency observed*, *Likely dependency - owner
confirmation needed*, *Low observed activity risk* or *Insufficient telemetry*. In a migration, deleting the old key
needs its own approval. A rotation run deletes the old key only after the new one has been in use for the
observation period without a failed health check or any use of the old key.

```
 Target account(s)                            Access Key Migration Assistant account (delegated security tooling)
 ┌──────────────────────────┐                 ┌───────────────────────────────────────────────────────────┐
 │ AccessKeyMigrationDiscoveryRole    │◄── assume ──────│ Collection workflow (Step Functions, daily + on demand)   │
 │  (read-only, ExternalId) │                 │   Accounts → Inventory → Coverage → Usage → Correlate     │
 │ AccessKeyMigrationRemediationRole  │◄── assume ──┐   │                     │ Athena (partition projection)     │
 │  (opt-in, tag-scoped)    │             │   │                     ▼                                    │
 └──────────────────────────┘             │   │ Org CloudTrail bucket (S3) ─► DynamoDB evidence store    │
 Org multi-Region CloudTrail ─► S3 ───────┼──►│                                     │                    │
                                          │   │ API Gateway + Cognito ◄── React dashboard (CloudFront)   │
                                          │   │        │                                                  │
                                          │   │        ├─► Explainer Lambda ─► Bedrock (answer checked)   │
                                          │   │        ├─► Plan workflow (Access Analyzer policy gen)     │
                                          └───│────────┴─► Migration / Rotation workflows ◄─ approvals   │
                                              │            EventBridge Scheduler · Secrets Manager · SNS  │
                                              └───────────────────────────────────────────────────────────┘
```

## What has been tested

All in a single test account, with real approvals from a second user, on the versions shown:

| Area | Result |
|---|---|
| Lambda migration to the execution role, through to key deletion | Pass, including automatic key reactivation when the function was broken on purpose |
| ECS (Fargate) task role migration | Pass |
| EC2 instance role migration, with and without an existing instance profile | Pass |
| Emergency stop from the dashboard and from Step Functions | Pass |
| Managed rotation of a Lambda key | Pass |
| Scans: 205 keys in one pass, cost cutoff, failed-scan reporting; pacing on S3 throttling | Pass |
| AI explainer with one Bedrock model | Pass. An answer is shown only when every number and evidence reference in it matches the evidence |
| EKS | Guidance only, by design: Access Key Migration Assistant writes a Pod Identity plan but never runs it |

Not tested in this release: AWS Organizations mode with an organization trail, AWS Control Tower trails, KMS-encrypted trails,
and trails larger than about 120 GB per scan. Before you use it in production, see
[Things to verify in a test account before production](#things-to-verify-in-a-test-account-before-production).

## What is in this repository

| Path | What it is |
|---|---|
| `src/` | Python 3.12 Lambda code. `*_model.py` files are pure, unit-tested logic; the rest call AWS. |
| `infra/` | AWS CDK (TypeScript) app: data, pipeline, remediation, web and API stacks + Step Functions ASL. |
| `customer-templates/` | CloudFormation for the roles in your target accounts: read-only discovery, opt-in remediation. |
| `web/` | React + Vite dashboard. Runs against the API, or fully offline in demo mode. |
| `demo/generate_fixtures.py` | Builds the offline dashboard demo data by running the real models on synthetic CloudTrail aggregates. |
| `tests/` | Unit tests (527) for every model, the gates, the workflows' step logic and the templates. |
| `tools/` | `clear_stopped_run.py` (close a stopped run by hand), `make_release.py` (build a release archive) and `run_security_scans.sh` (run the security scanners). |
| `docs/` | Architecture, safety model, threat model, security scan results, demo script and changelog. |

The five phases map to the code: **Discover** (`collectors/`), **Explain usage** (`analysis/`),
**Correlate** (`correlation/`), **Role migration** (`remediation/planner.py`, `steps.py`), **Scheduled rotation**
(`remediation/rotation.py`). Write actions are **off by default** (`enableWrites: false`).

## 1. Try it in 2 minutes (no AWS needed)

```bash
cd web && npm install && npm run demo      # open http://localhost:5173
```
The demo data is produced by running the real Access Key Migration Assistant models on synthetic CloudTrail aggregates
(`python3 demo/generate_fixtures.py` regenerates it). See [docs/DEMO.md](docs/DEMO.md) for the storyline.

## 2. Run the tests

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m pytest
```

## 3. Deploy (single account first)

**Prerequisites:** Node 20+, Python 3.12, AWS CDK v2 (`npm i -g aws-cdk`), credentials for the account that
will host Access Key Migration Assistant, and an existing CloudTrail trail delivering to S3.

**Step 1 - Confirm your trail**
1. Search for **CloudTrail** in the AWS console → click **Trails**.
2. Click your trail → note **Trail ARN**, **S3 bucket**, **Log file prefix**, and whether it is an **organization** trail (note the `o-xxxx` ID).
3. Under **Management events**, confirm **API activity: Read and Write**. (Write-only hides List/Get/Describe use of keys.)
4. Optional: under **Data events**, add S3 / Lambda selectors for workloads you care about (adds cost).

**Step 2 - Configure** `infra/cdk.json` → `context.access-key-migration`
- `cloudTrail.bucketName`, `cloudTrail.prefix`, `cloudTrail.organizationId`, `cloudTrail.trailArn`
- `regions`: every enabled Region you want analysed
- The ExternalId: create it once as a Secrets Manager secret in the Access Key Migration Assistant account and Region, and set
  `externalIdSecretName` to its name. The assistant reads it at run time, so it is not in any function's
  configuration or CloudFormation template:
  `aws secretsmanager create-secret --name access-key-migration/external-id --secret-string "$(openssl rand -hex 24)"`
  The target-account role templates ask for the same value; read it with
  `aws secretsmanager get-secret-value --secret-id access-key-migration/external-id --query SecretString --output text`.
  Passing `externalId` directly still works, but then the value is in every Access Key Migration Assistant function's configuration.
- `bedrockModelId`: a model or inference profile ID you have access to (leave empty to use deterministic summaries).
  With a cross-Region inference profile, Amazon Bedrock may process requests in any of the Regions associated with
  that profile; see [Supported Regions and models for inference profiles](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-support.html).
- Keep `enableWrites: false` for the first deployment.
- Any of these can instead be passed on the command line so secrets stay out of git, for example:
  `npx cdk synth -c externalIdSecretName=access-key-migration/external-id -c bucket=<trail-bucket> -c regions=us-east-1,ap-south-1`
  (also `trailPrefix`, `organizationId`, `trailArn`, `trailKmsKeyArn`, `targetAccounts`, `bedrockModelId`, `adminEmail`).
- Optional, recommended for production: set `webDomainName` and `webCertificateArn` (an ACM certificate in **us-east-1**)
  so CloudFront serves the dashboard on your domain and enforces TLS 1.2. Without them the default `*.cloudfront.net`
  certificate still accepts TLS 1.0. After deploying, point the domain at the `DistributionDomainName` output
  (search for **Route 53** in the AWS console -> click **Hosted zones** -> your zone -> **Create record** -> alias to the CloudFront distribution).
- To run the dashboard locally (`npm run dev`) against a deployed API, deploy a development copy with
  `-c extraCallbackUrls=http://localhost:5173/ -c allowLocalhostCallback=true`. Don't use this setting in production. The default in
  `cdk.json` allows no extra sign-in address, and synth refuses an `http://localhost` address without that setting.
- Do not run `npm audit fix --force` in `infra/`: it downgrades aws-cdk-lib. The remaining minimatch advisory is bundled
  inside aws-cdk-lib and clears with a future aws-cdk-lib release.
- Check the CDK code compiles before deploying: `cd infra && npm install && npm run check && npx cdk synth`.
  `cdk synth` stops with a list of configuration errors if something required is missing.

**Step 3 - Deploy Access Key Migration Assistant**
```bash
make install
make deploy CDK_ARGS="-c bucket=<trail-bucket> -c trailArn=<trail-arn> -c externalIdSecretName=access-key-migration/external-id -c regions=<regions>"
```
`make deploy` builds the dashboard and deploys access-key-migration-data, -pipeline, -remediation, -web and -api. Put every
setting you would otherwise pass with `-c` into `CDK_ARGS`. Keep the same `CDK_ARGS` for later `make diff`, `make deploy`
and `make destroy` runs: `cdk.json` holds placeholders only. Scans fail until Step 5 is done; that is expected.

Then print the exact role ARNs the target-account roles must trust: run `bash tools/akm_role_arns.sh` in the Access Key
Migration Assistant account. It prints two lists, one for the discovery role and one for the remediation role.

**Step 4 - Allow Access Key Migration Assistant to read the trail bucket** (if the bucket is in another account, e.g. Log Archive)
Add a bucket policy statement granting `s3:GetObject`, `s3:ListBucket`, `s3:GetBucketLocation`,
`s3:GetLifecycleConfiguration` to the Access Key Migration Assistant account's `access-key-migration-pipeline-*` roles, and `kms:Decrypt` on the
trail KMS key if one is used (set `cloudTrail.kmsKeyArn`).

**Step 5 - Deploy the read-only discovery role in the target account**
1. Search for **CloudFormation** in the console of the *target* account → click **Create stack → With new resources**.
2. Choose **Upload a template file** → select `customer-templates/discovery-role.yaml` → **Next**.
3. Enter `AccessKeyMigrationAccountId`, the `ExternalId` (the value in the secret), `AccessKeyMigrationRoleArns` (the
   first list from Step 3; required: only these roles can assume the discovery role), and `CloudTrailBucketName`
   (enables Access Analyzer policy generation). If the trail's logs are SSE-KMS encrypted, also enter `TrailKmsKeyArn`.
4. Leave `EnableConfigScan = false` unless you accept that Lambda/CodeBuild/EC2 user-data configuration values are read (in memory only) to locate key IDs. Whatever this setting, the discovery role can read ECS task definitions, including their environment variables (plaintext). Before you deploy this role, check whether any ECS task definitions in scope hold secrets in environment variables: the role can read them, as can anyone with `ecs:DescribeTaskDefinition`. Reference [Secrets Manager secrets](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/secrets-envvar-secrets-manager.html) from the task definition instead.
5. Tick **I acknowledge that AWS CloudFormation might create IAM resources** → **Submit**.
   *For an AWS Organization:* use **CloudFormation → StackSets → Create StackSet** with service-managed permissions and target the OUs in scope.

If a later Access Key Migration Assistant upgrade replaces one of its roles, scans fail with AccessDenied on
`sts:AssumeRole`: run `tools/akm_role_arns.sh` again and update `AccessKeyMigrationRoleArns` in the target-account stacks
(**CloudFormation** -> the stack -> **Update** -> **Use existing template**; for a StackSet, edit its parameters).

**Step 6 - Create users**
1. Search for **Cognito** → click **User pools** → **access-key-migration-users** → **Users → Create user**.
2. Open the user → **Add user to group** → choose `access-key-migration-viewers`, `access-key-migration-operators` and/or `access-key-migration-approvers`.
   The API checks that the approver is a different Cognito user from the requester.

**Step 7 - First scan**
Open the `DashboardUrl` output → sign in → click **Run scan**. The daily schedule (`scanScheduleExpression`)
keeps evidence fresh.

**Step 8 (optional) - Turn on write mode, in a test account**
1. Deploy `customer-templates/remediation-role.yaml` in the target account (CloudFormation console, as in Step 5),
   stack name `access-key-migration-remediation-role`, with the same `AccessKeyMigrationAccountId` and `ExternalId`, and `AccessKeyMigrationRoleArns`
   set to the second list printed by `tools/akm_role_arns.sh`. Leave
   `WorkloadPermissionsBoundaryArn` empty to use the boundary the stack creates (`AccessKeyMigrationWorkloadBoundary`), or give
   your own. For ECS, list the service's task execution role (and its task role, if it already has one) in
   `PassableRoleArns`: Access Key Migration Assistant may pass only roles it creates under `/access-key-migration/` and the roles you list.
   The default boundary also stops a bounded workload role from passing any other role, so list any role the workload
   itself passes too.
2. Tag what the assistant may change: the IAM user and the workload's existing role `access-key-migration:remediation-allowed=true`;
   secrets for rotation `access-key-migration:managed=true`. Tag break-glass users `access-key-migration:protected=true`.
   If the plan adds its policy to the workload's existing role, also set that role's permissions boundary to the
   workload boundary (IAM -> Roles -> the role -> Permissions boundary -> Set boundary -> `AccessKeyMigrationWorkloadBoundary`,
   after checking it allows everything the role needs). The assistant's remediation role cannot attach a policy to a role
   without it. An `access-key-migration:remediation-allowed` tag lets the assistant change what runs on that workload (a new
   ECS task definition, which can use any image; a Lambda function's configuration; an EC2 instance's profile), so
   treat it like permission to deploy code as the workload. Tag one workload at a time and remove the tags once the
   run has finished or been rolled back (the assistant needs them until then to roll back). Limit who can add or
   remove the `access-key-migration:*` tags, because they decide what the assistant may change: see SECURITY.md.
3. Redeploy with writes on: `make deploy CDK_ARGS="<your settings> -c enableWrites=true"`. Leave
   `allowedMigrationPatterns` at its default (`LAMBDA_EXECUTION_ROLE`) until other patterns pass in your own tests.
4. Make sure at least one approver in `access-key-migration-approvers` is a different person from the operators.

**Stop a run:** open the plan -> **Stop run** -> give a reason. Access Key Migration Assistant stops the workflow, marks the plan STOPPED,
cancels its approval cards and lists any change the run already made with the command that undoes it. Details and
the fallbacks are in [docs/SAFETY.md](docs/SAFETY.md#stopping-a-run).

**Turn write mode off again:** redeploy without `-c enableWrites=true`, then delete the `access-key-migration-remediation-role` stack.
If you put the default `AccessKeyMigrationWorkloadBoundary` on any of your own roles (for the existing-role boundary check),
remove or replace that boundary first: IAM does not delete a policy that is still attached, so the stack delete would stop
with `DELETE_FAILED` until you do. Delete any `access-key-migration-plan-*` stacks before the remediation role stack.

**Remove Access Key Migration Assistant:** `make destroy CDK_ARGS="<your settings>"`. The audit table (deletion protection on), the evidence
table, the Athena results bucket, the Cognito user pool, the two KMS keys, the S3 access log buckets and the `access-key-migration-*` log groups are kept on
purpose; delete them by hand if you do not need them. Delete `access-key-migration-plan-*` stacks only for runs you rolled back,
because a completed migration depends on its role and policy.

## Safety model

| Guardrail | How it is enforced |
|---|---|
| No false "safe to delete" | Four evidence labels only; banned phrases are rejected in code (the explainer's answer check) and in tests. |
| Read/write separation | Discovery role is read-only with an explicit Deny on `GetSecretValue`, `ssm:GetParameter*` and `kms:Decrypt` (with the opt-in config scan, decryption only through Lambda, to read function environments); remediation role is a separate opt-in stack, tag-scoped, and trusted only by the assistant's migration and rotation roles listed in `AccessKeyMigrationRoleArns` (required). Every role it creates carries a permissions boundary, and it may pass only `/access-key-migration/` roles and roles you list. |
| Scope you control | Accounts/OUs/Regions in config; resources must be tagged to be changed; `access-key-migration:protected=true` users are denied. Root keys are reported but excluded from automation. |
| No secret values to the model | Evidence packets are built from metadata and counts, not secret values. A pseudonymiser masks key IDs, account IDs and IPv4 addresses; user and role names, user agents and IPv6 addresses are sent as recorded. Strings that look like secrets are redacted, but redaction is pattern based, and caller-chosen text such as user agents is passed as recorded. Rotation writes the new secret to Secrets Manager in the same Lambda invocation and never returns it. |
| Human approval | Migration: Step Functions `waitForTaskToken` before deploy, after the tasks you do yourself (such as a code change), before deactivation and before deletion. Rotation: one approval per run; scheduled runs can skip it only when two approvers opted the rotation policy out (see SECURITY.md). The API checks that the approver is a different Cognito user from the requester. |
| Policies based on observed use | Policies come from IAM Access Analyzer [policy generation](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-generation.html), which uses the activity CloudTrail recorded during the analysis period (fallback: observed actions, flagged for review), then `ValidatePolicy` + `CheckNoNewAccess`. Placeholders/wildcards block execution until reviewed. Review the policy for actions the workload uses less often than the analysis period, such as yearly or disaster-recovery jobs. |
| Rollback and audit | An audit table whose policy stops the assistant's own roles updating or deleting records (a record written again with the same key can still replace one; see SECURITY.md); automatic reactivation during observation if an alarm you name goes into alarm (or is missing or has no data), the health-check function you name reports a problem, a migrated Lambda function reports errors, or the old key is used; workload rollback before deactivation. |
| Evidence coverage and cost | Coverage record per account (trail, Regions, read events, data events, retention, bucket); Athena bytes scanned and estimated cost stored per run; workgroup scan cutoff. |
| Unaccounted callers | `ALL_CALLERS_ACCOUNTED` gate: every observed caller fingerprint must map to a registered consumer before deactivation or rotation. |

More detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/SAFETY.md](docs/SAFETY.md).

## Cost notes
- **Athena**: billed per TB scanned. Partition projection prunes by account/Region/day; all windows are computed from one scan per query type per account. The workgroup enforces `athenaBytesScannedCutoff`.
- **IAM Access Analyzer**: unused-access analyzers are billed per IAM role/user analysed per month; policy generation is not separately charged at the time of writing (verify current pricing).
- **CloudTrail data events** add cost; enable only the selectors you need.
- **Bedrock**: one Converse call per question (plus one retry if the answer check fails).

## Things to verify in a test account before production
1. Whether calls signed with a *deactivated* key appear in CloudTrail for your services. Access Key Migration Assistant treats any such event as "consumer still trying" but relies primarily on health alarms.
2. Access Analyzer policy generation with an organization trail whose bucket is in a Log Archive account (bucket policy for `AccessKeyMigrationPolicyGenerationRole`).
3. `register_task_definition` accepts your task definitions as copied (some newer fields may need trimming).
4. Bedrock model / inference profile availability in your Region.

## Possible future work
This list isn't a commitment.

EKS (Pod Identity / IRSA), external CI via OIDC, IAM Roles Anywhere, SaaS vendor patterns, CMDB / repository
integrations for ownership, CloudTrail Lake as an alternative query engine, AgentCore only if a managed
multi-tool runtime becomes necessary.

## Security scans

Run `bash tools/run_security_scans.sh` to scan the code (Bandit), the Python and Node dependencies (pip-audit,
`npm audit`), the CloudFormation (Checkov) and the shell scripts (ShellCheck), and to check that no real account ID,
key ID or private key is in a shipped file. Results for each release, and the findings that are accepted on purpose,
are in [docs/SECURITY_SCANS.md](docs/SECURITY_SCANS.md).

## Security, contributing and licence
- Security posture, data handling and how to report a problem: [SECURITY.md](SECURITY.md).
- Threat model (STRIDE): [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md). Code of conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Licence: Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).

Access Key Migration Assistant on AWS is not an AWS service and is not covered by AWS Support.

Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
