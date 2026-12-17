# Access Key Migration Assistant on AWS - Architecture

## Stacks (infra/)
| Stack | Contents |
|---|---|
| `access-key-migration-data` | KMS key, DynamoDB evidence table (+GSI1), audit table (the deployment's roles can't update or delete records; PITR, deletion protection), Athena workgroup (scan cutoff), Glue database, results bucket. |
| `access-key-migration-pipeline` | Accounts, Inventory, Coverage, Usage, Correlate Lambdas; collection state machine; daily EventBridge schedule; Explainer Lambda. |
| `access-key-migration-remediation` | Planner, Steps, Rotation, Approvals Lambdas; plan / migration / rotation state machines; SNS approvals topic; rotation schedule group + scheduler role. |
| `access-key-migration-web` | Private S3 bucket + CloudFront (OAC, security headers). |
| `access-key-migration-api` | Cognito user pool (3 groups), REST API (Cognito authorizer), API Lambda, dashboard deployment + runtime `config.json`. |

## Phase 1 - Discover (`src/collectors/`)
`inventory.py` assumes `AccessKeyMigrationDiscoveryRole` and collects: users, keys (`ListAccessKeys`), `GetAccessKeyLastUsed`,
credential report (slot matched by creation time), policies/groups/boundary, tags, quarantine-policy flag, and
IAM Access Analyzer `UnusedIAMUserAccessKey` findings (account analyzer or organization analyzer filtered by
`resourceOwnerAccount`). Root keys come from the credential report and are flagged `is_root`.
Keys that disappear are marked `present=false`.
Each scan rewrites the profile but keeps the last analysis (`label`, completeness, workload, owner, `analysed_at`)
until this scan's correlation step replaces it, so a scan that fails later does not blank the evidence.

`coverage.py` records trails (`DescribeTrails(includeShadowTrails)`), status, management mode
(ALL / WRITE_ONLY / READ_ONLY), data-event types, delivery errors, the oldest log day in the queried bucket,
lifecycle expiration, and gaps with severities. CRITICAL gaps make an account `sufficient=false`.

## Phase 2 - Explain usage (`src/analysis/`)
Athena table `cloudtrail_logs` with partition projection on `account` (enum), `region` (enum), `timestamp`
(date). Per account, five queries scan the largest window once. Each holds every key of the account (key IDs are
validated and inlined, up to 5,000 per query; the account and partition date are parameters), so an account costs
five trail scans whatever its key count. The queries run
paced under the Lambda's time budget (`athena.run_paced`): at most `MAX_CONCURRENT` (2) at once, starts
`STAGGER_S` (5 s) apart. Each query re-reads the whole trail, and five at once made S3 throttle Athena
(HIVE_S3_THROTTLING). A query that is throttled (or whose start is throttled) is started again after 20, 45 and 90 s
with one query fewer allowed to run; the others keep running. After three retries the step fails as `Throttled`,
with a plain reason on the dashboard. Any other failure stops the running queries:

| Query | Output |
|---|---|
| `daily_activity` | events and errors per key per day (timeline, active days) |
| `service_breakdown` | eventsource / eventName / awsRegion with `c_30`, `c_90`, `c_180` conditional counts |
| `caller_fingerprints` | sourceIPAddress + userAgent + vpcEndpointId per window |
| `hour_of_week` | day-of-week x hour histogram |
| `sts_sessions` | AssumeRole / GetSessionToken / GetFederationToken with `responseElements.credentials.accessKeyId` |

`session_downstream` then follows issued `ASIA...` session keys into the role's account (in-scope accounts only).
A chain is `PROVEN_BY_SESSION_KEY` only when the session key ID appears in later events; role ARN alone never
attributes activity. `periodicity()` flags weekday, monthly, month-boundary, weekly and sporadic patterns and adds
advice when infrequent use is detected.

Every usage run, including one that fails or runs out of time, writes `ACCOUNT#<id>` / `RUN#<time>` with its status,
error and bytes scanned. When fewer than 60 seconds of the Lambda are left, the running queries are stopped and the
step fails with `BudgetExceeded` instead of being killed by the runtime.

### Scan result
The collection state machine records each account's failing step (`InventoryFailed` ... `CorrelateFailed`), then
`RecordScan` (the Accounts Lambda in `finish` mode, `collectors/scan_model.py`) writes `SCAN` / `RUN#<run_id>` and
`SCAN` / `LATEST`: status `OK`, `PARTIAL` (some accounts failed) or `FAILED` (all failed), a plain reason per
account (time limit, Athena cost cutoff, access denied, other) and the number of keys not re-analysed. The execution
ends in a Fail state unless the status is `OK`. `GET /scan` returns this `result`; the Inventory page shows a banner
and the date of the evidence each stale key still shows, and the key page shows the same note.

## Phase 3 - Correlate (`src/correlation/`)
Signals and weights (`workload_model.py`):

| Signal | Weight | Source |
|---|---|---|
| `CONFIG_REFERENCE` - key ID found in Lambda env, ECS task definition, CodeBuild env, EC2 user data | 0.6 | `scanners.py` (opt-in) |
| `USER_AGENT` - SDK `exec-env/AWS_Lambda_*`, `AWS_ECS_FARGATE`, `AWS_ECS_EC2`, CloudShell, Terraform | 0.3 × share | CloudTrail userAgent |
| `NETWORK_SOURCE` - source IP is an ENI / ECS task / EC2 public IP in the account. A Lambda interface counts only when the function list (configuration scan) shows a single function using its subnet and security groups: Lambda shares one interface between such functions, and its description names only one of them | 0.3 private, 0.25 public | `DescribeNetworkInterfaces`, `DescribeTasks`, `ListFunctions` (Lambda) |
| `NETWORK_SOURCE` - NAT gateway EIP (VPC-level only) | 0.15 | `DescribeNatGateways` |
| `NAT_EGRESS` - NAT gateway EIP, and the only workload of the user agent's type (or the one linked by a secret) without a public address in that VPC | 0.25 × share (0.1 and not counted as explaining the caller without such a signal) | ENIs, `DescribeTasks` |
| `SECRET_REFERENCE` - ECS task definition sets `AWS_ACCESS_KEY_ID` from a secret tagged or named for the IAM user | 0.45 tag, 0.3 name | `DescribeTaskDefinition`, `DescribeSecret` |
| `PUBLIC_SOURCE_IP` - public IP not owned by the account, no exec-env | 0.25 → `EXTERNAL` | |
| `TAG_MATCH` - workload tag equals IAM user application tag | 0.15 | tags |
| `OWNER_CONFIRMED` | 1.0 | dashboard confirmation |

Confidence: HIGH ≥ 0.8, MEDIUM ≥ 0.45, else LOW. Owner confidence is HIGH only when confirmed by a person.
Callers not explained by a concrete workload are listed and set `multiple_consumers_suspected`. A caller whose address is a NAT
gateway is listed with the gateway, its VPC and the workloads without a public address in that VPC.

## Evidence labels (`analysis/evidence_model.py`)
| Condition (in order) | Label |
|---|---|
| CloudTrail events in the 30-day window, or IAM last-used ≤ 30 days | Active dependency observed |
| Any use in the max window, a configuration reference, or a proven STS chain | Likely dependency - owner confirmation needed |
| Coverage insufficient (CRITICAL gap or < 30 days of logs) and IAM does not report "never used" | Insufficient telemetry |
| Otherwise | Low observed activity risk (+ "not proof" caveat) |

Evidence completeness (0-100) is reported separately and explains which telemetry is missing.
Recommended path: quarantine → incident response; root → root key review; low activity → retirement candidate
after review; supported workload with ≥ MEDIUM confidence → role migration; external/Terraform → managed rotation
(+ federation plan); otherwise investigate.

## AI explainer (`src/explainer/`)
One Lambda, one `bedrock-runtime:Converse` call with a forced `submit_answer` tool (structured output:
answer, observed, inferred, unknowns, each with evidence paths). Before showing anything, code checks that
every number exists in the evidence, every evidence path resolves, no banned phrase is used, and every claim has
a reference. One corrective retry, then a deterministic summary. Identifiers are pseudonymised before the call.

The model's tool output is first put into that shape (`grounding.normalize_answer`: answers or lists
sent as JSON text are read; anything else is rejected with a reason), and `grounding.check` never raises, so a
malformed answer means a retry and then the deterministic summary, never a failed request. The fallback carries
`fallback_reason` (model off, model unreachable, or answer failed the checks), shown under the summary. Earlier turns
are sent only when both question and answer are non-empty (Bedrock rejects empty text blocks). The API returns 502
when the Lambda fails or returns no answer, instead of passing the error on as a 200.

The explainer may invoke only the configured model (`infra/lib/bedrock.ts`): a model ID gives that model in the
stack Region; a cross-Region inference profile ID (`us.`, `eu.`, `apac.`, `global.`, ...) gives the profile plus
the underlying model in any Region; an application inference profile ARN also needs `bedrockFoundationModelId`.

With a cross-Region inference profile, Amazon Bedrock may process the request in any of the Regions associated with
that profile, not only the stack Region. See [Supported Regions and models for inference profiles](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-support.html).

## Phase 4 - Role migration (`src/remediation/`)
Plan workflow (read-only): Access Analyzer `StartPolicyGeneration` (≤ 90 days of CloudTrail) → `ValidatePolicy`
→ `CheckNoNewAccess` against the user's current policies → workload inspection → CloudFormation template.
Observed actions that Access Analyzer does not report, and the whole fallback draft when generation produces nothing,
take their resources and conditions from the user's own policies (`policy_tools.scope_to_existing_access`):

| Pattern | Change |
|---|---|
| `ECS_TASK_ROLE` | New task role (trust `ecs-tasks.amazonaws.com`, `aws:SourceAccount`, `aws:SourceArn`) or policy on the existing task role; new task definition revision with `taskRoleArn` and standard `AWS_*` credential variables removed (they take precedence over container credentials). Custom-named variables require an application change. |
| `LAMBDA_EXECUTION_ROLE` | Managed policy on the existing execution role; application change to stop passing explicit credentials. |
| `EC2_INSTANCE_PROFILE` | New role + instance profile and association, or policy on the existing profile role; host task to remove static credentials. |

Migration workflow:
`Preflight gates → ✋ deploy → CloudFormation → update workload → wait rollout → [✋ customer tasks] → mark cut-over
→ wait (grace + LookupEvents delay) → validate (alarms, old key quiet via LookupEvents + IAM last-used)
→ ✋ deactivate (reversible) → observe (periodic health; auto-reactivate on failure) → ✋ delete → finalize`.

## Phase 5 - Managed rotation
Policy (secret ARN, consumers, interval) needs an approver before an EventBridge Scheduler `rate(N days)` schedule
is created (two approvers if the policy skips the approval before each run; that skip applies only to scheduled
runs after two approved runs succeeded, and a rollback resets it - `gates.rotation_run_needs_approval`).
Each run: gates (single active key, free slot, secret tagged and not self-rotating, consumers
automatable, all callers accounted, telemetry) → create key + write secret in one invocation → refresh consumers
(ECS force new deployment / Lambda configuration bump) → validate new key observed and old key quiet → deactivate
→ observe → delete. Any failure before deletion reverts the secret to the previous version, refreshes consumers,
reactivates the old key if needed and deactivates the new key. Old keys are never deleted on failure.

## Data model (DynamoDB single table)
| PK | SK | Content |
|---|---|---|
| `KEY#<id>` | `PROFILE` | inventory + summary label (GSI1 `INVENTORY`) |
| `KEY#<id>` | `USAGE` / `STS` / `CORRELATION` / `RECOMMENDATION` | evidence |
| `KEY#<id>` | `OWNER` / `CONSUMER#<cid>` | human confirmations, consumer registry |
| `ACCOUNT#<id>` | `COVERAGE` / `WORKLOADS` / `RUN#<ts>` | coverage, workload inventory, query cost |
| `PLAN#<id>` | `META` / `GENERATED` | plan (GSI1 `PLANS`) and generated policies |
| `APPROVAL#<id>` | `META` | approval + task token (never returned by the API) |
| `ROTATION#<acct>#<user>` | `POLICY` | rotation policy and last run |
| `SCOPE` | `ACCOUNTS` | in-scope accounts (Athena projection, STS scoping) |

Audit table: `AUDIT#<subject>` / `<ts>#<rand>`, written with `attribute_not_exists` and PutItem-only IAM.

## API (Cognito groups in brackets)
| Method | Path | |
|---|---|---|
| GET | `/config`, `/keys`, `/keys/{id}`, `/coverage`, `/plans`, `/plans/{id}`, `/approvals`, `/audit/{subject}` | viewers+ |
| POST | `/keys/{id}/ask` | viewers+ |
| POST | `/scan`, `/keys/{id}/owner`, `/keys/{id}/consumers`, `/plans`, `/plans/{id}/execute`, `/rotation-policies`, `/rotation-policies/{a}/{u}/run` | operators |
| PUT | `/plans/{id}/policy` | operators |
| DELETE | `/keys/{id}/consumers/{cid}`, `/rotation-policies/{a}/{u}` | operators |
| POST | `/approvals/{id}`, `/rotation-policies/{a}/{u}/approve` | approvers (≠ requester) |
