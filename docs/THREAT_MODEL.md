# Access Key Migration Assistant on AWS - Threat model

Version **0.2.0**. This is the STRIDE threat model for Access Key Migration Assistant on AWS: what it protects, who might attack it, where the
trust boundaries are, the threats and the failures that are not attacks, how each is mitigated, and what risk
remains. It is kept in the repository so it changes with the code; update it in the same change whenever a
component, permission or data flow changes.

Related documents: [SECURITY.md](../SECURITY.md) (what Access Key Migration Assistant can access and store),
[SAFETY.md](SAFETY.md) (the write-path gates and how to stop a run), [ARCHITECTURE.md](ARCHITECTURE.md).

> **Review status:** this threat model is maintained with the code and was reviewed before publication. That review
> raised two Medium findings: roles that already existed were not held to the workload boundary, and some write steps
> could run without a second person's approval. The fixes are in section 7 (T1 and E2 for the first,
> T2 and T5 for the second); open items are in section 9.

## 1. What Access Key Migration Assistant does

Access Key Migration Assistant finds long-lived IAM user access keys, shows from CloudTrail how each key is used, links each key to the
workload that uses it, and recommends moving that workload to an IAM role (preferred) or to a managed key rotation.
It is read-only by default. When you turn write mode on, it can carry out the move, with a human approval at each
step (scheduled rotation runs can skip it under the rules in SECURITY.md). It runs entirely in your own AWS accounts.

## 2. How to read the ratings

Each threat is rated for **likelihood** after the listed mitigations, and for **impact** if it happens anyway.

| Likelihood | Meaning |
|---|---|
| Rare | Needs an AWS service flaw, or you removing an Access Key Migration Assistant control yourself. |
| Low | Needs an insider with administrator rights in the Access Key Migration Assistant or target account, or two people colluding, or several controls failing together. |
| Medium | Needs one control to fail, or a normal user (operator, approver) to make a mistake. |
| High | Reachable by someone outside the organisation, or likely in normal use. |

| Impact | Meaning |
|---|---|
| Low | No change to IAM or workloads in the target accounts; at most limited account metadata disclosed. |
| Medium | A workload outage that Access Key Migration Assistant's own rollback can undo, or disclosure of usage evidence. |
| High | Unauthorised access to data or IAM in the target accounts, a working credential disclosed, or an outage Access Key Migration Assistant cannot undo. |

**Residual risk** comes from the two:

| | Impact Low | Impact Medium | Impact High |
|---|---|---|---|
| **Rare** | Low | Low | Low |
| **Low** | Low | Low | Medium |
| **Medium** | Low | Medium | High |
| **High** | Medium | High | High |

A Medium residual on a High-impact threat means the controls are in place and should be watched; where a further fix
is possible it is listed in section 9.

## 3. System and trust boundaries

```
  Operators / approvers (browser)
        |  TB1: HTTPS, Cognito sign-in + TOTP MFA, ID token verified in the API function
        v
 +---------------------------- Access Key Migration Assistant account (your security tooling account) ----------------------+
 |  CloudFront (dashboard)    API Gateway + Cognito authorizer --> API function (access-key-migration-api)              |
 |                                                                  |  start / stop runs, SendTaskSuccess    |
 |  DynamoDB access-key-migration-data (evidence, plans, approvals + tokens)    v                                       |
 |  DynamoDB access-key-migration-audit (no update/delete)       Step Functions: collection, plan, migration, rotation  |
 |  S3 Athena results  |  KMS key  |  SNS (approval emails)  |  EventBridge Scheduler (rotation)            |
 |                                                   Lambda functions access-key-migration-*                            |
 |         TB5: one Converse call per question (optional) ----------------------> Amazon Bedrock            |
 +-----------------|------------------------------|---------------------------------|---------------------+
                   | TB2: sts:AssumeRole           | TB2: sts:AssumeRole              | TB3: Athena reads
                   | ExternalId + listed role ARNs | ExternalId + listed role ARNs    |
                   v                               v                                  v
   Each account in scope:            Accounts in write mode only:           CloudTrail bucket
   AccessKeyMigrationDiscoveryRole (read)      AccessKeyMigrationRemediationRole (write,        (yours)
   (directly or by StackSets)        tag-scoped, workload boundary)
                                         |  creates access-key-migration-plan-* stacks, updates tagged workloads,
                                         v  deactivates / deletes keys of tagged users
                                     Your workloads (Lambda, ECS, EC2) and IAM users
   TB4: approvers' inboxes receive SNS email (no tokens, no secrets)
```

| Boundary | How it is crossed | What protects it |
|---|---|---|
| TB1 Browser to the Access Key Migration Assistant account | HTTPS to CloudFront and API Gateway | Cognito sign-in with TOTP MFA; the API Gateway authorizer; the API function verifies the ID token itself (signature, issuer, app client, expiry) and checks the caller's groups on every route. |
| TB2 Access Key Migration Assistant account to each account in scope | `sts:AssumeRole` into the discovery role (read) or the remediation role (write) | Trust policy needs the `ExternalId` **and** one of the exact Access Key Migration Assistant role ARNs in `AccessKeyMigrationRoleArns` (a required parameter of both templates); sessions last at most 1 hour. The `ExternalId` is a confused-deputy guard, not a secret (S2). |
| TB3 Access Key Migration Assistant account to the CloudTrail bucket | Athena reads the trail objects | Bucket policy granted by the bucket owner; per-query scan cutoff. |
| TB4 Approvers' inboxes | SNS email | Emails carry no task tokens and no secrets, so they cannot approve anything. |
| TB5 Access Key Migration Assistant account to Amazon Bedrock (optional) | One Converse call per question | Off by default; one model; key IDs, account IDs and IPv4 addresses masked; output checked before display (I3, I4). |

Recommended deployment: a dedicated Access Key Migration Assistant account (for example a delegated security tooling account) with tight
IAM access, because administrators of that account are trusted by every target-account role (S2, T1, T6, E4).

**Where authentication and authorisation happen** (marked so a reviewer can follow a request end to end):

| Point | Where | What is checked |
|---|---|---|
| AZ1 Sign-in | Cognito user pool (TB1) | Password (12 characters), TOTP MFA required, no self sign-up. |
| AZ2 Token check | API function, `akm_common/token_verify.py` | RS256 signature against the pool's keys, issuer, app client, `token_use=id`, expiry, issued-at; the API Gateway authorizer checks it first. |
| AZ3 Group check | API function, every route (`Request.require`) | The route's groups against the `cognito:groups` claim of the verified token (not a live lookup: see F6). |
| AZ4 Approver check | API function, `decide()` and `approve_rotation_policy()` | Approvers group, plus separation of duties by Cognito user ID against everyone who shaped the change (a person recorded without one is refused). |
| AZ5 Cross-account assume | Target-account role trust policies (TB2) | `ExternalId` and the caller's exact role ARN (`AccessKeyMigrationRoleArns`, required). |
| AZ6 Target-account IAM | `AccessKeyMigrationRemediationRole` policy | Tags on users, workloads and secrets; `/access-key-migration/` path; boundary condition on role creation and policy attachment; PassRole by ARN and only to ECS tasks or EC2 (`iam:PassedToService`); secrets only in the account itself. |

## 4. Adversaries

| ID | Adversary | What they can do to start with |
|---|---|---|
| ADV1 | Outside attacker | Reach the dashboard and API endpoints over the internet; may have phished a password. |
| ADV2 | Careless or malicious operator | Sign in as `access-key-migration-operators`: scan, create and review plans, press Execute, create rotation policies. |
| ADV3 | Careless or malicious approver | Sign in as `access-key-migration-approvers`: approve or reject steps. |
| ADV4 | Insider with administrator rights in the Access Key Migration Assistant account | Read and write the assistant's tables, start state machines, create IAM roles there. |
| ADV5 | Whoever uses one of your access keys or controls a workload | Make AWS calls with any user agent and from addresses they choose; those strings land in CloudTrail. |
| ADV6 | Supply-chain attacker | Publish a malicious version of an npm or PyPI dependency. |
| ADV7 | Workload owner in a target account | Tag their own users, roles, workloads and secrets `access-key-migration:remediation-allowed` / `access-key-migration:managed`, which widens what Access Key Migration Assistant may change (E6). |

**What the design cannot defend against.** An administrator of the Access Key Migration Assistant account (ADV4) can change the assistant's
code, read its tables and create roles that match the target-account trust policies; the assistant then limits damage only
through what your own roles in those accounts allow (AZ5, AZ6). An operator and an approver who collude can approve any plan
the gates pass. An administrator of a target account can change or remove the Access Key Migration Assistant roles and tags. The assistant
cannot see calls the CloudTrail trail does not record. A compromised AWS service is out of scope.

## 5. Assets

| Group | Assets | Why they matter |
|---|---|---|
| Your assets | A1 the workloads being migrated and their data; A2 secret values in Secrets Manager, Lambda and ECS environments; A3 new keys created by managed rotation | An outage, or a working credential disclosed. |
| Operational assets | A4 evidence: key IDs, user names, callers' IP addresses and user agents; A5 plans (policy and CloudFormation template) and rotation policies; A6 the audit trail | Confidential account metadata (IPs can identify people); a changed plan bypasses review; a changed audit trail hides what happened. |
| Security assets (Access Key Migration Assistant's own credentials) | A7 the `ExternalId`; A8 the Access Key Migration Assistant Lambda execution roles (they can assume the target-account roles); A9 the Cognito user pool and its groups; A10 the approval task tokens; A11 the KMS key; A12 IAM access through `AccessKeyMigrationRemediationRole` | Whoever controls these can act as the assistant in every target account, or approve a step without a second person. |

## 6. Data flows

| Flow | Data | Protection |
|---|---|---|
| Discovery role to Access Key Migration Assistant | IAM users, key IDs (never secrets), last-used dates, policies, trail settings, workload metadata, secret names and tags (never values) | TLS; temporary credentials. Explicit deny on `secretsmanager:GetSecretValue`, `ssm:GetParameter*` and `kms:Decrypt`. |
| Optional configuration scan | Lambda and CodeBuild environment, EC2 user data | Compared with key IDs in memory; only the location is stored. Off unless `EnableConfigScan=true`. |
| Trail bucket to Athena to Access Key Migration Assistant | Aggregates per key: counts, services, actions, Regions, source IPs, user agents | Results bucket encrypted with the Access Key Migration Assistant KMS key; results expire after 30 days. |
| Access Key Migration Assistant to DynamoDB | Evidence, plans, approvals with task tokens, audit records | Customer managed key; point-in-time recovery; the API never returns task tokens. |
| Remediation role to the target account | `access-key-migration-plan-*` stacks, workload updates, key deactivation and deletion | Only after approval, only while write mode is on, only on tagged resources. |
| Remediation role reads secrets | `secretsmanager:GetSecretValue` on secrets in the same account tagged `access-key-migration:managed=true`, with `kms:Decrypt` through Secrets Manager on any key; `lambda:GetFunctionConfiguration` (environment values) on functions tagged `access-key-migration:remediation-allowed=true` | Tag only secrets that hold nothing but the access key: rotation reads and rewrites the whole secret JSON. |
| Discovery role reads workload configuration | Always: `ecs:DescribeTaskDefinition` and `ecs:DescribeTasks` on `*`, which return container environment variables in plaintext (no KMS involved). `lambda:GetFunctionConfiguration` on `*` is also always allowed, but Lambda returns a function's environment values only if the caller may decrypt them, and the role's `kms:Decrypt` Deny stops that unless `EnableConfigScan=true`. With `EnableConfigScan=true`: Lambda environment values under the AWS managed key `aws/lambda` (under a customer managed key only if its key policy allows the role), CodeBuild environment variables, EC2 user data | Values are compared with key IDs in memory and only the location is stored; but the role can read them, and secrets are often kept there. Tested 1 Dec 2026 in the sandbox with two throwaway functions (one customer managed key with the default key policy, one `aws/lambda`): with `EnableConfigScan=false` the role got neither function's values (Lambda returned a decryption error in their place); with `true` it got the `aws/lambda` function's values only; an administrator got both. |
| Rotation to Secrets Manager | A new key pair, written to your tagged secret | Created and written in one Lambda invocation, then cleared; never logged or stored elsewhere. The run reads the whole secret JSON it manages (section 9). |
| Access Key Migration Assistant to Bedrock (optional) | Evidence packet for one key or plan | Key IDs, account IDs and IPv4 addresses replaced by placeholders; secret-shaped strings redacted. User and role names, user agents and IPv6 addresses are not masked. |

## 7. Threats and mitigations (STRIDE)

Ratings use section 2: L = likelihood, I = impact, R = residual.

| ID | Threat | Adversary | Mitigations | L | I | R |
|---|---|---|---|---|---|---|
| **S1** | Someone signs in as an operator or approver with a stolen password or token, or keeps access after being removed from a group. | ADV1, ADV3 | No self sign-up; 12-character passwords; TOTP MFA required; 1-hour ID and access tokens. Each route checks the groups in the verified token (AZ3), not a live lookup, so a removal takes effect when the user's current token expires, at most an hour later (F6). One stolen account cannot change anything alone: a change needs an operator and a different approver (T2). The token verifier is hand-written on the Python standard library because the Lambda bundle ships no third-party packages; it checks the algorithm, key ID, signature, issuer, `token_use`, audience, expiry and issued-at, with negative tests for `alg=none`, HS256, a missing key ID, another pool or app client, an access token, an expired token and a future issued-at. | Low | Medium | Low |
| **S2** | Someone who can create an `access-key-migration-*` role in the Access Key Migration Assistant account, or pass an existing Access Key Migration Assistant role to their own function, and knows the `ExternalId`, assumes a target-account role. | ADV4 | Both target-account templates pin their trust to the exact Access Key Migration Assistant role ARNs (`AccessKeyMigrationRoleArns`, a required parameter; an empty or missing list is refused, tested 11 December 2026), so a newly created `access-key-migration-*` role cannot assume them; SECURITY.md gives an example SCP that also stops anyone outside the deployment creating, changing or passing `access-key-migration-*` roles. The `ExternalId` can live in Secrets Manager (`externalIdSecretName`), so it is no longer in the functions' configuration or the template; it is still in the target-account trust policies, and AWS does not treat it as a secret, so it guards against confused-deputy calls from other accounts, not against this adversary. Dedicated Access Key Migration Assistant account; remediation role only in accounts in write mode, and tag-scoped. An alert fires when anyone other than the deployment's own roles assumes, or tries to assume, either target-account role (calls made in this account and Region). | Low | High | Medium (Low with the SCP) |
| **S3** | Confused deputy against the IAM Access Analyzer service role used for policy generation. | ADV4 | The role can only read the trail bucket and last-accessed data, and its trust requires `aws:SourceAccount` to be the account itself. `aws:SourceArn` is not used: in a test deployment (11 December 2026) the service refused a trust that named a specific Region. | Low | Low | Low |
| **S4** | Someone allowed to invoke the API function directly calls it with made-up claims. | ADV4 | The function verifies the Cognito ID token itself and uses only its claims; direct calls without a valid token get 401 (tested in the sandbox). | Low | Medium | Low |
| **S5** | A caller sets its user agent or source address so the key is linked to the wrong workload, and the real user is cut off. | ADV5 | Linking weighs several signals (address, user agent, configuration, secret links), not one; a network-interface description counts only on an interface AWS created, and a Lambda interface only when one listed function uses its subnet and security groups; EC2 user data counts only inside a credential assignment; secret links and owner tags are self-declared and never explain a caller on their own; the owner confirms callers; `ALL_CALLERS_ACCOUNTED` blocks while any caller is unexplained; after cut-over the old key must stay quiet; a 7-day observation turns the key back on automatically if it is used. | Low | Medium | Low |
| **T1** | A compromised Access Key Migration Assistant account or code uses the remediation role beyond what was approved. | ADV4 | Write flag checked twice; a role you deploy; tags; `/access-key-migration/` path; one stack per plan; gates and approvals. IAM itself limits which roles can be passed (by ARN), which instances can lose a profile (by tag), and which roles can receive an Access Key Migration Assistant policy (only roles carrying the workload boundary). The default boundary limits privilege escalation, not data access: a tagged role keeps whatever data access it already had. The code gates do not help here: they run in the component this threat assumes is compromised. Each opt-in tag lets the assistant change what runs on that workload (E6), so the scope of impact is the union of every tagged workload's permissions. | Low | High | Medium |
| **T2** | An approval is forged, or someone approves a change they shaped themselves. | ADV2, ADV3 | Task tokens never leave DynamoDB; only the API function sends them, after group and separation-of-duties checks by Cognito user ID (a person recorded without one is refused, so a changed email address cannot get round the check). The approver must differ from the requester, from everyone who reviewed or changed the plan's policy, from whoever started the run and, for rotation, from whoever created the rotation policy (tested in the sandbox). | Low | Medium | Low |
| **T3** | Injection: SQL in Athena queries, values in IAM calls, script in the dashboard. | ADV1, ADV5 | Identifiers validated against strict patterns before use; React escapes all text; no raw-HTML rendering; CloudTrail strings shown as text only. | Low | Medium | Low (open: Content Security Policy) |
| **T4** | A reviewer marks an over-broad policy as reviewed. | ADV2 | `POLICY_VALIDATION`, `NO_NEW_ACCESS` (the new policy may not allow anything the user's current policies do not) and `PASSROLE_COVERED` gates; someone who did not review or change the policy approves the deploy with the CloudFormation preview. | Medium | Low | Low |
| **T5** | One operator turns off the approval before each rotation run, so new keys are made and old ones deleted with no second person. | ADV2 | Fixed: opting out needs two approvers of the rotation policy (neither its creator); it applies only to scheduled runs, and only after the first two approved runs succeed; a rolled-back run turns the approval back on; runs started by hand always wait. Rotation policies cannot be edited, only created again. | Low | Medium | Low |
| **T6** | A plan's CloudFormation template or policy is changed in the data table after approval and before the deploy step reads it. | ADV4 | The API refuses policy changes once a plan is executing; only Access Key Migration Assistant functions write the table; KMS on the table. A SHA-256 of the approved plan content is recorded and carried in the run's input: Execute returns 409, the `CONTENT_UNCHANGED` gate fails at run start, and the deploy step refuses before creating anything if the content differs. A plan stack that already exists is reused only if it carries the plan's tags and template. Whatever the template says, the remediation role limits it: only `access-key-migration-plan-*` stacks, only `/access-key-migration/` roles created with the boundary, only Access Key Migration Assistant policies, attached only to roles that carry the boundary. The default boundary does not limit data access. | Low | High | Medium |
| **T7** | A rotation run is started directly on the state machine and labelled as scheduled, so it skips the approval. | ADV4 | Only for policies two approvers opted out, after two approved runs, and for at most `rotationOptOutDays` (default 90) days after approval; a scheduled run is refused unless it is due; one run per user at a time; every run is audited. The API always labels its runs as manual. The label counts only once CloudTrail shows the rotation schedule's role started the run; anything else waits for an approver and sends a notice, and an alert fires when anyone else starts a rotation run. Within the assistant only the API function may pass the rotation schedule's role (`iam:PassRole` on that role only, with `iam:PassedToService` = `scheduler.amazonaws.com`). An administrator of the account who creates their own schedule with that role would pass the check and raise no alert (open item). `requested_by` in a run's input is not checked for a run started directly on the state machine, so it can name anyone; the alert on `StartExecution` by any other principal is the control. | Low | Medium | Low |
| **R1** | Someone denies having approved or run a step. | ADV2, ADV3 | Audit record per step with the user's email, Cognito user ID and time; the audit table's policy denies changes and deletes to every role of the deployment; API Gateway access logs; CloudTrail; Step Functions history. | Low | Low | Low (open: tamper evidence against an account administrator) |
| **I1** | Secret values or new keys leak. | ADV4 | The discovery role denies `GetSecretValue`, `ssm:GetParameter*` and `kms:Decrypt`, but it can always read ECS task definition environment variables, and Lambda environment values when `EnableConfigScan=true` (section 6). The remediation role can read tagged secrets in its own account in full, and only opted-in Lambda functions' configuration. Rotation keys never leave one invocation; logs redact secret-shaped strings. Tag only secrets that hold nothing but the access key. | Low | High | Medium |
| **I2** | Evidence is read by the wrong people. | ADV1, ADV2 | Viewers group required; data stays in your account; KMS on tables and results; log groups on a separate KMS key that CloudWatch Logs may use only for this deployment's log groups. | Low | Medium | Low |
| **I3** | Evidence is sent to a model. | ADV4 | Off by default; one model; identifiers masked; answers checked against the evidence. User and role names, user agents and IPv6 addresses are not masked. | Low | Low | Low |
| **I4** | Text in CloudTrail (a user agent is chosen by whoever makes the call) tries to steer the explainer's answer. | ADV5 | The model has one tool, `submit_answer`, and cannot change anything; numbers, evidence paths and banned phrases are checked, with one retry and then a fixed fallback; labels, plans and gates are decided by code, never by the model. Evidence goes to the model in a marked data block that the evidence cannot close and that the model is told never to follow; answers containing links, commands or code are rejected; the key page labels a checked answer "numbers and references checked" and says the text is generated (the plan page's description has no label: open item). | Medium | Low | Low |
| **I5** | The API answers cross-origin requests from any site. | ADV1 | Fixed: with no dashboard origin configured, no `Access-Control-Allow-Origin` header is sent (it used to be `*`). Tokens are sent as a header, not cookies. | Low | Low | Low |
| **D1** | A key is turned off while a workload still needs it. | ADV5, failures | `ALL_CALLERS_ACCOUNTED` gate; old-key-quiet check after cut-over; 7-day observation; automatic reactivation on a failed health check; in a migration, deleting the old key needs its own approval; in a rotation, the old key is deleted only after the observation period passes without a failed health check or any use of it. | Medium | Medium | Medium |
| **D2** | Runaway scan cost or API flooding. | ADV1, ADV2 | Per-query scan cutoff (100 GiB default); one scan at a time; paced queries; API throttling (20 requests a second, bursts of 40). Alarms notify the approvals topic on API server errors, on 100 or more refused requests in 5 minutes, on Lambda throttles or errors, and on a failed scan. | Low | Low | Low |
| **D3** | A caller behind a NAT gateway is linked to the wrong workload, so the all-callers gate passes too early. | ADV5 | A NAT caller is linked only on a strong signal; otherwise it stays unexplained and the owner must confirm. Observation and reactivation still apply. | Low | Medium | Low |
| **E1** | The discovery role is used to read secrets. | ADV4 | Explicit denies that later Allows cannot override. | Rare | High | Low |
| **E2** | A role Access Key Migration Assistant creates, or an existing role it adds a policy to, is more powerful than intended. | ADV2, ADV4 | Every role the assistant creates carries the workload boundary, and so must every existing role it adds a policy to (IAM refuses the attach otherwise; gate `EXISTING_ROLE_BOUNDED`; tested in the sandbox); an approved policy cannot be rewritten (no `iam:CreatePolicyVersion`); `NO_NEW_ACCESS`, policy review, approval. The default boundary limits privilege escalation, not data reach: it denies IAM, Organizations and account changes, CloudTrail changes, KMS key deletion, disabling and key-policy changes, and passing any role other than the assistant's own and `PassableRoleArns`. It allows `sts:AssumeRole`, because a migrated workload may need roles the key could assume; `NO_NEW_ACCESS` keeps the role within the key's own access (accepted). | Low | Medium | Low |
| **E3** | A compromised npm or PyPI dependency. | ADV6 | Lock files; nothing bundled; `boto3` from the Lambda runtime; dependency scans in `tools/run_security_scans.sh`. | Low | High | Medium |
| **E4** | Someone in the Access Key Migration Assistant account reads a task token from the data table and approves a step with `states:SendTaskSuccess`, skipping the second person. | ADV4 | AWS does not support resource scoping for `SendTaskSuccess`, so the API function's permission is `*`; tokens are stored only in the KMS-encrypted table, never returned by the API or sent in emails, and only work from the same account. An alert goes to the approvals topic when anyone other than the API function answers a task token. CloudTrail records only calls with a valid token; a made-up token cannot answer an approval. | Low | High | Medium (detected, not prevented) |
| **E5** | With StackSets, the discovery role is in every member account with the same trust, so control of the Access Key Migration Assistant account or of the StackSet reaches all of them. | ADV4 | The discovery role is read-only with explicit denies on secrets; the remediation role is deployed per account, only in accounts being migrated. | Low | Medium | Low |
| **E6** | An opt-in tag is code-execution-equivalent: on a tagged ECS service Access Key Migration Assistant can point it at a new task definition (`ecs:RegisterTaskDefinition` is on `*`, so any image), and on a tagged Lambda function or EC2 instance it can change the configuration or the instance profile. | ADV4, ADV7 | Opt-in tag per workload; roles passed are only `/access-key-migration/` roles and the listed `PassableRoleArns`, and only to ECS tasks or EC2 instances (`iam:PassedToService`); the plan shows the change; deploy needs an approval. Tag one workload at a time and remove the tag once the run has finished or been rolled back (SECURITY.md, README). Removing the tag from an existing role does not block clean-up: detaching an Access Key Migration Assistant policy needs no tag. | Low | High | Medium (accepted; documented) |

### Why the High-impact and Medium ratings are what they are

- **S2, T1, T6, E4 (Medium):** each needs an administrator of the Access Key Migration Assistant account (Low likelihood), and each would
  reach IAM or workloads in target accounts (High impact). IAM conditions in the target-account roles limit, but do not
  remove, what such an administrator could do.
- **I1 (Medium):** the roles can read values that are often secrets (tagged secrets, workload environment
  variables), so disclosure would be High impact; it needs control of an Access Key Migration Assistant role, so Low likelihood.
- **E2 (Low):** IAM enforces the boundary on every role that can receive an Access Key Migration Assistant policy, and an
  approved policy cannot be rewritten; what remains is a policy that a person reviewed and approved being wider than
  needed, which `NO_NEW_ACCESS` keeps within the user's existing access (Medium impact, Low likelihood).
- **E3 (Medium):** a malicious dependency would run with the assistant's permissions (High impact); lock files and scans
  make it unlikely but cannot rule it out (Low likelihood).
- **D1 (Medium):** turning off a key that is still in use is the most likely real-world mistake (Medium likelihood);
  reactivation and the observation window keep it recoverable (Medium impact).

## 8. Failures that are not attacks


| ID | Failure | What Access Key Migration Assistant does | R |
|---|---|---|---|
| **F1** | CloudTrail is incomplete or late (no data events, a gap, or LookupEvents delay). | Trail coverage check before any recommendation; `TELEMETRY_SUFFICIENT` gate; validation waits about 15 minutes for delivery; "no observed use" is never presented as proof; a trail without log file validation is the coverage gap `LOG_FILE_VALIDATION_DISABLED`, and no key is put forward for retirement on CloudTrail evidence alone. | Medium |
| **F2** | Health alarms are missing or misnamed. | `HEALTH_SIGNALS` gate checks at run start that each named alarm exists in the account; a missing alarm blocks the run. An alarm that exists but watches the wrong metric is not detected. | Low |
| **F3** | An AWS call fails part-way through a run. | Each step catches errors; the run rolls back the workload change; the old key is never deleted on failure. | Low |
| **F4** | No approver acts. | Approvals time out after 14 days: before deploy, nothing changes; after deploy, the workload is rolled back; at the delete step, the key stays inactive. | Low |
| **F5** | Someone, or an automatic clean-up tool in the account, deletes Access Key Migration Assistant's own resources. Seen in testing (26 November 2026): the evidence table was deleted. | The audit table has deletion protection (it survived); point-in-time recovery lets the evidence table be restored from the backup DynamoDB keeps at deletion. | Medium (open: protect the evidence table) |
| **F6** | Someone is removed from an Access Key Migration Assistant group but keeps access. | Their current token works until it expires (at most 1 hour). | Low (open item) |
| **F7** | A run is stopped in the middle of a step. | Stop run closes the plan, cancels its approval cards and lists each change already made with the command that undoes it. | Low |
| **F8** | A gate has a bug and passes a bad policy. | The gates are unit-tested with passing and failing cases; the policy is also checked by IAM Access Analyzer (`ValidatePolicy`, `CheckNoNewAccess`); a person reviews it with the CloudFormation preview; IAM still limits what can be created (T1, E2). A bug in one gate is not caught if the person approves without reading. | Medium |
| **F9** | A plan changes after its steps were approved. | The API accepts a policy change only while the plan is READY_FOR_REVIEW or BLOCKED; once Execute claims it, changes are refused, and a revised plan returns to review and needs new approvals. A change written straight to the table is T6. | Low |
| **F10** | Step Functions, Lambda or EventBridge Scheduler is unavailable in the middle of a run. | Run state is kept by Step Functions; every Lambda step retries throttling and service errors (4 attempts with backoff); most steps then go to a rollback or a recorded failure. A missed scheduled rotation is simply not run, and the next one is due by its interval. A run that cannot continue stops where it is, with the key still active or still recoverable (it is never deleted on failure). | Low |
| **F11** | You delete the `access-key-migration-remediation-role` stack while one of your own roles still carries the default boundary (`AccessKeyMigrationWorkloadBoundary`, needed by the `EXISTING_ROLE_BOUNDED` gate). Seen in testing (2 December 2026). | IAM refuses to delete a policy that is still attached, so the stack delete stops at `DefaultWorkloadBoundary` with `DELETE_FAILED`; the role and the rest of the stack are not left half-changed, and the delete can be retried. The removal steps in the README say to remove or replace those boundaries first. | Low |

## 9. Open items

Possible future work. This list isn't a commitment. None has caused a problem in testing, except F5.

| Item | Risk | Status or possible fix |
|---|---|---|
| No Content Security Policy; sign-in tokens kept in browser storage (T3) | Low | Strict CSP through the CloudFront response headers policy. |
| Policy-generation service role trusts `access-analyzer.amazonaws.com` without a source condition (S3) | Low | Done: the trust requires `aws:SourceAccount`. `aws:SourceArn` is not added: a trust naming a specific Region was refused by the service in a test deployment (11 December 2026). |
| The audit table's policy stops the deployment's roles updating or deleting records, but a `PutItem` with an existing record's key would replace it (IAM cannot require a condition on `PutItem`), and an account administrator can still change or delete records (R1) | Low | Accepted for now: point-in-time recovery and the Step Functions and CloudTrail histories are separate records. Possible fix: stream audit records to an S3 bucket with Object Lock, or chain record hashes. |
| `lambda:InvokeFunction` on `function:access-key-migration-health-*` in any account | Low | Done: the permission names only the accounts in scope (`targetAccounts`, otherwise the deployment's own account, never an excluded one) and the configured Regions (`aws:RequestedRegion`), and the workflow checks before every invoke that the function is in the plan's own account and Region and named for the deployment. |
| Default `*.cloudfront.net` certificate still accepts TLS 1.0 | Low | Treat a custom domain with TLS 1.2 as required outside testing; warn when it is not set. |
| The deploy step does not check that the template is the one approved (T6) | Medium | Done: a hash of the approved plan content is checked at Execute, at run start and in the deploy step (T6). |
| A rotation run's "scheduled" label comes from its input (T7) | Low | Done: the run looks up its own `StartExecution` call in CloudTrail and skips the approval only if the rotation schedule's role made it. Tested in a deployment on 1 Dec 2026: a run the schedule started and a run started by hand were told apart, and the second kept its approval. |
| An administrator can create their own schedule with the rotation schedule's role (T7; security review, 2 Dec 2026) | Low | Limit the role's trust with `aws:SourceArn` to the assistant's schedule group, as the EventBridge Scheduler guidance recommends (to be tested: schedule-group ARNs in the trust policy). The schedule name cannot be matched instead: checked in a deployment on 2 Dec 2026, the `StartExecution` record of a scheduled run names only the role, a random session name and the user agent `AmazonEventBridgeScheduler`, and the execution name is a random ID. A schedule an administrator creates in that same group would still pass; the SCP in SECURITY.md is the control for that. |
| `requested_by` in the input of a run started directly is not checked (T7; security review, 2 Dec 2026) | Low | Detected by the `StartExecution` alert. Possible fix: for a run not started by the API, record the CloudTrail principal as the requester instead of the input value. |
| Detections see only this account and Region: IAM records its events in us-east-1, so in another home Region the IAM-change rule sees nothing (`cdk synth` warns), and in organization mode calls made inside member accounts are not seen | Low | Document it; for organization mode, point to an organization trail with central detections (for example Amazon GuardDuty or AWS Security Hub). |
| Evidence text is not marked as untrusted in the explainer prompt (I4) | Low | Done: evidence is passed as a marked data block, and answers with links, commands or code are rejected (I4). |
| The plan page shows the model's plan description without the "numbers and references checked" label the key page uses (I4) | Low | Possible fix: show the same label on the plan page. |
| CloudTrail digest files are not verified (F1) | Low | Accepted: log file validation is checked (F1), deactivating a key needs an approval and can be undone, and IAM's last-used date is cross-checked. |
| The pipeline functions share one data table without per-item scoping (T6) | Low | Accepted: the explainer is read-only, and the approved-content hash (T6) stops a changed plan being deployed. |
| No detection of `SendTaskSuccess` by any principal other than the API function (E4) | Medium | Done: EventBridge rules on CloudTrail alert the approvals topic when a task token is answered, or a run is started, by anyone other than Access Key Migration Assistant's own roles. Tested in a deployment on 1 Dec 2026 (one alert per call, none for the scheduled run). Calls with an invalid token are not recorded by CloudTrail and raise no alert. |
| The `ExternalId` is not a secret (S2; review finding 3) | Medium | Done: `AccessKeyMigrationRoleArns` pins both target-account trust policies to the exact Access Key Migration Assistant role ARNs (`tools/akm_role_arns.sh` prints them); an example SCP in SECURITY.md; `externalIdSecretName` keeps the value in Secrets Manager. `AccessKeyMigrationRoleArns` is required in both templates (the old prefix rule is removed; an empty or missing list is refused, tested 11 December 2026), and `externalIdSecretName` is recommended. Pinning tested live on a throwaway discovery role (listed role allowed; another `access-key-migration-*` role and a wrong `ExternalId` denied), then in a deployment on 1 Dec 2026 (with the ARNs from `tools/akm_role_arns.sh`, another `access-key-migration-*` role holding the right `ExternalId` was refused and a scan succeeded). Reading the value from Secrets Manager tested in the same deployment: no function or template held the value, a scan succeeded, and with a missing secret the scan stopped before assuming any role. |
| Secret reads are wider than the documents said (I1; review finding 4) | Medium | Listed in section 6 (done). Customer managed key test with `EnableConfigScan=false` done 1 Dec 2026: no Lambda environment values returned (result in section 6). SECURITY.md now says what the discovery role can read and to tag only secrets that hold nothing but the access key (done). Remaining: ECS task definition environment values stay readable, because Access Key Migration Assistant needs `ecs:DescribeTaskDefinition` to find a workload's key and secret references; documented, not removed. |
| Opt-in tags are code-execution-equivalent (E6; review finding 5) | Medium | Said next to the tag in README and SECURITY.md, with the advice to tag one workload at a time and remove the tag afterwards (done). Still to consider: limiting `ecs:RegisterTaskDefinition` further. |
| Group removal takes effect only when the token expires (F6; review finding 6) | Low | Documented in SECURITY.md. Global sign-out doesn't help, because Cognito can't revoke ID tokens. Possible fix: check group membership live on the approve and execute routes, or shorten the ID token lifetime. |
| The evidence table can be deleted (F5) | Medium | Deletion protection on the evidence table in the template, like the audit table; a setting that adds your own exemption tags to every resource. |

## 10. Assumptions and out of scope

- Your CloudTrail trail is complete and its bucket is protected; Access Key Migration Assistant cannot see what the trail does
  not record, and absence of events is not proof that a key is unused.
- People in `access-key-migration-approvers` review what they approve. The approvers group is small and separate from operators.
- Administrators of the Access Key Migration Assistant account are trusted; the assistant limits what they can do in target accounts (T1, T6,
  E4) but cannot stop them changing the assistant itself.
- Your workloads, their code and their own IAM are out of scope, as are third-party npm and PyPI packages
  beyond the dependency scans.
- AWS service availability is assumed; a failed AWS call stops a run safely rather than guessing.
