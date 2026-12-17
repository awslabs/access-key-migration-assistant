# Security

Access Key Migration Assistant on AWS is not an AWS service and is not covered by AWS
Support. This page describes what the assistant can access, what it stores, what you are responsible for, and how to
report a problem.

CloudTrail evidence shows how a key was used during the period your trail covers. It can't show that a key is
unused, so the assistant never treats an absence of events as proof.

## Reporting a security problem

Please **do not** open a public issue or post details in a shared channel.

Report a suspected vulnerability to AWS Security through the
[AWS vulnerability reporting page](https://aws.amazon.com/security/vulnerability-reporting/), which lists the current
reporting channels for AWS open-source projects. Include the Access Key Migration Assistant version (see [VERSION](VERSION)), what you saw
and how to reproduce it. Do not include access keys, secrets, or log extracts that contain credentials.

If you think a credential was exposed, deactivate or rotate it first, then report.

## What Access Key Migration Assistant can access

| Component | Access | Limits |
|---|---|---|
| `AccessKeyMigrationDiscoveryRole` (in each account in scope) | Read-only: IAM users and keys, CloudTrail trail settings, Access Analyzer, workload metadata, CloudWatch metrics | Assumed only with your `ExternalId`, and only by the Access Key Migration Assistant roles listed in `AccessKeyMigrationRoleArns` (required). Explicit deny on `secretsmanager:GetSecretValue`, `ssm:GetParameter*` and `kms:Decrypt`. It can always read ECS task definitions, including their environment variables, which ECS returns in plaintext. Lambda returns a function's environment values only to a caller that may decrypt them, so with `EnableConfigScan=false` (the default) the role gets none. With the optional configuration scan (`EnableConfigScan=true`), decryption is allowed **only through Lambda**, so environment values under the AWS managed key `aws/lambda`, or under a customer managed key whose key policy allows the role, are read in memory to find key IDs. |
| CloudTrail bucket | `s3:GetObject`, `s3:ListBucket`, `s3:GetBucketLocation`, `s3:GetLifecycleConfiguration` for the `access-key-migration-pipeline-*` roles | You grant this in the bucket policy. Logs are queried through Athena and are not copied elsewhere. |
| `AccessKeyMigrationRemediationRole` (opt-in, separate stack) | Changes IAM users, keys, roles, policies and supported workloads | Exists only if you deploy it. Only the Access Key Migration Assistant migration and rotation roles listed in `AccessKeyMigrationRoleArns` (required) can assume it. Used only when the assistant is deployed with `enableWrites=true`, which is checked again in code before any write credential is obtained. Acts only on resources tagged `access-key-migration:remediation-allowed=true` (secrets: `access-key-migration:managed=true`, in the same account), never on users tagged `access-key-migration:protected=true`, and creates roles only under the `/access-key-migration/` path. Root keys are never automated. |
| Amazon Bedrock (optional) | `bedrock:InvokeModel` on the one model or inference profile you configure | Off unless `bedrockModelId` is set. See "Data sent to the model". |

Roles Access Key Migration Assistant creates always carry a permissions boundary (by default `AccessKeyMigrationWorkloadBoundary`, created by the
remediation stack: no IAM, Organizations, account or CloudTrail changes, no KMS key deletion, disabling or key-policy
changes, and no passing of roles other than the assistant's own and `PassableRoleArns`), and the remediation role cannot
change it. It allows `sts:AssumeRole`; if you need a stricter boundary, set `WorkloadPermissionsBoundaryArn`.
The assistant may pass to ECS tasks and EC2 instances only roles it created under `/access-key-migration/` and the role ARNs you list
in `PassableRoleArns`, and only to those services (`iam:PassedToService`); it checks this before a run starts.

Every migration step waits for a person in `access-key-migration-approvers`, and the approver must be a different person from
the one who requested the plan, from anyone who reviewed or changed its policy and from whoever started the run.
Every rotation run waits for an approver too, who must not be the policy's creator, except scheduled runs
of a rotation policy that two approvers allowed to skip it, after its first two approved runs succeeded; a
rolled-back run turns the approval back on. A run skips its approval only if CloudTrail shows the
rotation schedule started it (anything else waits for an approver), and the opt-out lapses `rotationOptOutDays`
(default 90) days after the policy was approved. The API enforces this, not only the dashboard. A scheduled run
skipping its approval, the reset after a rollback and the lapse are covered by unit tests; they haven't been seen in
a live run, which needs a schedule of several days.

This separation protects against operators and approvers. Administrators of the Access Key Migration Assistant
account can change its code, workflows and Cognito groups, so keep that account's administrators to a small, named
group.

Access Key Migration Assistant alerts the approvals topic when a migration or rotation run is started, or a pending approval's
task token is answered, by anyone other than the assistant's own roles. IAM cannot limit `states:SendTaskSuccess` to one
workflow, so an administrator of the Access Key Migration Assistant account who got hold of a token could answer an approval directly;
the alert makes that visible, it does not prevent it. CloudTrail records these calls only with a valid token. In an
account where other workflows also answer task tokens, you will get alerts for those calls too.

It also alerts the approvals topic when:
- the discovery or remediation role is assumed, or an attempt is made, by anyone other than the assistant's own roles;
- the remediation role makes a change while write mode is off;
- one of the assistant's stacks is changed or deleted outside a CDK deployment;
- one of its roles, or the workload boundary, is changed directly rather than through CloudFormation;
- the API function refuses a sign-in that API Gateway would have rejected, which usually means it was invoked directly.

These rules see calls made in the deployment's account and Region only. IAM records its events in us-east-1, so in
another home Region the IAM-change rule sees nothing (`cdk synth` warns about this). In organization mode, calls made
inside member accounts are not seen here; use an organization trail with central detections for those.

CloudWatch alarms notify the same topic on function errors and throttles, API server errors, 100 or more refused API
requests in 5 minutes, a failed scan and a notification the topic could not deliver. A daily canary checks that every
alert rule exists, is enabled, notifies the topic and still matches the calls it should, and alarms if one does not.
The alarms reference about 34 metrics, which CloudWatch bills at about US$3.40 a month at list price.

When a plan adds its policy to an existing workload role, that role must carry the workload boundary; the
remediation role cannot attach an Access Key Migration Assistant policy to a role without it, and cannot rewrite a policy once it is
created.

## What Access Key Migration Assistant stores

All in the account that hosts Access Key Migration Assistant:

- **DynamoDB** tables `access-key-migration-data` (evidence: key metadata, usage counts, callers' IPs and user agents, plans, which keep workload environment variable names but never their values)
  and `access-key-migration-audit` (audit trail; its policy stops the deployment's roles updating or deleting records, as below). Both are encrypted with the customer managed key
  `alias/access-key-migration` (key rotation on) and have point-in-time recovery; the audit table also has deletion protection. The audit table's
  policy denies `UpdateItem`, `DeleteItem`, `BatchWriteItem` and PartiQL updates and deletes to every role of the deployment
  (`role/access-key-migration-*`). `PutItem` cannot be limited the same way, so a record written again with an existing key
  would replace it; point-in-time recovery can restore it. Account administrators are not matched.
- **S3** Athena results bucket: encrypted with the same key, TLS required, public access blocked, results expire. Its
  server access logs, and the dashboard bucket's, go to one log bucket per stack (S3-managed encryption, which S3
  server access logging requires; TLS required; kept 90 days). The dashboard bucket is versioned.
- **CloudWatch Logs** `access-key-migration-*` log groups (three months' retention; one year for the remediation workflows
  and the API access logs), encrypted with a separate customer managed key, `alias/access-key-migration-logs`, that
  CloudWatch Logs may use only for these log groups. The API access logs record each request's Cognito user ID (not
  the email address), source IP, user agent, method, path, status and TLS version. API Gateway writes them with the
  Region's API Gateway CloudWatch role, which the API stack sets; this is an account-level setting shared by every
  REST API in the Region. Secret-shaped strings and fields named like
  secrets are redacted before logging. Logs do contain key IDs, account IDs and IP addresses, as the evidence does.
- **Secrets Manager**: only for managed rotation, in **your** secret. A new secret access key is written to the
  secret in the same Lambda invocation that creates it, and is never returned, logged, stored in workflow state or
  sent to the model.

Access Key Migration Assistant never stores a secret access key, a session token or a secret value it did not create.

## Data sent to the model

Only when `bedrockModelId` is set, in two cases: when someone asks a question on a key page, and when a migration plan
is generated (the model writes the plan's summary). What is sent:

- For a key: its evidence packet, with counts, dates, services, actions, callers' addresses and user agents, workload
  and owner signals, labels and gaps.
- For a plan: the migration pattern, the target workload (its account, Region and ARN), the IAM changes the plan's
  template makes, a summary of its policy (the number of statements and actions, the services, and any wildcards or
  placeholders, not the policy itself), the tasks you need to do yourself, rollback steps, validation plan, gate results, whether a
  code change is needed, and up to five callers the assistant couldn't explain.
- Evidence packets are built from metadata and counts, not secret values. Strings that look like secrets are
  redacted, but redaction is pattern based.
- Access key IDs, 12-digit account IDs and IPv4 addresses are replaced with placeholders (`KEY_1`, `ACCOUNT_1`,
  `IP_1`) before the call. User and role names, user agents and IPv6 addresses are sent as recorded.
- Some evidence, such as user agents, is text chosen by whoever made the call. The model can't take actions, and
  labels, plans and gates are decided by code, not by the model.
- The evidence is sent in a marked block that the model is told to treat as data, not instructions, and an answer
  that contains links, commands or code is rejected.
- An answer is shown only if every number and evidence reference in it checks out against the evidence; otherwise
  the deterministic summary is shown with the reason. The check confirms numbers and evidence references, not the
  explanation's reasoning. On a key page, an answer written by the model is labelled "numbers and references
  checked"; the plan description on a plan page is not labelled. Treat an explanation as a guide to the evidence, and
  review the evidence itself before you approve a step.
- If `bedrockModelId` is a cross-Region inference profile, Amazon Bedrock may process the request in any of the
  Regions associated with that profile. See
  [Supported Regions and models for inference profiles](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-support.html).
- If [model invocation logging](https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html)
  is on in the account and Region, Amazon Bedrock also writes each request and response to the destination you
  configured.
- You choose the model, and its terms apply. For how Amazon Bedrock handles prompts and responses, see
  [Does Amazon Bedrock share input and output data with model providers or use the data to train models?](https://repost.aws/knowledge-center/amazon-bedrock-model-data-use)
  and [Amazon Bedrock security and privacy](https://aws.amazon.com/bedrock/security-privacy-responsible-ai/).

## Dashboard and API

- Sign-in with Amazon Cognito: passwords of at least 12 characters with mixed character classes, and an
  authenticator app (TOTP MFA) for every user; the sign-in page asks each user to set one up. SMS is not used.
  `requireMfa=false` turns this off; use it only for a short-lived lab.
- The API function verifies each request's Cognito ID token itself (signature, issuer, app client, expiry) and
  uses only that token's claims, so invoking the function directly with made-up claims does not work.
- Approvers are compared with requesters by their Cognito user ID, which never changes; a matching email address is
  also refused. A person recorded without a user ID can't approve, so a changed email address can't get round the
  check.
- Access by group: `access-key-migration-viewers` (read), `access-key-migration-operators` (scan, plan, stop), `access-key-migration-approvers`
  (approve steps). The API checks the groups in the user's current ID token, so removing someone from a group takes
  effect only when that token expires, up to an hour later. Cognito can't revoke ID tokens, so global sign-out
  doesn't shorten this ([how Cognito tokens are verified](https://repost.aws/knowledge-center/decode-verify-cognito-json-token)).
- Browsers allow only the dashboard's origin to call the API (CORS). CORS doesn't stop other clients, so
  authentication is by the Cognito token. The API is throttled.
- Without `webDomainName` and `webCertificateArn`, the dashboard uses the default `*.cloudfront.net` certificate,
  which still accepts TLS 1.0. Set both to enforce TLS 1.2.

## Your responsibilities

You deploy and run the assistant in your own accounts, so you're responsible for how it's configured and used. That
includes who administers its account, who can approve changes, which resources you opt in and which keys are
deleted. AWS is responsible for the security of the AWS services it runs on, as described in the
[AWS Shared Responsibility Model](https://aws.amazon.com/compliance/shared-responsibility-model/).

1. **Treat the `ExternalId` as a confused-deputy guard, not a secret.** AWS does not treat it as a secret: anyone who
   can read the target-account roles' trust policies can see it. Keeping it in Secrets Manager (`externalIdSecretName`)
   rather than in `cdk.json`, the command line or git keeps it out of function configuration and templates, so fewer
   people see it. It isn't what stops other roles from assuming the target-account roles: `AccessKeyMigrationRoleArns`
   does that. Both target-account role templates require it (`tools/akm_role_arns.sh` prints the values), so that
   only Access Key Migration Assistant's own roles can assume them. In the Access Key Migration Assistant
   account, consider a service control policy so that nobody outside the CloudFormation deployment can create,
   change or pass an `access-key-migration-*` role, or change an Access Key Migration Assistant function. An example to adapt and test in your own
   organization first (it assumes the default CDK bootstrap qualifier `hnb659fds`; add your break-glass role; SCPs do
   not apply in the organization's management account, so deploy the assistant in a member account):
   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Sid": "ProtectAccessKeyMigrationRoles",
         "Effect": "Deny",
         "Action": ["iam:CreateRole", "iam:DeleteRole", "iam:UpdateRole", "iam:UpdateAssumeRolePolicy",
                    "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:AttachRolePolicy", "iam:DetachRolePolicy",
                    "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
                    "iam:TagRole", "iam:UntagRole", "iam:PassRole"],
         "Resource": "arn:aws:iam::*:role/access-key-migration-*",
         "Condition": {"ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/cdk-hnb659fds-cfn-exec-role-*",
                                                           "arn:aws:iam::*:role/access-key-migration-*"]}}
       },
       {
         "Sid": "ProtectAccessKeyMigrationFunctions",
         "Effect": "Deny",
         "Action": ["lambda:UpdateFunctionCode", "lambda:UpdateFunctionConfiguration", "lambda:PublishVersion",
                    "lambda:CreateAlias", "lambda:UpdateAlias", "lambda:AddPermission"],
         "Resource": "arn:aws:lambda:*:*:function:access-key-migration-*",
         "Condition": {"ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/cdk-hnb659fds-cfn-exec-role-*"}}
       }
     ]
   }
   ```
   `iam:PassRole` is in the list because an Access Key Migration Assistant role passed to someone else's Lambda function would act as the assistant
   even with `AccessKeyMigrationRoleArns` set. The assistant's own roles are exempt from the first statement because the API function
   passes the rotation scheduler role when it creates a schedule.
2. **Keep write mode off** until the read-only results are right, and turn it off again when you are not running
   a migration.
3. **Keep `access-key-migration-approvers` small** and separate from operators. Review every policy before you mark it reviewed:
   no `"*"` resources, no placeholders, only actions the workload needs.
4. **Tag narrowly.** An `access-key-migration:remediation-allowed=true` tag lets the assistant change what runs on that workload: point
   an ECS service at a new task definition (which can use any image), change a Lambda function's configuration, or
   change an EC2 instance's profile. Treat the tag like permission to deploy code as that workload. Tag only the IAM
   user and the workload you are migrating, one workload at a time, and remove the tags once the run has finished or has
   been stopped and rolled back: the assistant needs them until then to roll the workload back and to reactivate the key.
   Removing the tag from an existing role never stops the assistant detaching its own policy.
   Tag with `access-key-migration:managed=true` only secrets that hold nothing but the access key: a rotation run reads and
   rewrites the whole secret.
   Limit who can add or remove the `access-key-migration:*` tags, for example with a service control policy that denies
   tagging those keys except for your security team's role (see
   [Securing resource tags used for authorization](https://aws.amazon.com/blogs/security/securing-resource-tags-used-for-authorization-using-service-control-policy-in-aws-organizations/)).
   Without that, anyone who can tag a workload can opt it in, and anyone who can untag a break-glass user can remove
   its `access-key-migration:protected=true` protection.
   Before you deploy the discovery role, check whether any ECS task definitions in scope hold secrets in environment
   variables: ECS returns them in plaintext, and the role can read them, as can anyone with
   `ecs:DescribeTaskDefinition`. Reference
   [Secrets Manager secrets](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/secrets-envvar-secrets-manager.html)
   from the task definition instead.
5. **Keep local development sign-in addresses out of production.** `extraCallbackUrls` is empty by default, and an
   `http://localhost` address is accepted only with `-c allowLocalhostCallback=true`. Use that only for a development
   copy that runs the dashboard on a laptop.
6. **Keep dependencies current.** Run `npm audit` in `infra/` and `web/` (but not `npm audit fix --force` in
   `infra/`, which downgrades aws-cdk-lib) and update Python packages for the Lambda runtime.
7. **Review IAM changes before every deploy:** `make diff CDK_ARGS="<your settings>"` lists them.

See [docs/SAFETY.md](docs/SAFETY.md) for the gates that stop a run, and how to stop one by hand.

## Known limitations

These are the main risks that remain. Each is described, with its rating, in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) (sections 7 to 9).

- **Administrators of the assistant's account** can change its code, workflows and Cognito groups. The two-person
  rule protects against operators and approvers, not against them (S2, T1). An administrator who reads a task token
  from the data table can answer an approval directly; this is alerted, not prevented (E4).
- **Opt-in tags.** An `access-key-migration:remediation-allowed` tag is equivalent to permission to deploy code as that
  workload (E6).
- **Workload configuration.** The discovery role can always read ECS task definition environment variables, which
  ECS returns in plaintext (I1).
- **Evidence table.** The audit table has deletion protection; the evidence table doesn't, so it can be deleted. Point-in-time
  recovery can restore it (F5).
- **A key turned off while still in use.** The gates, the observation period and automatic reactivation make this
  recoverable, not impossible (D1).
- **Group removal** takes effect when the user's current ID token expires, up to an hour later (F6).
- **Dependencies.** A compromised npm or PyPI package would run with the assistant's permissions; lock files and the
  scans in `tools/run_security_scans.sh` reduce, but don't remove, this risk (E3).
- **Detections** see calls in the deployment's account and Region only (see the alerts above).
- **Dashboard TLS.** Without a custom domain, the default `*.cloudfront.net` certificate still accepts TLS 1.0.
