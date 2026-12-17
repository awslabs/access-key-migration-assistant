# Access Key Migration Assistant on AWS - Safety model

## What can change resources in your accounts
Only `remediation/steps.py` and `remediation/rotation.py`, and only when **all** of these hold:
1. The deployment was synthesised with `enableWrites=true` (`AKM_ENABLE_WRITES`), checked again in code by
   `remediation_session()` before any write credential is obtained.
2. You deployed `AccessKeyMigrationRemediationRole` in that account (opt-in) with the shared ExternalId.
3. The target IAM user / workload carries `access-key-migration:remediation-allowed=true` (secrets: `access-key-migration:managed=true`)
   and is not tagged `access-key-migration:protected=true`.
4. Blocking gates pass (see below) and a human in `access-key-migration-approvers` approved that specific step: not the
   requester, not anyone who reviewed or changed the plan's policy, not whoever started the run, and for rotation
   not the policy's creator. The one exception: scheduled runs of a rotation policy that two approvers
   allowed to skip the approval, once its first two approved runs succeeded; a rolled-back run ends the exception
   until two more approved runs succeed. Runs started by hand always wait.

## Stopping a run

- **Stop run** on the plan page (operators and approvers, reason required) stops the Step Functions run and closes the
  plan as STOPPED. A run stopped from the Step Functions console or CLI is closed the same way within about a minute
  (EventBridge → `RunReconcile`), and `tools/clear_stopped_run.py` does it from a laptop.
- Closing a run changes nothing in the target account. It cancels the run's open approval cards and records each
  change the run had already made with the command that undoes it. Undoing is a person's decision.
- A step that was already running finishes (Step Functions does not interrupt a Lambda); it cannot move a STOPPED plan
  back to an active status, and its change is in the audit trail.

## Gates (`remediation/gates.py`)
`WRITES_ENABLED`, `NOT_ROOT_KEY`, `NOT_QUARANTINED`, `KEY_STATUS`, `SUPPORTED_PATTERN`, `POLICY_VALIDATION`
(no ERROR / SECURITY_WARNING), `POLICY_REVIEWED` (no `${...}` placeholders; wildcards need owner review),
`NO_NEW_ACCESS` (informational when not computable), `TELEMETRY_SUFFICIENT`, `ALL_CALLERS_ACCOUNTED`,
`OLD_KEY_QUIET`, `WORKLOAD_HEALTHY`, `SECOND_KEY_SLOT_FREE`, `SINGLE_ACTIVE_KEY`, `SECRET_MANAGED`,
`SECRET_NOT_SELF_ROTATING`, `CONSUMERS_AUTOMATABLE`, `SEPARATION_OF_DUTIES` (Cognito user ID; a person recorded without one is refused),
`PASSED_ROLES_ALLOWED` and `PERMISSIONS_BOUNDARY` (information at plan time, blocking when the run starts),
`PASSROLE_COVERED` (every PassRole statement needs `iam:PassedToService`), `EXISTING_ROLE_BOUNDED`, `HEALTH_SIGNALS`,
`HEALTH_CHECK_LAMBDA` (the function is in the plan's account and Region and named for the deployment), `CONTENT_UNCHANGED`
(the plan is the one approved), `SECRET_IN_KEY_ACCOUNT`, `SAME_PRINCIPAL` (the IAM user is the one the rotation policy
was approved for), `ONE_PLAN_PER_KEY`, `PATTERN_ENABLED`, `ROLE_TRUST_UPDATED` and `WORKLOAD_ROLE_OPTED_IN`.

## What the model sees
`explainer/prompt.py: evidence_packet()` - inventory metadata, usage aggregates, STS chain summaries,
correlation signals, coverage gaps and the deterministic recommendation. For a plan, `explainer/handler.py` sends a
summary of the plan instead (see SECURITY.md, "Data sent to the model"). Built from metadata and counts, not secret
values or configuration values (the config scanner stores only *where* a key ID was found); strings that look like
secrets are redacted, but redaction is pattern based. Key IDs, account IDs and IPv4 addresses are replaced with
tokens before the call and restored afterwards. User and role names, user agents and IPv6 addresses are sent as
recorded. The model has no tools that act; its only tool is
`submit_answer`. The evidence is passed as a marked data block the model is told never to follow, and an answer that
contains links, commands or code is rejected.

## Credential handling during rotation
`create_and_store` calls `iam:CreateAccessKey` and `secretsmanager:PutSecretValue` in the same invocation,
clears the in-memory copies, and returns only the new key ID and secret version IDs. Step Functions state,
logs, audit records and SNS messages never contain secret material. If storing fails, the new key is deleted
immediately.

## Residual risks
- Absence of events is not proof of absence of use (retention, unlogged data events, external systems,
  annual/DR jobs). The UI always shows the covered window and gaps.
- Owner and workload mappings from tags and network data are clues; confirmation by a person is recorded.
- Enabling `EnableConfigScan` lets the discovery role read Lambda/CodeBuild/EC2 user-data configuration values.
- The remediation role can pass roles to ECS tasks and EC2 (bounded by `iam:PassedToService`) because new task
  definition revisions keep the existing execution role. Only roles under `/access-key-migration/` and the role ARNs
  you list in `PassableRoleArns`, by ARN: IAM doesn't support resource tag conditions on `iam:PassRole`
  ([how to use the PassRole permission](https://aws.amazon.com/blogs/security/how-to-use-the-passrole-permission-with-iam-roles/)).
- Roles Access Key Migration Assistant creates carry the workload permissions boundary. The boundary limits what a role can do; the
  role's own policy, reviewed and checked with `CheckNoNewAccess`, decides what it actually gets.
