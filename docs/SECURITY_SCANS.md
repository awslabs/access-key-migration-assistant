# Access Key Migration Assistant on AWS - Security scans

This page records the code, dependency and infrastructure scans run on each release, and how the findings were
handled. To run them yourself:

```bash
make install                      # the CDK templates are scanned only if infra/ dependencies are installed
bash tools/run_security_scans.sh  # results in security-reports/ (git-ignored), summary in security-reports/SUMMARY.md
```

The script installs the scanners in a throwaway virtual environment, changes nothing in AWS, and also builds
`security-reports/review-upload-access-key-migration-assistant-<version>.zip`: the files a release would ship, without `.git`, build
output or local state, for upload to a code-scanning service.

## Scanners

| Scanner | What it checks | Scope |
|---|---|---|
| Release check (`tools/make_release.py --check-only`) | Real-looking account IDs, access key IDs, private keys, email addresses, environment files, broken links | Every file a release ships |
| [Bandit](https://bandit.readthedocs.io/) | Python security issues (injection, unsafe calls, weak crypto) | `src/`, `tools/`, `demo/` |
| [pip-audit](https://pypi.org/project/pip-audit/) | Known vulnerabilities in Python dependencies | `requirements-dev.txt` (Lambda functions use the `boto3` in the Lambda runtime) |
| `npm audit` | Known vulnerabilities in Node dependencies | `infra/` (CDK, build time only) and `web/` (dashboard) |
| [Checkov](https://www.checkov.io/) | IaC misconfigurations | `customer-templates/` and the synthesized CDK templates |
| [ShellCheck](https://www.shellcheck.net/) | Shell script errors | `tools/*.sh` |

## Results

| Release | Date | Release check | Bandit | pip-audit | npm audit | Checkov | ShellCheck |
|---|---|---|---|---|---|---|---|
| Pre-release scan | 24 Nov 2026 | No findings | High 0, Medium 8, Low 7: all accepted | No known vulnerabilities | infra/: 1 advisory (2 moderate), accepted; web/: none | customer-templates/: 5 failed, 12 passed (1 resource, accepted); CDK: 82 failed, 390 passed (3 to fix, rest accepted) | No findings |
| Pre-release scan | 2 Dec 2026 | No findings | High 0, Medium 8, Low 7: the same findings, all accepted | No known vulnerabilities | infra/: 2 advisories (2 moderate), accepted; web/: none | customer-templates/: 5 failed, 12 passed (the same resource, accepted); CDK: 82 failed, 390 passed (the same checks) | No findings |

## Triage: pre-release scan (2 Dec 2026)

Run on macOS with `tools/run_security_scans.sh` (07:59 UTC) with no uncommitted changes.
Scanner versions as on 24 Nov, except Checkov 3.4.14. Each report was compared with the 24 Nov one finding by
finding (file, rule and severity), so that equal totals could not hide a finding that changed.

- **Bandit:** the same 15 findings. Only line numbers moved: B105 is now at `src/api/handler.py:499, 545` and
  `src/remediation/rotation.py:155`. The decisions in the 24 Nov table below still apply.
- **Checkov:** the same 5 customer-template failures (`DefaultWorkloadBoundary`) and the same 82 CDK failures.
  The changes since 24 Nov touched the remediation role's statements, not the boundary.
- **npm audit, infra/:** a second advisory in the same bundled `minimatch` (10.2.6 inside `aws-cdk-lib` 2.277.0):
  GHSA-c859-jr93-m5j4 (moderate, CVSS 5.4), `minimatch.escape()` output can match more or less than the literal
  input. Accepted for the same reason as GHSA-g3hv-75wg-m249: the CDK library uses it only while synthesizing
  templates on the maintainer's computer, and no deployed function contains it. `npm audit` reports a fix through
  a newer `aws-cdk-lib`; upgrade it in the next release.
- **pip-audit, npm audit web/, ShellCheck, release check:** no findings.

## Triage: pre-release scan (24 Nov 2026)

Run on macOS with `tools/run_security_scans.sh` (12:11 UTC), AWS credentials hidden (CDK synthesized with example
settings). The tree was commit `7421575` plus the open-source preparation files, which change no code, template or
IAM. Scanner versions: Bandit 1.9.4, pip-audit 2.10.1, npm 11.12.1, Checkov 3.4.9, ShellCheck 0.11.0.

- **ShellCheck:** no findings in `tools/run_security_scans.sh`, the only shell script in `tools/`.

### Bandit

| Finding | Where | Decision |
|---|---|---|
| B310 `urlopen` (medium, high confidence) | `src/akm_common/token_verify.py:66` | Accepted. Fetches the Cognito signing keys; the line above refuses any URL that does not start with `https://cognito-idp.`, so `file:` and other schemes cannot reach it. |
| B608 SQL built from strings (medium, low confidence) x7 | `src/analysis/queries.py` lines 79, 92, 107, 126, 142, 168, 188 | Accepted. Account and partition date go in as Athena `ExecutionParameters`. Everything inlined is validated first: the table name (`^[A-Za-z_][A-Za-z0-9_]{0,127}$`), access key IDs (`^(AKIA\|ASIA)[A-Z0-9]{16}$`), timestamps and dates (fixed-format regexes), and constant lists. None can hold a quote. In `session_downstream` (line 168) the start timestamp is generated by code but not run through the timestamp check like the others; adding it is a small consistency fix for the next release. |
| B105 hard-coded password string (low) x5 | `src/api/handler.py:467, 509`, `src/correlation/network_model.py:177`, `src/remediation/rotation.py:151`, `src/remediation/stop.py:89` | Accepted, false positives. `"task_token": "-"` clears a stored token after a decision; `"SecretAccessKey"` is the name of a field in the customer's secret, not a value; line 177 of `network_model.py` is a regular expression for secret names. |
| B110 try/except/pass, B311 `random` (low) | `demo/generate_fixtures.py:15, 36` | Accepted. Offline generator of synthetic demo data with a fixed seed; not deployed. |

### Dependencies

- **pip-audit:** no known vulnerabilities. It resolves the newest versions `requirements-dev.txt` allows (`pytest>=8.0`,
  `boto3>=1.35`), not a pinned set. Both are development and test tools: the Lambda functions use the `boto3` in the
  Lambda runtime and bundle no Python packages.
- **npm audit, infra/:** one advisory, GHSA-g3hv-75wg-m249 (moderate, counted twice), in the copy of `minimatch`
  bundled inside `aws-cdk-lib`. Build-time only; `npm audit fix` cannot change a bundled copy, and `--force`
  downgrades the CDK library. Clears with a later `aws-cdk-lib` release. Recorded. (The 2 Dec scan
  also reports GHSA-c859-jr93-m5j4 in the same copy; see its triage above.)
- **npm audit, web/:** none.

### Checkov: customer templates

| Checks | Resource | Decision |
|---|---|---|
| CKV_AWS_107, 108, 109, 110, 111 | `DefaultWorkloadBoundary` in `remediation-role.yaml` | Accepted, by design. This is a **permissions boundary**, not a grant: its `Allow * on *` statement only lets a role keep what its own policy allows, and its Deny statements remove IAM, Organizations, account and CloudTrail changes. A boundary that listed specific actions would break workloads. The role's own policy is scoped from CloudTrail and checked by `NO_NEW_ACCESS`. |

### Checkov: CDK templates (82 failures, 14 checks)

The Lambda counts include CDK's own helper functions (for example the S3 auto-delete and bucket deployment handlers).

| Failures | Check | Decision |
|---|---|---|
| 16 | CKV_AWS_158 log groups not encrypted with KMS | **Fixed** (F-10): every log group is encrypted with a separate logs key. |
| 1 | CKV_AWS_76 API Gateway access logging | **Fixed** (F-13): the API stage writes access logs (caller's Cognito user ID, source IP, request, status, TLS version) to an encrypted log group. |
| 1 | CKV_AWS_174 CloudFront TLS 1.2 | **Fix** (open as F-11): TLS 1.2 is enforced only with `webDomainName` and `webCertificateArn`; make a custom domain the documented default outside testing and warn when it is not set. |
| 14 | CKV_AWS_115 Lambda reserved concurrency | Accepted. Reserved concurrency takes capacity from the customer's account pool; the API is throttled at API Gateway (20 requests a second, burst 40) and scans run one at a time. |
| 14 | CKV_AWS_116 Lambda dead-letter queue | Accepted. The functions are invoked synchronously by Step Functions and API Gateway, which handle and record failures; a dead-letter queue applies only to asynchronous invocations. |
| 14 | CKV_AWS_117 Lambda in a VPC | Accepted. The functions call only AWS APIs and reach no private resources; a VPC would add NAT cost and change nothing for security. |
| 13 | CKV_AWS_173 Lambda environment variables not encrypted with a customer KMS key | Accepted. The variables hold table names, IDs and settings, never secrets (the `ExternalId` is passed as a variable; see the note below). Lambda encrypts them at rest with an AWS managed key. |
| 2 + 2 | CKV_AWS_18 S3 access logging, CKV_AWS_21 S3 versioning (`data`, `web`) | Access logging **fixed** on both buckets; versioning **fixed** on the dashboard bucket. The Athena results bucket stays unversioned: its results expire after 30 days and can be recomputed. The two new log buckets have no access logging of their own (a log bucket logging to itself loops). |
| 1 | CKV_AWS_73 API Gateway X-Ray tracing | Accepted; optional diagnostics. |
| 1 | CKV_AWS_120 API Gateway caching | Accepted, and must stay off: responses depend on the signed-in user. |
| 1 | CKV_AWS_68 CloudFront WAF | Accepted for now; customers can attach their own web ACL. To revisit in a later release. |
| 1 | CKV_AWS_86 CloudFront access logging | Accepted for now; optional. Revisit together with F-13. |
| 1 | CKV_AWS_111 write access without constraints | Accepted. On the role CDK creates for its `BucketDeployment` construct (copies the built dashboard into the web bucket). |

**Note on the `ExternalId`.** It is not a secret in the cryptographic sense (AWS treats it as a confused-deputy
guard, not a password), but Access Key Migration Assistant asks customers to keep it out of source and tickets. Passed as the `externalId` setting, it reaches
the functions that assume customer roles as the environment variable `AKM_EXTERNAL_ID`, so it is also in the deployed
CloudFormation template, readable by anyone with `cloudformation:GetTemplate` or `lambda:GetFunctionConfiguration`
in the Access Key Migration Assistant account. It can be kept in Secrets Manager instead (setting `externalIdSecretName`):
then no function's configuration and no template holds the value, and only the functions that assume customer
roles may read the secret. Customers should also pin the customer trust policies to the exact Access Key Migration Assistant role ARNs
(`AccessKeyMigrationRoleArns`), which does not depend on the `ExternalId` staying private. See SECURITY.md.

## Findings we expect, and why they are accepted

Scanners flag some patterns that are deliberate. Each must still be checked against the code on every run.

| Finding | Where | Why it is accepted |
|---|---|---|
| AWS documented example secret access key | `tests/unit/test_network_and_config.py` | Test data from the AWS documentation, used to check that secret-shaped strings are redacted. |
| An RSA private key built from integers | `tests/unit/test_token_nat_and_scoped_policy.py` | A throwaway test key used to check that forged sign-in tokens are refused. It signs nothing real. |
| `Resource: "*"` on IAM, CloudTrail and EC2 read actions | `customer-templates/discovery-role.yaml` | These List, Get and Describe actions do not support resource-level permissions. |
| `Resource: "*"` on `states:SendTaskSuccess` and `SendTaskFailure` | the API stack | These actions have no resource types or condition keys. The task token, which only the API function holds, is the control. |
| `Deny` statements with wildcard actions | `customer-templates/` | A Deny with a wildcard narrows access; it never grants it. |
| `npm audit` advisories for `minimatch` (GHSA-g3hv-75wg-m249, GHSA-c859-jr93-m5j4) | `infra/` (inside `aws-cdk-lib`) | Build-time only, bundled inside the CDK library. Do not run `npm audit fix --force`, which downgrades the CDK library. |

Anything else rated high or critical is fixed before a release, or recorded here with the reason it was accepted.
