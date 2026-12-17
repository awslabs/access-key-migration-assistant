# Changelog

## 0.2.0 - first public release (date to be set)

The first public release of Access Key Migration Assistant on AWS, licensed under the Apache License, Version 2.0.

- Finds every IAM user access key in the accounts in scope and checks that CloudTrail covers them.
- Shows how each key is used, from CloudTrail through Amazon Athena, and links it to the workload that uses it:
  AWS Lambda functions, Amazon ECS services and Amazon EC2 instances.
- Labels each key by what the evidence shows, never as "safe to delete", and recommends a path: move the workload to
  an IAM role, rotate the key, retire it after review, or investigate further.
- Builds a migration plan: a policy based on observed use, from IAM Access Analyzer policy generation, checked so that
  it grants no new access, a role with a permissions boundary, and the change to the workload.
- Read-only by default. With write mode on and the opt-in remediation role deployed, it runs a plan step by step:
  each step waits for a second person to approve with MFA, changes can be rolled back until the old key is deleted,
  and the old key is deleted only after an observation period.
- Security logging and transport: API Gateway access logs; every log group encrypted with a dedicated KMS key; S3 server
  access logs; an audit table whose policy stops the deployment's own roles updating or deleting records; TLS 1.2 or 1.3 only on the API endpoint;
  CloudWatch alarms and CloudTrail-based detections that notify the approvals topic, checked by a daily canary.
- Hardened before release after security reviews: both target-account roles trust only the assistant's exact role ARNs
  (required); a tighter default workload boundary; roles passed only to ECS tasks and EC2; rotation secrets only in
  the key's own account; separation of duties by user ID; approved plan content checked before anything is deployed;
  plans keep workload environment variable names, never their values; health-check functions limited to the accounts
  and Regions in scope; workload links from network interfaces, user data, tags and secrets used only when
  corroborated; explainer evidence passed as data.
- Also: scheduled rotation for keys that must stay, an optional explainer that uses one Amazon Bedrock model, and a
  dashboard.

To deploy it, see [README.md](../README.md). Before you turn write mode on, read [SECURITY.md](../SECURITY.md) and
[SAFETY.md](SAFETY.md). The threat model is in [THREAT_MODEL.md](THREAT_MODEL.md).
