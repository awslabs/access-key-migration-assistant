# Demo storyline

## Offline (dashboard demo mode)
`cd web && npm install && npm run demo` → http://localhost:5173

1. **Inventory** - five keys across two accounts; label tiles show the four evidence categories. Point out that
   nothing says "safe to delete".
2. Open **payment-service-user** (`AKIA...T001`) - the deliberately ambiguous key:
   - 420 days old, active; ~1,500 S3 events in 30 days across us-east-1 and us-west-2, weekday business hours.
   - Likely dependency: ECS service `payments-api` (HIGH) - key ID in the task definition, `exec-env/AWS_ECS_FARGATE`,
     source IPs are that service's tasks.
   - **Callers not explained by any workload**: an AWS CLI caller from a public IP. This is the gap a key-age report
     would miss.
3. **Ask the agent**: "What is known versus inferred about this key?" - observed / inferred / unknown, with
   evidence paths. Every number is checked against the evidence before it is shown.
4. Open **legacy-reporting** (`AKIA...T002`) - no use in 30 days, but quarter-end activity and a *proven* STS chain
   into `finance-export-role`. Shows why "not recently used" is not the same as "unused".
5. **old-migration-tool** - never used, Access Analyzer unused-key finding → retirement candidate *after review*,
   with the "not proof" caveat.
6. **vendor-sync-integration** - SaaS public IPs, no workload in the account → managed rotation fallback.
7. **ci-deployer** in account 444455556666 - **Insufficient telemetry**: open **Coverage** to see the write-only,
   single-Region trail that delivers to a bucket Access Key Migration Assistant cannot query.
8. **Plans → a1b2c3d4e5f6** - ECS task role plan: gates, least-privilege policy from Access Analyzer, CloudFormation
   preview, removed credential variables, rollback and validation plan.
9. **Approvals** - approve the deploy step (separation of duties: approver ≠ requester), then show the audit trail.
10. Close on the rotation option for the vendor key: interval, consumer, stop conditions.
