#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Close an Access Key Migration Assistant plan whose migration run was stopped outside the dashboard.

Use this only when the dashboard is not available. Normally the Stop run button does this, and a run stopped from
the Step Functions console or CLI is closed automatically within a minute (EventBridge -> RunReconcile Lambda).

It changes nothing in any customer account. It reads the run's state and, if the run is no longer RUNNING:
  * moves the plan from its active status to STOPPED (or FAILED for a timed-out or failed run), so a new plan for
    the key can run;
  * cancels approval cards the run left open;
  * records EXECUTION_STOPPED in the audit trail, with what the run had changed and how to undo each change.

Usage (credentials for the account that hosts Access Key Migration Assistant; table names are in the access-key-migration-data stack outputs):
  python3 tools/clear_stopped_run.py --plan-id 0123456789ab --region us-east-1 \
      [--table access-key-migration-data --audit-table access-key-migration-audit] [--reason "why"] [--yes]
Without --yes it only shows what it would do.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--plan-id", required=True)
    ap.add_argument("--region", required=True)
    ap.add_argument("--table", default="access-key-migration-data")
    ap.add_argument("--audit-table", default="access-key-migration-audit")
    ap.add_argument("--reason", default="Run stopped outside the dashboard; closed with tools/clear_stopped_run.py")
    ap.add_argument("--actor", default=os.environ.get("USER") or "operator")
    ap.add_argument("--yes", action="store_true", help="make the changes (default: show only)")
    a = ap.parse_args(argv)
    os.environ.setdefault("AWS_DEFAULT_REGION", a.region)
    os.environ["AWS_REGION"] = a.region

    import boto3  # after the region is set: akm_common.store creates its DynamoDB resource lazily
    from akm_common import audit, store
    from remediation.stop import ACTIVE_PLAN_STATUSES, changes_so_far, close_run

    if not __import__("re").fullmatch(r"[a-f0-9]{6,32}", a.plan_id):
        sys.exit("--plan-id must be the plan's hex id")
    plan = store.get(a.table, f"PLAN#{a.plan_id}", "META")
    if not plan:
        sys.exit(f"Plan {a.plan_id} not found in {a.table}")
    status = plan.get("status")
    arn = plan.get("execution_arn")
    run_status = None
    if arn:
        run_status = boto3.client("stepfunctions", region_name=a.region).describe_execution(executionArn=arn)["status"]
    print(f"Plan {a.plan_id}: status {status}; run {arn or '(none recorded)'}: {run_status or 'unknown'}")
    if run_status == "RUNNING":
        sys.exit("The run is still RUNNING. Stop it first (dashboard Stop run, or:\n  aws stepfunctions stop-execution "
                 f"--execution-arn {arn} --region {a.region} --error EmergencyStop --cause \"<reason>\")\n"
                 "then run this again.")
    pending = [x for x in store.query_gsi(a.table, "APPROVALS#PENDING")
               if x.get("plan_id") == a.plan_id and x.get("status") == "PENDING"]
    changes = changes_so_far(plan, audit.list_for(a.audit_table, a.plan_id))
    print(f"Open approval cards to cancel: {len(pending)}")
    print("Changes the run had made (left in place):" if changes else "The run had not changed anything in the account.")
    for c in changes:
        print(f"  - {c['change']}\n    undo: {c['undo']}")
    if status not in ACTIVE_PLAN_STATUSES and not pending:
        print("Nothing to do: the plan is already closed.")
        return 0
    if not a.yes:
        print("\nDry run. Add --yes to close the plan and cancel the cards.")
        return 0
    res = close_run(a.table, a.audit_table, a.plan_id, a.actor, a.reason,
                    run_status if run_status in ("ABORTED", "TIMED_OUT", "FAILED") else "ABORTED")
    print(json.dumps({k: res.get(k) for k in ("closed", "status", "cancelled_approvals")}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
