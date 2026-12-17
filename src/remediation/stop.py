# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Closing a migration run that was stopped, timed out or failed outside the workflow's own error handling.

Three callers share this module:
  * the dashboard's Stop button (POST /plans/{id}/stop), which stops the Step Functions execution first;
  * the reconcile Lambda, run by EventBridge when a migration execution ends ABORTED, TIMED_OUT or FAILED;
  * tools/clear_stopped_run.py, for when the dashboard is not available.

Closing a run never changes the customer account. It moves the plan out of its active status (so a new plan for the
key can run), cancels approval requests the stopped run left open (approving one would only fail) and records, in
the audit trail, what the run had already changed and how to undo each change by hand.
"""
import re

from akm_common import audit, store
from akm_common.labels import ACTIVE_PLAN_STATUSES
from akm_common.timeutil import utcnow, iso

RUN_NAME_RE = re.compile(r"^migrate-(?P<plan_id>[a-f0-9]{6,32})-")
# Step Functions execution end states this module closes. SUCCEEDED runs close themselves (finalize, keep_inactive).
STOPPED_STATES = ("ABORTED", "TIMED_OUT", "FAILED")


def plan_id_from_execution(name=None, execution_input=None):
    """Plan id from an execution name (migrate-<plan>-<time>) or its input; None if neither has one."""
    m = RUN_NAME_RE.match(name or "")
    if m:
        return m.group("plan_id")
    pid = (execution_input or {}).get("plan_id") if isinstance(execution_input, dict) else None
    return pid if isinstance(pid, str) and re.fullmatch(r"[a-f0-9]{6,32}", pid) else None


def status_after(execution_status):
    """STOPPED for a deliberate stop; FAILED when the run timed out or broke outside its own error handling."""
    return "STOPPED" if execution_status == "ABORTED" else "FAILED"


def changes_so_far(plan, audit_events):
    """What a run had changed in the account before it ended, each with how to undo it by hand.

    Read from the plan's audit trail (the workflow records each change as it makes it), newest state wins.
    """
    plan = plan or {}
    seen = {}
    for e in sorted(audit_events or [], key=lambda x: x.get("at") or ""):
        seen[e.get("event_type")] = e
    region = (plan.get("target") or {}).get("region") or "<region>"
    user, key = plan.get("user_name") or "<user>", plan.get("key_id_masked") or plan.get("key_id") or "<key>"
    out = []
    if "DEPLOY_ROLE_STARTED" in seen:
        stack = ((seen["DEPLOY_ROLE_STARTED"].get("details") or {}).get("stack")) or f"access-key-migration-plan-{plan.get('plan_id')}"
        out.append({"change": f"CloudFormation stack {stack} (the new role or policy) may exist in {region}.",
                    "undo": f"If you do not keep this plan's role, delete the stack: aws cloudformation delete-stack "
                            f"--stack-name {stack} --region {region}. Do this only after the workload no longer uses it."})
    wl = (seen.get("WORKLOAD_UPDATED") or {}).get("details") or {}
    if wl and "WORKLOAD_ROLLED_BACK" not in seen:
        if wl.get("type") == "ECS_UPDATE_SERVICE" and wl.get("previous_task_definition"):
            out.append({"change": f"ECS service {wl.get('service')} was moved to task definition {wl.get('new_task_definition')}, "
                                  "which no longer has the key.",
                        "undo": f"To go back: aws ecs update-service --cluster {wl.get('cluster')} --service {wl.get('service')} "
                                f"--task-definition {wl['previous_task_definition']} --region {region}"})
        elif wl.get("type") == "EC2_ASSOCIATE_PROFILE" and wl.get("association_id"):
            out.append({"change": "An instance profile was attached to the EC2 instance.",
                        "undo": f"To remove it: aws ec2 disassociate-iam-instance-profile --association-id "
                                f"{wl['association_id']} --region {region}"})
    if "CUTOVER_MARKED" in seen:
        out.append({"change": "The owner confirmed the workload was changed to stop using the key.",
                    "undo": "Access Key Migration Assistant cannot undo that change. If the workload is unhealthy, the owner puts back the previous "
                            "code or configuration."})
    if "KEY_DELETED" in seen:
        out.append({"change": f"The key {key} was deleted.", "undo": "A deleted key cannot be restored."})
    elif "KEY_DEACTIVATED" in seen and "KEY_REACTIVATED" not in seen:
        out.append({"change": f"The key {key} is Inactive.",
                    "undo": f"To turn it back on: aws iam update-access-key --user-name {user} --access-key-id "
                            f"{plan.get('key_id') or '<key-id>'} --status Active"})
    return out


def cancel_open_approvals(table_name, audit_table_name, plan_id, actor, reason, subject=None):
    """Cancel PENDING approvals of a run that no longer waits for them. Returns the cancelled approval ids."""
    cancelled = []
    for a in store.query_gsi(table_name, "APPROVALS#PENDING"):
        if a.get("status") != "PENDING":
            continue
        if not ((plan_id and a.get("plan_id") == plan_id) or (subject and a.get("subject") == subject)):
            continue
        aid = a.get("approval_id")
        if not store.update_if_status(table_name, f"APPROVAL#{aid}", "META",
                                      {"status": "CANCELLED", "decided_by": actor, "decided_at": iso(utcnow()),
                                       "comment": reason[:1000], "GSI1PK": "APPROVALS#DONE", "task_token": "-"},
                                      ("PENDING",)):
            continue  # decided in the meantime
        audit.record(audit_table_name, a.get("subject") or plan_id, "APPROVAL_CANCELLED", actor,
                     {"approval_id": aid, "step": a.get("step"), "reason": reason[:1000]})
        cancelled.append(aid)
    return cancelled


def close_run(table_name, audit_table_name, plan_id, actor, reason, execution_status="ABORTED"):
    """Close a plan whose run ended. Idempotent: a plan that is no longer active is left as it is.

    Returns {"closed": bool, "status", "changes", "cancelled_approvals"}.
    """
    plan = store.get(table_name, f"PLAN#{plan_id}", "META")
    if not plan:
        return {"closed": False, "reason": "Plan not found"}
    status = status_after(execution_status)
    events = audit.list_for(audit_table_name, plan_id)
    changes = changes_so_far(plan, events)
    next_action = ("The run was stopped. " if status == "STOPPED" else f"The run ended ({execution_status}). ") + (
        "It had made these changes, which Access Key Migration Assistant left in place: " + " ".join(c["change"] for c in changes)
        + " See the audit trail for how to undo each one, then generate a new plan." if changes
        else "It had not changed anything in the account. Generate a new plan to try again.")
    closed = store.update_if_status(table_name, f"PLAN#{plan_id}", "META",
                                    {"status": status, "stopped_at": iso(utcnow()), "stopped_by": actor,
                                     "stop_reason": reason[:1000], "execution_status": execution_status,
                                     "error": f"Run {execution_status.lower().replace('_', ' ')}: {reason}"[:1000],
                                     "next_action": next_action, "changes_at_stop": changes},
                                    ACTIVE_PLAN_STATUSES)
    # Approvals are cancelled even if the plan was already closed (e.g. the clean-up tool runs after the reconcile).
    cancelled = cancel_open_approvals(table_name, audit_table_name, plan_id, actor, f"Run ended: {reason}")
    if closed:
        audit.record(audit_table_name, plan_id, "EXECUTION_STOPPED" if status == "STOPPED" else "EXECUTION_ENDED", actor,
                     {"reason": reason[:1000], "execution_status": execution_status, "changes": changes,
                      "cancelled_approvals": cancelled}, status)
    return {"closed": closed, "status": status if closed else plan.get("status"), "changes": changes,
            "cancelled_approvals": cancelled, "next_action": next_action if closed else plan.get("next_action")}
