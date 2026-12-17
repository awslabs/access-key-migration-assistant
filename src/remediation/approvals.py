# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Human approval gate (Step Functions waitForTaskToken).

The token is stored server-side only. Approvers act through the authenticated API, which
enforces the approvers group and separation of duties before calling SendTaskSuccess.
"""
import uuid

from akm_common import audit, store
from akm_common.config import Settings
from akm_common.timeutil import utcnow, iso
from remediation.notify import notify

STEP_TEXT = {
    "DEPLOY_ROLE": "Deploy the new role/policy and update the workload",
    "CUSTOMER_TASKS_COMPLETE": "Confirm application/host changes are deployed and functional tests passed",
    "DEACTIVATE_KEY": "Deactivate the old access key (reversible) and start the observation window",
    "DELETE_KEY": "Permanently delete the old access key",
    "ROTATION_RUN": "Run the scheduled access key rotation",
}


def handler(event, context):
    s = Settings.load()
    ctx = event.get("ctx") or {}
    step = event["step"]
    approval_id = uuid.uuid4().hex
    subject = ctx.get("plan_id") or f"rotation:{ctx.get('account_id')}:{ctx.get('user_name')}"
    item = {
        "approval_id": approval_id,
        "status": "PENDING",
        "step": step,
        "step_text": STEP_TEXT.get(step, step),
        "subject": subject,
        "plan_id": ctx.get("plan_id"),
        "key_id": ctx.get("key_id") or ctx.get("old_key_id"),
        "account_id": ctx.get("account_id"),
        "requested_by": ctx.get("requested_by"),
        "requested_by_sub": ctx.get("requested_by_sub"),  # Separation of duties by Cognito user ID
        # Rotation runs say how they started, so two cards for the same user can be told apart.
        # Migration runs show the hash of the template and policy being approved (the deploy step re-checks it).
        "context_summary": {k: ctx.get(k) for k in ("pattern", "cutover_at", "deactivated_at", "new_key_id", "trigger",
                                                    "started_at", "approved_content_sha256") if ctx.get(k)}
                           | ({"run": ctx["execution_arn"].split(":")[-1]} if ctx.get("execution_arn") else {}),
        "gates": ctx.get("gates", []),
        "created_at": iso(utcnow()),
        "task_token": event["task_token"],
    }
    store.put(s.table_name, f"APPROVAL#{approval_id}", "META", item, gsi=("APPROVALS#PENDING", item["created_at"]))
    audit.record(s.audit_table_name, subject, "APPROVAL_REQUESTED", "system", {"approval_id": approval_id, "step": step})
    notify(s.approvals_topic_arn, f"Access Key Migration Assistant approval needed: {item['step_text']}",
           f"Approval {approval_id} for {subject} ({step}). Review and decide in the Access Key Migration Assistant dashboard.")
    return {"approval_id": approval_id}
