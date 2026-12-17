# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""EventBridge target: close plans whose migration run ended without the workflow closing them.

Runs on Step Functions "Execution Status Change" events for the Access Key Migration Assistant migration and rotation state machines
with status ABORTED, TIMED_OUT or FAILED. A run stopped from the Step Functions console or CLI (the emergency stop)
would otherwise leave its plan EXECUTING, which blocks every new plan for the key, and leave approval cards that
can only fail. This Lambda changes nothing in customer accounts; it only updates Access Key Migration Assistant's own records.
"""
import json

from akm_common import store
from akm_common.config import Settings
from akm_common.timeutil import iso, utcnow
from akm_common.log import info
from remediation.notify import notify
from remediation.stop import STOPPED_STATES, cancel_open_approvals, close_run, plan_id_from_execution


def _input(detail):
    try:
        return json.loads(detail.get("input") or "{}")
    except (TypeError, ValueError):
        return {}


def handler(event, context):
    s = Settings.load()
    d = (event or {}).get("detail") or {}
    status, name, sm = d.get("status"), d.get("name"), d.get("stateMachineArn") or ""
    if status not in STOPPED_STATES:
        return {"ignored": status}
    inp = _input(d)
    cause = d.get("cause") or d.get("error") or status
    reason = f"execution {name} ended {status}" + (f" ({str(cause)[:300]})" if cause and cause != status else "")
    if sm == s.rotation_state_machine_arn or (name or "").startswith("rotate-"):
        subject = f"rotation:{inp.get('account_id')}:{inp.get('user_name')}" if inp.get("account_id") else None
        cancelled = cancel_open_approvals(s.table_name, s.audit_table_name, None, "system", reason, subject=subject)
        released = False
        if inp.get("account_id") and d.get("executionArn"):
            # A stopped run (or one whose Lambda failed before it could record its result) still holds the user;
            # free it so the next run can start. No-op if the workflow already released it.
            released = store.release_run(
                s.table_name, f"ROTATION#{inp['account_id']}#{inp.get('user_name')}", "POLICY", "current_run",
                d["executionArn"], {"last_run": {"at": iso(utcnow()), "outcome": "STOPPED" if status == "ABORTED" else status,
                                                 "trigger": inp.get("trigger") or "schedule", "execution": name,
                                                 "error": reason[:500]}})
        info("rotation run closed", execution=name, status=status, cancelled=len(cancelled), released=released)
        return {"rotation": True, "cancelled_approvals": cancelled, "released": released}
    plan_id = plan_id_from_execution(name, inp)
    if not plan_id:
        return {"ignored": "no plan id"}
    res = close_run(s.table_name, s.audit_table_name, plan_id, "system", reason, status)
    if res.get("closed"):
        notify(s.approvals_topic_arn, f"Access Key Migration Assistant: run {status.lower()} for plan {plan_id}", res["next_action"])
    info("migration run closed", plan_id=plan_id, status=status, closed=res.get("closed"),
         cancelled=len(res.get("cancelled_approvals") or []))
    return {"plan_id": plan_id, **{k: res.get(k) for k in ("closed", "status", "cancelled_approvals")}}
