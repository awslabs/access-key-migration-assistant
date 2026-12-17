# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Append-only audit trail: plan, approver, actions, timestamps, results, final state."""
import uuid

from akm_common import store
from akm_common.log import info
from akm_common.timeutil import utcnow, iso


def record(audit_table, subject, event_type, actor, details=None, outcome="OK"):
    ts = iso(utcnow())
    item = {
        "event_type": event_type,
        "actor": actor,
        "outcome": outcome,
        "details": details or {},
        "at": ts,
        "subject": subject,
    }
    store.put(audit_table, f"AUDIT#{subject}", f"{ts}#{uuid.uuid4().hex[:8]}", item,
              condition="attribute_not_exists(PK)")
    info("audit", subject=subject, event_type=event_type, actor=actor, outcome=outcome)
    return item


def list_for(audit_table, subject):
    return store.query_pk(audit_table, f"AUDIT#{subject}")
