# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Resolve the in-scope account list (single account, explicit list, or AWS Organizations)."""
from akm_common import store
from akm_common.aws import local_client, paginate
from akm_common.config import Settings
from akm_common.log import info
from akm_common.timeutil import utcnow, iso
from collectors.scan_model import scan_result


def _accounts_under(org, parent_id):
    for a in paginate(org, "list_accounts_for_parent", "Accounts", ParentId=parent_id):
        yield a
    for ou in paginate(org, "list_organizational_units_for_parent", "OrganizationalUnits", ParentId=parent_id):
        yield from _accounts_under(org, ou["Id"])


def _active(a):
    return (a.get("State") or a.get("Status")) == "ACTIVE"


def resolve_accounts(settings):
    if settings.mode != "organization":
        accounts = settings.target_accounts or [settings.home_account]
    else:
        org = local_client("organizations")
        if settings.include_ous:
            raw = [a for ou in settings.include_ous for a in _accounts_under(org, ou)]
        else:
            raw = list(paginate(org, "list_accounts", "Accounts"))
        accounts = sorted({a["Id"] for a in raw if _active(a)})
        if settings.target_accounts:
            accounts = [a for a in accounts if a in settings.target_accounts]
    excluded = set(settings.exclude_accounts)
    return [a for a in accounts if a and a not in excluded]


def finish(event, settings):
    """Last state of the collection run: record what each account achieved.

    Writes SCAN / RUN#<run_id> and SCAN / LATEST and returns the result; the state machine ends the execution as
    failed unless the status is OK, so a scan with a failed account no longer reports SUCCEEDED."""
    run_id = event.get("run_id") or iso(utcnow())
    res = scan_result(run_id, event.get("results"), execution_id=event.get("execution_id"),
                      started_at=event.get("started_at"), finished_at=iso(utcnow()),
                      cutoff_bytes=settings.athena_bytes_scanned_cutoff)
    store.put(settings.table_name, "SCAN", f"RUN#{run_id}", res)
    store.put(settings.table_name, "SCAN", "LATEST", res)
    info("scan finished", status=res["status"], failed_accounts=res["failed_accounts"],
         keys_not_analysed=res["keys_not_analysed"])
    return {"status": res["status"], "summary": res["summary"], "failed_accounts": res["failed_accounts"]}


def handler(event, context):
    settings = Settings.load()
    if (event or {}).get("mode") == "finish":
        return finish(event, settings)
    accounts = resolve_accounts(settings)
    # The CloudTrail table projection and STS chain scoping read this list.
    store.put(settings.table_name, "SCOPE", "ACCOUNTS", {"accounts": accounts})
    return {
        "run_id": (event or {}).get("run_id") or iso(utcnow()),
        "accounts": [{"account_id": a} for a in accounts],
        "count": len(accounts),
    }
