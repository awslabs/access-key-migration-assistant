# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Scan result: what one collection run achieved per account, in words a user can act on.

A scan in which an account failed must not end as SUCCEEDED, with the dashboard saying "Last scan
finished" and every key "Not analysed". The final step of the collection state machine now records a
SCAN / RUN#<run_id> item (and SCAN / LATEST) built here, and ends the execution as failed when an account failed.
"""
import json
import re

# Kept in step with analysis.athena.THROTTLE_MARKERS (not imported: collectors do not depend on analysis).
THROTTLE_TEXT = ("HIVE_S3_THROTTLING", "Please reduce your request rate", "SlowDown", "ThrottlingException",
                 "TooManyRequestsException", "Rate exceeded")
_REQUEST_IDS = re.compile(r"\s*\((?:Service|Request ID|Extended Request ID)[^)]*\)?|,?\s*(?:Extended )?Request ID: [A-Za-z0-9+/=]+")

OK, PARTIAL, FAILED = "OK", "PARTIAL", "FAILED"
STEPS = ("inventory", "coverage", "usage", "correlate")


def _cause_message(cause):
    """Lambda errors reach Step Functions as a JSON string; keep only its errorMessage, never the stack trace."""
    if not cause:
        return ""
    try:
        d = json.loads(cause)
        if isinstance(d, dict):
            return str(d.get("errorMessage") or "")
    except (TypeError, ValueError):
        pass
    return str(cause)


def reason_for(step, error_code, cause, cutoff_bytes=None):
    """A plain-language reason for a failed step."""
    msg = _cause_message(cause)
    text = f"{error_code or ''} {msg}"
    if "Bytes scanned limit was exceeded" in text:
        gib = f"{cutoff_bytes / 2**30:g} GiB" if cutoff_bytes else "the configured limit"
        return (f"Athena stopped a query at your cost limit (athenaBytesScannedCutoff = {gib}). "
                "Raise it or narrow the analysis window.")
    if error_code == "Throttled" or any(m in text for m in THROTTLE_TEXT):
        return (f"S3 asked Athena to slow down while the {step} step read the CloudTrail logs (throttling), and "
                "Access Key Migration Assistant's retries ran out. This is usually temporary: run the scan again later. If it keeps "
                "happening, other heavy readers of the trail bucket may be competing with the scan.")
    if error_code in ("Sandbox.Timedout", "States.Timeout") or "Task timed out" in text:
        return f"The {step} step ran out of time (15-minute Lambda limit)."
    if error_code == "BudgetExceeded":
        return (f"The {step} step stopped before the 15-minute Lambda limit: there was too much CloudTrail data to "
                "analyse in one run. " + (msg[:200] if msg else ""))
    if "AccessDenied" in text or "not authorized" in text:
        return f"The {step} step was refused by AWS (access denied). Check the discovery role in this account."
    detail = f": {short(msg)}" if msg else ""
    return f"The {step} step failed ({error_code or 'unknown error'}){detail}"


def short(msg, limit=200):
    """Error text for people: AWS request IDs removed, cut at a word with an ellipsis."""
    t = _REQUEST_IDS.sub("", str(msg)).strip()
    t = re.sub(r"\s+", " ", t)
    if len(t) <= limit:
        return t
    cut = t[:limit].rsplit(" ", 1)[0].rstrip(",;:(")
    return cut + " …"


def account_outcome(item, cutoff_bytes=None):
    """One account's Map result -> {account_id, status, step, error_code, reason, keys}."""
    acct = item.get("account_id")
    inv = ((item.get("inventory") or {}).get("result")) or {}
    # Keys that exist now. key_count also counts keys deleted since an earlier scan (kept as present=false),
    # which are never analysed, so they must not appear in "not re-analysed".
    keys = inv.get("present_keys", inv.get("key_count"))
    if not item.get("failed"):
        return {"account_id": acct, "status": OK, "keys": keys}
    step = item.get("step") or "scan"
    err = item.get("error") or {}
    code = err.get("Error")
    out = {"account_id": acct, "status": FAILED, "step": step, "error_code": code,
           "reason": reason_for(step, code, err.get("Cause"), cutoff_bytes), "keys": keys}
    # After a fresh inventory, a failed analysis step leaves the previous analysis in place.
    if step in ("usage", "correlate"):
        out["keys_not_analysed"] = keys
        out["previous_analysis_kept"] = True
    return out


def scan_result(run_id, results, execution_id=None, started_at=None, finished_at=None, cutoff_bytes=None):
    accounts = [account_outcome(r or {}, cutoff_bytes) for r in (results or [])]
    failed = [a for a in accounts if a["status"] != OK]
    if not failed:
        status = OK
    elif len(failed) == len(accounts):
        status = FAILED
    else:
        status = PARTIAL
    not_analysed = sum(int(a.get("keys_not_analysed") or 0) for a in failed)
    if status == OK:
        summary = f"All {len(accounts)} account(s) scanned."
    else:
        first = failed[0]
        headline = f"{len(failed)} of {len(accounts)} account(s) not fully scanned."
        summary = (f"{headline} {first['account_id']}: {first['reason']}"
                   + (f" (+{len(failed) - 1} more)" if len(failed) > 1 else ""))
    headline = summary if status == OK else headline
    return {"run_id": run_id, "headline": headline, "execution_id": execution_id, "started_at": started_at, "finished_at": finished_at,
            "status": status, "summary": summary, "accounts": accounts, "failed_accounts": len(failed),
            "keys_not_analysed": not_analysed}
