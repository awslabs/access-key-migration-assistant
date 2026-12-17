# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Phase 2 Lambda: query CloudTrail via Athena and store per-key usage + STS evidence.

One pass per account. The five per-key queries hold every key of the account (up to
MAX_KEYS_PER_QUERY), start together and are polled together, so an account costs five trail scans whatever its
key count (before: five per 100 keys, one after another; 205 keys hit the 15-minute Lambda limit). A time budget
stops the queries before the Lambda would be killed, and every run - also a failed one - writes its
ACCOUNT#<id> / RUN#<time> record with the bytes scanned.
"""
from akm_common import store
from akm_common.aws import local_client
from akm_common.config import Settings
from akm_common.log import info, warn
from akm_common.timeutil import utcnow, iso
from akm_common.validate import account_id as validate_account, LONG_TERM_KEY_RE
from analysis import athena as ath
from analysis.ddl import create_table_ddl, update_projection_ddl, set_location_ddl
from analysis.queries import PER_KEY_QUERIES, MAX_KEYS_PER_QUERY, MAX_SESSIONS_PER_QUERY, session_downstream
from analysis.usage_model import build_usage
from analysis.sts_model import select_sessions, downstream_targets, build_sts_evidence, mark_unverified_logs

_table_ready = False


def scope_accounts(settings):
    item = store.get(settings.table_name, "SCOPE", "ACCOUNTS")
    accts = (item or {}).get("accounts") or settings.target_accounts or [settings.home_account]
    return sorted(set(accts))


def ensure_table(athena, settings, accounts):
    global _table_ready
    if _table_ready:
        return
    loc = (settings.cloudtrail_bucket, settings.cloudtrail_prefix, settings.organization_id)
    ath.run_ddl(athena, create_table_ddl(settings.cloudtrail_table, *loc, accounts, settings.regions), settings)
    # The table may predate a change of bucket or prefix: point it (and its projection template) at the current one.
    ath.run_ddl(athena, set_location_ddl(settings.cloudtrail_table, *loc), settings)
    ath.run_ddl(athena, update_projection_ddl(settings.cloudtrail_table, accounts, settings.regions, *loc), settings)
    _table_ready = True


def chunks(seq, n):
    for i in range(0, len(seq), n):
        yield seq[i:i + n]


def unverified_log_accounts(settings, accounts):
    """Accounts whose last coverage check found a trail feeding the analysis with log file validation off."""
    out = set()
    for acct in accounts:
        cov = store.get(settings.table_name, f"ACCOUNT#{acct}", "COVERAGE") or {}
        if cov.get("log_file_validation_enabled") is False:
            out.add(acct)
    return out


def per_key_queries(settings, account, key_ids, now):
    """Every per-key query for the account: len(PER_KEY_QUERIES) per MAX_KEYS_PER_QUERY keys."""
    return [builder(settings.cloudtrail_table, account, chunk, now, settings.windows)
            for chunk in chunks(key_ids, MAX_KEYS_PER_QUERY) for builder in PER_KEY_QUERIES]


def analyze_account(account, settings, now=None, time_left=None, athena=None):
    now = now or utcnow()
    profiles = [p for p in store.list_profiles(settings.table_name, account)
                if p.get("present", True) and LONG_TERM_KEY_RE.match(p["key_id"])]
    key_ids = [p["key_id"] for p in profiles]
    if not key_ids:
        return {"account_id": account, "keys": 0}
    athena = athena or local_client("athena")
    stats = ath.QueryStats()
    outcome = {"status": "FAILED", "error": None, "keys": len(key_ids), "keys_analysed": 0}
    try:
        accounts = scope_accounts(settings)
        ensure_table(athena, settings, accounts)
        rows = {"daily": [], "breakdown": [], "callers": [], "how": [], "sts": []}
        for q, got in ath.run_all(athena, per_key_queries(settings, account, key_ids, now), settings, stats, time_left):
            rows[q.name] += got

        selected, truncated = select_sessions(rows["sts"])
        targets = downstream_targets(selected, account, accounts)
        down_q = [session_downstream(settings.cloudtrail_table, [acct], sid_chunk, now, max(settings.windows))
                  for acct, sids in targets.items() for sid_chunk in chunks(sorted(set(sids)), MAX_SESSIONS_PER_QUERY)]
        downstream = []
        if down_q:
            for _, got in ath.run_all(athena, down_q, settings, stats, time_left):
                downstream += got

        usage = build_usage(key_ids, rows["daily"], rows["breakdown"], rows["callers"], rows["how"], settings.windows, now,
                            key_created={p["key_id"]: p.get("created_at") for p in profiles})
        # A session-key link from logs nothing shows are genuine is not reported as proof.
        sts = mark_unverified_logs(build_sts_evidence(selected, downstream, account, accounts, truncated), account,
                                   unverified_log_accounts(settings, {account, *targets}))
        for k in key_ids:
            store.put(settings.table_name, store.key_pk(k), "USAGE", usage[k])
            store.put(settings.table_name, store.key_pk(k), "STS", sts.get(k, {"chains": [], "truncated": False}))
        outcome.update(status="OK", keys_analysed=len(key_ids))
    except ath.BudgetExceeded as e:
        outcome["error"] = {"code": "UsageTimeBudget", "message": str(e)}
        raise ath.BudgetExceeded(f"Stopped before the 15-minute Lambda limit: {e}. "
                                 f"{len(key_ids)} of {len(key_ids)} keys not analysed in this run.") from e
    except ath.QueryFailed as e:  # includes ath.Throttled
        outcome["error"] = {"code": type(e).__name__, "message": str(e)}
        raise
    except Exception as e:
        outcome["error"] = {"code": type(e).__name__, "message": str(e)[:500]}
        raise
    finally:
        # Written for every run, so the cost of a failed or stopped scan is recorded too.
        cost = stats.as_dict(settings.athena_price_per_tb)
        try:
            store.put(settings.table_name, f"ACCOUNT#{account}", f"RUN#{iso(now)}", {"kind": "usage", **outcome, **cost})
        except Exception as e:  # never hide the real error behind a bookkeeping one
            warn("could not record usage run", account=account, error=str(e)[:200])
        info("usage analysis finished", account=account, status=outcome["status"], keys=len(key_ids), **cost)
    return {"account_id": account, "keys": len(key_ids), "status": "OK", **cost}


def handler(event, context):
    settings = Settings.load()
    account = validate_account(event["account_id"])
    time_left = (lambda: context.get_remaining_time_in_millis() / 1000) if context is not None else None
    try:
        return analyze_account(account, settings, time_left=time_left)
    except (ath.QueryFailed, ath.BudgetExceeded) as e:
        warn("athena failed", account=account, error=str(e))
        raise
