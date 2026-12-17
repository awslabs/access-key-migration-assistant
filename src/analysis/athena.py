# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Thin Athena runner with cost accounting.

Queries of one account start together and are polled together (`run_all`), under a time budget, so
wall time is about one trail scan instead of one per query. Bytes scanned are counted for every query that
ends, including failed and cancelled ones, so a failed scan still has a cost record.

Every query of an account re-reads the whole trail, and five of them starting in the same second made S3
throttle Athena (HIVE_S3_THROTTLING, S3 503 "Please reduce your request rate"). One throttled query then cancelled
the other four and failed the scan. Now at most MAX_CONCURRENT queries run at once, starts are STAGGER_S apart,
and a query that fails because of throttling is started again after a backoff (THROTTLE_RETRIES times) with one
query fewer allowed to run; other queries are left running. Any other failure still stops the rest.
"""
import time

from akm_common.log import info, warn


class QueryFailed(RuntimeError):
    pass


class BudgetExceeded(RuntimeError):
    """The Lambda would time out before the queries finish. Raised before that happens, after stopping them."""


class Throttled(QueryFailed):
    """Athena or S3 kept asking Access Key Migration Assistant to slow down after every retry."""


MAX_CONCURRENT = 2
STAGGER_S = 5
THROTTLE_RETRIES = 3
THROTTLE_BACKOFF_S = (20, 45, 90)
THROTTLE_MARKERS = ("HIVE_S3_THROTTLING", "Please reduce your request rate", "SlowDown", "ThrottlingException",
                    "TooManyRequestsException", "Rate exceeded", "TooManyRequests")


def is_throttling(text):
    """True for a failure reason or error code that means "slow down", not a problem with the query."""
    t = str(text or "")
    return any(m.lower() in t.lower() for m in THROTTLE_MARKERS)


def _error_code(exc):
    resp = getattr(exc, "response", None)
    if isinstance(resp, dict):
        return str((resp.get("Error") or {}).get("Code") or "")
    return type(exc).__name__


class QueryStats:
    def __init__(self):
        self.bytes_scanned = 0
        self.queries = 0

    def add(self, b):
        self.bytes_scanned += int(b or 0)
        self.queries += 1

    def as_dict(self, price_per_tb):
        return {
            "queries": self.queries,
            "bytes_scanned": self.bytes_scanned,
            "estimated_cost_usd": round(self.bytes_scanned / 1e12 * price_per_tb, 4),
            "price_basis": f"${price_per_tb}/TB scanned (configure AKM_ATHENA_PRICE_PER_TB for your Region)",
        }


def _scanned(q):
    return (q.get("Statistics") or {}).get("DataScannedInBytes", 0)


def start(athena, sql, workgroup, database, params=None):
    kw = {"QueryString": sql, "WorkGroup": workgroup, "QueryExecutionContext": {"Database": database}}
    if params:
        kw["ExecutionParameters"] = list(params)
    return athena.start_query_execution(**kw)["QueryExecutionId"]


def _stop(athena, qids):
    for qid in qids:
        try:
            athena.stop_query_execution(QueryExecutionId=qid)
        except Exception as e:  # already finished, or throttled: nothing more to do
            warn("could not stop athena query", query=qid, error=str(e)[:200])


def wait_all(athena, qids, stats=None, time_left=None, reserve_s=60, sleep=time.sleep, poll_cap=10):
    """Poll several queries until all succeed. Returns {qid: QueryExecution}.

    time_left: callable returning seconds left in the Lambda (None = no budget). When fewer than reserve_s
    seconds are left, the running queries are stopped and BudgetExceeded is raised, leaving time to record
    the result. On the first FAILED/CANCELLED query the others are stopped and QueryFailed is raised.
    """
    pending, done, delay = list(qids), {}, 1.0
    while pending:
        for qid in list(pending):
            q = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
            state = q["Status"]["State"]
            if state in ("SUCCEEDED", "FAILED", "CANCELLED"):
                pending.remove(qid)
                if stats is not None:
                    stats.add(_scanned(q))
                if state != "SUCCEEDED":
                    _stop(athena, pending)
                    raise QueryFailed(f"{state}: {q['Status'].get('StateChangeReason')}")
                done[qid] = q
        if not pending:
            break
        if time_left is not None and time_left() < reserve_s + delay:
            _stop(athena, pending)
            raise BudgetExceeded(f"{len(pending)} of {len(qids)} queries still running with "
                                 f"{int(time_left())} s of the Lambda time left")
        sleep(delay)
        delay = min(delay * 1.5, poll_cap)
    return done


def execute(athena, sql, workgroup, database, params=None, timeout_s=840, stats=None):
    qid = start(athena, sql, workgroup, database, params)
    deadline = time.time() + timeout_s
    wait_all(athena, [qid], stats, time_left=lambda: deadline - time.time(), reserve_s=0)
    return qid


def fetch_rows(athena, qid):
    rows, header, token = [], None, None
    while True:
        kw = {"QueryExecutionId": qid, "MaxResults": 1000}
        if token:
            kw["NextToken"] = token
        r = athena.get_query_results(**kw)
        for i, row in enumerate(r["ResultSet"]["Rows"]):
            vals = [c.get("VarCharValue") for c in row["Data"]]
            if header is None:
                header = vals
                continue
            rows.append(dict(zip(header, vals)))
        token = r.get("NextToken")
        if not token:
            return rows


def run(athena, query, settings, stats=None):
    qid = execute(athena, query.sql, settings.athena_workgroup, settings.athena_database, query.params, stats=stats)
    rows = fetch_rows(athena, qid)
    info("athena query", name=query.name, rows=len(rows))
    return rows


def run_paced(athena, specs, workgroup, database, stats=None, time_left=None, reserve_s=60, sleep=None, clock=None,
              max_concurrent=None, stagger_s=None, retries=None, backoff=None, poll_cap=10):
    """Run [(sql, params)] with at most max_concurrent at once; return the succeeded query ids in input order.

    Starts are stagger_s apart. A query that fails or cannot start because of throttling is started again after
    backoff[n] seconds, and one query fewer is allowed to run (never fewer than one). After `retries` retries it
    raises Throttled. Any other failure stops the running queries and raises QueryFailed. When fewer than
    reserve_s seconds of the Lambda are left, running queries are stopped and BudgetExceeded is raised.
    Bytes of every query that ended (succeeded, failed or cancelled) are counted in stats.
    Pacing defaults are the module constants, read at call time.
    """
    sleep = sleep or time.sleep
    clock = clock or time.monotonic
    limit = max(1, int(MAX_CONCURRENT if max_concurrent is None else max_concurrent))
    stagger_s = STAGGER_S if stagger_s is None else stagger_s
    retries = THROTTLE_RETRIES if retries is None else retries
    backoff = tuple(THROTTLE_BACKOFF_S if backoff is None else backoff) or (0,)
    n = len(specs)
    waiting = list(range(n))           # indexes not started yet, or due for a retry
    not_before = {i: 0.0 for i in waiting}
    attempts = {i: 0 for i in waiting}
    running, done = {}, {}             # qid -> index, index -> qid
    next_start, delay = clock(), 1.0

    def stop_running():
        _stop(athena, list(running))

    def throttled(i, why):
        nonlocal limit
        attempts[i] += 1
        if attempts[i] > retries:
            stop_running()
            raise Throttled(f"Throttled: Athena or S3 asked Access Key Migration Assistant to slow down {attempts[i]} times in a row "
                            f"({str(why)[:160]})")
        wait = backoff[min(attempts[i] - 1, len(backoff) - 1)]
        not_before[i] = clock() + wait
        waiting.append(i)
        limit = max(1, limit - 1)
        warn("athena throttled, retrying", query=i, attempt=attempts[i], wait_s=wait, running_limit=limit,
             reason=str(why)[:200])

    while True:
        # 1. start what may start now
        now = clock()
        for i in sorted(waiting, key=lambda j: (not_before[j], j)):
            if len(running) >= limit or now < next_start or now < not_before[i]:
                continue
            sql, params = specs[i]
            waiting.remove(i)
            try:
                qid = start(athena, sql, workgroup, database, params)
            except Exception as e:  # StartQueryExecution itself can be throttled
                code = _error_code(e)
                if not (is_throttling(code) or is_throttling(e)):
                    stop_running()
                    raise
                throttled(i, code or e)
                continue
            running[qid] = i
            next_start = now + stagger_s
        # 2. poll what is running
        for qid in list(running):
            q = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
            state = q["Status"]["State"]
            if state not in ("SUCCEEDED", "FAILED", "CANCELLED"):
                continue
            i = running.pop(qid)
            if stats is not None:
                stats.add(_scanned(q))
            reason = q["Status"].get("StateChangeReason")
            if state == "SUCCEEDED":
                done[i] = qid
            elif state == "FAILED" and is_throttling(reason):
                throttled(i, reason)
            else:
                stop_running()
                raise QueryFailed(f"{state}: {reason}")
        if len(done) == n:
            return [done[i] for i in range(n)]
        # 3. time budget
        if time_left is not None and time_left() < reserve_s + min(delay, poll_cap):
            stop_running()
            raise BudgetExceeded(f"{n - len(done)} of {n} queries still running or waiting with "
                                 f"{int(time_left())} s of the Lambda time left")
        # 4. wait: no longer than until the next query may start
        now = clock()
        wait = delay
        if waiting and len(running) < limit:
            ready = min(not_before[i] for i in waiting)
            wait = min(wait, max(0.0, max(ready, next_start) - now))
            if wait == 0:
                continue
        sleep(wait)
        if running:
            delay = min(delay * 1.5, poll_cap)


def run_all(athena, queries, settings, stats=None, time_left=None, **pacing):
    """Run the queries (paced, retried on throttling) and return [(query, rows)] in the given order."""
    qids = run_paced(athena, [(q.sql, q.params) for q in queries], settings.athena_workgroup,
                     settings.athena_database, stats, time_left, **pacing)
    out = []
    for q, qid in zip(queries, qids):
        rows = fetch_rows(athena, qid)
        info("athena query", name=q.name, rows=len(rows))
        out.append((q, rows))
    return out


def run_ddl(athena, sql, settings):
    execute(athena, sql, settings.athena_workgroup, settings.athena_database)
