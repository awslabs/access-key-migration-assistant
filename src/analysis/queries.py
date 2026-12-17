# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Parameterised Athena queries over CloudTrail (deterministic analysis - Phase 2).

All per-key queries scan the *largest* window once and compute smaller windows with
conditional counts, so one account costs one scan per query type.
The account and partition date are passed as ExecutionParameters. Access key IDs are inlined as
literals after strict validation (^(AKIA|ASIA)[A-Z0-9]{16}$, so they can contain no quote or SQL),
because one query must hold every key of an account: with the keys in batches of 100
parameters, each batch would re-read the whole trail (5 scans per 100 keys). Generated timestamps are
validated and inlined as before.
"""
from akm_common.timeutil import iso, partition_date, window_start
from akm_common.validate import (
    identifier, account_id, access_key_id, require, ISO_TS_RE, PARTITION_DATE_RE,
)

STS_ISSUING_APIS = ("AssumeRole", "GetSessionToken", "GetFederationToken")

# Keys per query. Each inlined key costs 24 characters, so 5,000 keys are ~120 KB of the 256 KB Athena
# query-string limit (MAX_QUERY_CHARS). Accounts with more keys need one more scan per 5,000 keys.
MAX_KEYS_PER_QUERY = 5000
MAX_SESSIONS_PER_QUERY = 5000
MAX_QUERY_CHARS = 262144


# CloudTrail errorCode values for a call IAM refused. An action whose every observed call was refused was never
# granted to the key, so it is left out of plan policies.
DENIED_CODES = ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Client.UnauthorizedOperation",
                "UnauthorizedAccess", "AuthorizationError", "AuthorizationErrorException", "Forbidden")
DENIED_CODES_SQL = ", ".join(f"'{c}'" for c in DENIED_CODES)


def lit(value):
    """Quote a value for Athena ExecutionParameters (strings must be single-quoted)."""
    return "'" + str(value).replace("'", "''") + "'"


class Query:
    def __init__(self, name, sql, params):
        self.name, self.sql, self.params = name, sql, params

    def __repr__(self):
        return f"Query({self.name})"


def key_list(key_ids):
    """Validated access key IDs as an inline SQL list: 'AKIA...', 'AKIA...'."""
    if not key_ids:
        raise ValueError("key_ids must not be empty")
    return ", ".join(f"'{access_key_id(k)}'" for k in key_ids)


def _recipient(account):
    """The record's own account must be the one whose partition is queried: the partition comes from the object's
    path in the bucket, so a record placed under another account's prefix is not counted for that account. The
    account is validated (12 digits) before it is inlined."""
    return f"recipientaccountid = '{account_id(account)}'"


def _checked(q):
    if len(q.sql) > MAX_QUERY_CHARS:
        raise ValueError(f"{q.name} query is {len(q.sql)} characters, over the Athena limit of {MAX_QUERY_CHARS}")
    return q


def _common(table, account, key_ids, now, windows):
    identifier(table)
    account_id(account)
    if not key_ids:
        raise ValueError("key_ids must not be empty")
    if len(key_ids) > MAX_KEYS_PER_QUERY:
        raise ValueError(f"at most {MAX_KEYS_PER_QUERY} keys per query, got {len(key_ids)}")
    ph = key_list(key_ids)
    windows = sorted(int(w) for w in windows)
    starts = {w: require(ISO_TS_RE, iso(window_start(now, w)), "timestamp") for w in windows}
    pstart = require(PARTITION_DATE_RE, partition_date(window_start(now, windows[-1])), "partition date")
    params = [lit(account), lit(pstart)]
    return windows, starts, ph, params


def _window_cols(windows, starts):
    return ",\n       ".join(f"count_if(eventtime >= '{starts[w]}') AS c_{w}" for w in windows)


def daily_activity(table, account, key_ids, now, windows):
    windows, starts, ph, params = _common(table, account, key_ids, now, windows)
    sql = f"""SELECT useridentity.accesskeyid AS key_id,
       substr(eventtime, 1, 10) AS day,
       count(*) AS events,
       count_if(errorcode IS NOT NULL) AS errors
FROM {table}
WHERE "account" = ? AND "timestamp" >= ? AND useridentity.accesskeyid IN ({ph})
  AND eventtime >= '{starts[windows[-1]]}' AND {_recipient(account)}
GROUP BY 1, 2"""
    return _checked(Query("daily", sql, params))


def service_breakdown(table, account, key_ids, now, windows):
    windows, starts, ph, params = _common(table, account, key_ids, now, windows)
    sql = f"""SELECT useridentity.accesskeyid AS key_id, eventsource, eventname, awsregion,
       {_window_cols(windows, starts)},
       count_if(errorcode IS NOT NULL) AS errors,
       count_if(errorcode IN ({DENIED_CODES_SQL})) AS denied,
       min(eventtime) AS first_seen,
       max(eventtime) AS last_seen
FROM {table}
WHERE "account" = ? AND "timestamp" >= ? AND useridentity.accesskeyid IN ({ph})
  AND eventtime >= '{starts[windows[-1]]}' AND {_recipient(account)}
GROUP BY 1, 2, 3, 4"""
    return _checked(Query("breakdown", sql, params))


def caller_fingerprints(table, account, key_ids, now, windows):
    windows, starts, ph, params = _common(table, account, key_ids, now, windows)
    sql = f"""SELECT useridentity.accesskeyid AS key_id,
       sourceipaddress AS source_ip,
       useragent AS user_agent,
       coalesce(vpcendpointid, '') AS vpc_endpoint_id,
       array_join(array_agg(DISTINCT awsregion), ',') AS regions,
       {_window_cols(windows, starts)},
       min(eventtime) AS first_seen,
       max(eventtime) AS last_seen
FROM {table}
WHERE "account" = ? AND "timestamp" >= ? AND useridentity.accesskeyid IN ({ph})
  AND eventtime >= '{starts[windows[-1]]}' AND {_recipient(account)}
GROUP BY 1, 2, 3, 4
ORDER BY 6 DESC
LIMIT 2000"""
    return _checked(Query("callers", sql, params))


def hour_of_week(table, account, key_ids, now, windows):
    windows, starts, ph, params = _common(table, account, key_ids, now, windows)
    sql = f"""SELECT useridentity.accesskeyid AS key_id,
       day_of_week(from_iso8601_timestamp(eventtime)) AS dow,
       hour(from_iso8601_timestamp(eventtime)) AS hr,
       count(*) AS events
FROM {table}
WHERE "account" = ? AND "timestamp" >= ? AND useridentity.accesskeyid IN ({ph})
  AND eventtime >= '{starts[windows[-1]]}' AND {_recipient(account)}
GROUP BY 1, 2, 3"""
    return _checked(Query("how", sql, params))


def sts_sessions(table, account, key_ids, now, windows):
    """Sessions minted by the long-term key. responseElements.credentials.accessKeyId is
    the ASIA... key that will sign downstream calls: this is the provable evidence link."""
    windows, starts, ph, params = _common(table, account, key_ids, now, windows)
    apis = ", ".join(f"'{a}'" for a in STS_ISSUING_APIS)
    sql = f"""SELECT useridentity.accesskeyid AS key_id,
       eventname AS issuing_api,
       json_extract_scalar(requestparameters, '$.roleArn') AS role_arn,
       json_extract_scalar(responseelements, '$.credentials.accessKeyId') AS session_key_id,
       eventtime
FROM {table}
WHERE "account" = ? AND "timestamp" >= ? AND useridentity.accesskeyid IN ({ph})
  AND eventtime >= '{starts[windows[-1]]}' AND {_recipient(account)}
  AND eventsource = 'sts.amazonaws.com' AND eventname IN ({apis}) AND errorcode IS NULL
ORDER BY eventtime DESC
LIMIT 20000"""
    return _checked(Query("sts", sql, params))


def session_downstream(table, accounts, session_key_ids, now, max_window):
    """Downstream activity signed by specific session keys, in the role's account(s)."""
    identifier(table)
    accounts = [account_id(a) for a in accounts]
    if not accounts or not session_key_ids:
        raise ValueError("accounts and session_key_ids are required")
    if len(session_key_ids) > MAX_SESSIONS_PER_QUERY:
        raise ValueError(f"at most {MAX_SESSIONS_PER_QUERY} session keys per query, got {len(session_key_ids)}")
    sph = key_list(session_key_ids)
    # Validated like every other query builder: start is inlined into the SQL below.
    pstart = require(PARTITION_DATE_RE, partition_date(window_start(now, max_window)), "partition date")
    start = require(ISO_TS_RE, iso(window_start(now, max_window)), "timestamp")
    aph = ", ".join(["?"] * len(accounts))
    sql = f"""SELECT useridentity.accesskeyid AS session_key_id,
       eventsource, eventname, "account" AS event_account,
       useridentity.sessioncontext.sessionissuer.arn AS issuer_arn,
       count(*) AS events,
       min(eventtime) AS first_seen,
       max(eventtime) AS last_seen
FROM {table}
WHERE "account" IN ({aph}) AND "timestamp" >= ? AND eventtime >= '{start}'
  AND useridentity.accesskeyid IN ({sph}) AND recipientaccountid = "account"
GROUP BY 1, 2, 3, 4, 5"""
    params = [lit(a) for a in accounts] + [lit(pstart)]
    return _checked(Query("downstream", sql, params))


def key_activity_since(table, account, key_id, since_iso):
    """Used by validation gates: has this key been used since a cut-over time?"""
    identifier(table)
    account_id(account)
    access_key_id(key_id)
    require(ISO_TS_RE, since_iso, "timestamp")
    sql = f"""SELECT sourceipaddress AS source_ip, useragent AS user_agent, count(*) AS events, max(eventtime) AS last_seen
FROM {table}
WHERE "account" = ? AND "timestamp" >= ? AND eventtime >= '{since_iso}' AND useridentity.accesskeyid = ?
  AND {_recipient(account)}
GROUP BY 1, 2"""
    return Query("activity_since", sql, [lit(account), lit(since_iso[:10].replace("-", "/")), lit(key_id)])


PER_KEY_QUERIES = (daily_activity, service_breakdown, caller_fingerprints, hour_of_week, sts_sessions)
