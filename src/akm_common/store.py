# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""DynamoDB single-table access.

PK / SK layout
  KEY#<id>        PROFILE | USAGE | STS | CORRELATION | RECOMMENDATION | CONSUMER#<cid> | OWNER
  ACCOUNT#<id>    COVERAGE | RUN#<ts>
  PLAN#<id>       META
  APPROVAL#<id>   META
  ROTATION#<key>  POLICY
GSI1 (GSI1PK / GSI1SK)
  INVENTORY / <account>#<key>       list all key profiles
  PLANS#<key> / <created_at>        plans for a key
  APPROVALS#PENDING / <created_at>  pending approvals
"""
import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError

from akm_common.jsonutil import to_ddb, from_ddb
from akm_common.timeutil import utcnow, iso

_tables = {}


def table(name):
    if name not in _tables:
        _tables[name] = boto3.resource("dynamodb").Table(name)
    return _tables[name]


def key_pk(key_id):
    return f"KEY#{key_id}"


class ConditionFailed(Exception):
    """A conditional write was rejected because the item changed since it was read."""


def _status_condition(allowed, names, values):
    names["#ks_status"] = "status"
    keys = []
    for i, st in enumerate(allowed):
        values[f":ks_s{i}"] = st
        keys.append(f":ks_s{i}")
    return "#ks_status IN (" + ", ".join(keys) + ")"


def put(table_name, pk, sk, data, gsi=None, condition=None, require_status=None, names=None, values=None):
    """Write an item. `require_status` (a list) writes only if the stored item's status is one of them, else
    raises ConditionFailed; it cannot be combined with `condition`. `condition` may use placeholders given in
    `names` and `values`; a write it rejects also raises ConditionFailed."""
    item = {"PK": pk, "SK": sk, "updated_at": iso(utcnow()), **data}
    if gsi:
        item["GSI1PK"], item["GSI1SK"] = gsi
    kw = {"Item": to_ddb(item)}
    if condition:
        kw["ConditionExpression"] = condition
        if names:
            kw["ExpressionAttributeNames"] = dict(names)
        if values:
            kw["ExpressionAttributeValues"] = to_ddb(dict(values))
    if require_status:
        names, values = {}, {}
        kw["ConditionExpression"] = _status_condition(require_status, names, values)
        kw["ExpressionAttributeNames"], kw["ExpressionAttributeValues"] = names, values
    try:
        table(table_name).put_item(**kw)
    except ClientError as e:
        if e.response["Error"]["Code"] == "ConditionalCheckFailedException" and (require_status or condition):
            raise ConditionFailed(f"{pk} status is no longer one of {list(require_status)}" if require_status
                                  else f"{pk} changed since it was read") from e
        raise
    return item


def update_if_status(table_name, pk, sk, attrs, allowed):
    """Atomically set attributes only if the item's current status is in `allowed`. Returns False if it was not
    (for example, a second Execute request after the first one already changed the status)."""
    attrs = to_ddb(attrs)
    names = {f"#a{i}": k for i, k in enumerate(attrs)}
    values = {f":v{i}": v for i, v in enumerate(attrs.values())}
    cond = _status_condition(allowed, names, values)
    try:
        table(table_name).update_item(Key={"PK": pk, "SK": sk},
                                      UpdateExpression="SET " + ", ".join(f"#a{i} = :v{i}" for i in range(len(attrs))),
                                      ConditionExpression=cond, ExpressionAttributeNames=names,
                                      ExpressionAttributeValues=values)
    except ClientError as e:
        if e.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise
    return True


def get(table_name, pk, sk):
    r = table(table_name).get_item(Key={"PK": pk, "SK": sk})
    return from_ddb(r.get("Item")) if r.get("Item") else None


def query_pk(table_name, pk):
    items, kw = [], {"KeyConditionExpression": Key("PK").eq(pk)}
    while True:
        r = table(table_name).query(**kw)
        items += r.get("Items", [])
        if "LastEvaluatedKey" not in r:
            break
        kw["ExclusiveStartKey"] = r["LastEvaluatedKey"]
    return [from_ddb(i) for i in items]


def query_gsi(table_name, gsi_pk, sk_prefix=None, limit=None, newest_first=False):
    cond = Key("GSI1PK").eq(gsi_pk)
    if sk_prefix:
        cond = cond & Key("GSI1SK").begins_with(sk_prefix)
    items, kw = [], {"IndexName": "GSI1", "KeyConditionExpression": cond, "ScanIndexForward": not newest_first}
    while True:
        r = table(table_name).query(**kw)
        items += r.get("Items", [])
        if "LastEvaluatedKey" not in r or (limit and len(items) >= limit):
            break
        kw["ExclusiveStartKey"] = r["LastEvaluatedKey"]
    items = [from_ddb(i) for i in items]
    return items[:limit] if limit else items


def put_profiles(table_name, profiles):
    with table(table_name).batch_writer() as bw:
        for p in profiles:
            bw.put_item(Item=to_ddb({
                "PK": key_pk(p["key_id"]), "SK": "PROFILE",
                "GSI1PK": "INVENTORY", "GSI1SK": f"{p['account_id']}#{p['key_id']}",
                "updated_at": iso(utcnow()), **p,
            }))


def list_profiles(table_name, account_id=None):
    return query_gsi(table_name, "INVENTORY", f"{account_id}#" if account_id else None)


def key_bundle(table_name, key_id):
    """Everything known about one key, keyed by SK."""
    bundle = {}
    for item in query_pk(table_name, key_pk(key_id)):
        sk = item["SK"]
        if sk.startswith("CONSUMER#"):
            bundle.setdefault("consumers", []).append(item)
        else:
            bundle[sk.lower()] = item
    return bundle


def update_attrs(table_name, pk, sk, attrs):
    """Set top-level attributes on an existing item."""
    attrs = to_ddb(attrs)
    names = {f"#a{i}": k for i, k in enumerate(attrs)}
    values = {f":v{i}": v for i, v in enumerate(attrs.values())}
    expr = "SET " + ", ".join(f"#a{i} = :v{i}" for i in range(len(attrs)))
    table(table_name).update_item(Key={"PK": pk, "SK": sk}, UpdateExpression=expr,
                                  ExpressionAttributeNames=names, ExpressionAttributeValues=values)


def claim_run(table_name, pk, sk, field, run):
    """Record `run` (a dict with `execution_arn`) in `field` only if no other run holds it.

    Returns False when a different execution already holds the field: at most one rotation run per IAM user."""
    try:
        table(table_name).update_item(
            Key={"PK": pk, "SK": sk}, UpdateExpression="SET #f = :r",
            ConditionExpression="attribute_exists(PK) AND (attribute_not_exists(#f) OR #f.#e = :e)",
            ExpressionAttributeNames={"#f": field, "#e": "execution_arn"},
            ExpressionAttributeValues=to_ddb({":r": run, ":e": run["execution_arn"]}))
    except ClientError as e:
        if e.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise
    return True


def update_run(table_name, pk, sk, field, execution_arn, attrs):
    """Set sub-attributes of the run held in `field`, only while `execution_arn` still holds it."""
    attrs = to_ddb(attrs)
    names = {"#f": field, "#e": "execution_arn", **{f"#a{i}": k for i, k in enumerate(attrs)}}
    values = {":e": execution_arn, **{f":v{i}": v for i, v in enumerate(attrs.values())}}
    try:
        table(table_name).update_item(
            Key={"PK": pk, "SK": sk}, UpdateExpression="SET " + ", ".join(f"#f.#a{i} = :v{i}" for i in range(len(attrs))),
            ConditionExpression="#f.#e = :e", ExpressionAttributeNames=names, ExpressionAttributeValues=values)
    except ClientError as e:
        if e.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise
    return True


def release_run(table_name, pk, sk, field, execution_arn, attrs=None):
    """Remove the run held in `field` (and set top-level `attrs`) only if `execution_arn` holds it."""
    attrs = to_ddb(attrs or {})
    names = {"#f": field, "#e": "execution_arn", **{f"#a{i}": k for i, k in enumerate(attrs)}}
    values = {":e": execution_arn, **{f":v{i}": v for i, v in enumerate(attrs.values())}}
    expr = ("SET " + ", ".join(f"#a{i} = :v{i}" for i in range(len(attrs))) + " " if attrs else "") + "REMOVE #f"
    try:
        table(table_name).update_item(Key={"PK": pk, "SK": sk}, UpdateExpression=expr, ConditionExpression="#f.#e = :e",
                                      ExpressionAttributeNames=names, ExpressionAttributeValues=values)
    except ClientError as e:
        if e.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise
    return True
