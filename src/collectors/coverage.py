# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Phase 2: CloudTrail coverage check for one account."""
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from akm_common import store
from akm_common.aws import discovery_session, client, local_client
from akm_common.config import Settings
from akm_common.log import warn
from akm_common.timeutil import utcnow
from akm_common.validate import account_id as validate_account
from collectors.coverage_model import assess_coverage, lifecycle_expiration_days


def trail_log_prefix(settings, account):
    base = (settings.cloudtrail_prefix.strip("/") + "/") if settings.cloudtrail_prefix else ""
    org = f"{settings.organization_id}/" if settings.organization_id else ""
    return f"{base}AWSLogs/{org}{account}/CloudTrail/"


def _child_prefixes(s3, bucket, prefix):
    out, token = [], None
    while True:
        kw = {"Bucket": bucket, "Prefix": prefix, "Delimiter": "/"}
        if token:
            kw["ContinuationToken"] = token
        r = s3.list_objects_v2(**kw)
        out += [p["Prefix"] for p in r.get("CommonPrefixes", [])]
        if not r.get("IsTruncated"):
            return out
        token = r.get("NextContinuationToken")


def earliest_log_date(s3, bucket, prefix):
    """Walk region/yyyy/mm/dd prefixes and return the oldest day with logs."""
    earliest = None
    for region_prefix in _child_prefixes(s3, bucket, prefix):
        p = region_prefix
        parts = []
        for _ in range(3):  # year, month, day
            kids = sorted(_child_prefixes(s3, bucket, p))
            if not kids:
                break
            p = kids[0]
            parts.append(p.rstrip("/").rsplit("/", 1)[-1])
        if len(parts) == 3 and all(x.isdigit() for x in parts):
            d = datetime(int(parts[0]), int(parts[1]), int(parts[2]), tzinfo=timezone.utc)
            earliest = d if earliest is None or d < earliest else earliest
    return earliest


def handler(event, context):
    settings = Settings.load()
    account = validate_account(event["account_id"])
    sess = discovery_session(account, settings, "coverage")
    ct = client(sess, "cloudtrail", settings.home_region)
    trails = ct.describe_trails(includeShadowTrails=True).get("trailList", [])
    statuses, selectors = {}, {}
    for t in trails:
        arn = t["TrailARN"]
        try:
            statuses[arn] = ct.get_trail_status(Name=arn)
        except ClientError as e:
            warn("trail status unavailable", trail=arn, error=e.response["Error"]["Code"])
        try:
            selectors[arn] = ct.get_event_selectors(TrailName=arn)
        except ClientError as e:
            warn("event selectors unavailable", trail=arn, error=e.response["Error"]["Code"])

    earliest, retention = None, None
    if settings.cloudtrail_bucket:
        s3 = local_client("s3")
        prefix = trail_log_prefix(settings, account)
        try:
            earliest = earliest_log_date(s3, settings.cloudtrail_bucket, prefix)
        except ClientError as e:
            warn("cannot list trail bucket", error=e.response["Error"]["Code"])
        try:
            rules = s3.get_bucket_lifecycle_configuration(Bucket=settings.cloudtrail_bucket).get("Rules", [])
            retention = lifecycle_expiration_days(rules, prefix)
        except ClientError:
            retention = None

    cov = assess_coverage(account, trails, statuses, selectors, earliest, retention,
                          settings.cloudtrail_bucket, settings.regions, settings.windows, utcnow(),
                          query_prefix=settings.cloudtrail_prefix or "")
    store.put(settings.table_name, f"ACCOUNT#{account}", "COVERAGE", cov, gsi=("COVERAGE", account))
    return {"account_id": account, "sufficient": cov["sufficient"], "gaps": len(cov["gaps"])}
