# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Athena DDL for the organization CloudTrail table with partition projection.

Partitions: account (enum), region (enum), timestamp (yyyy/MM/dd date).
Projection means no MSCK REPAIR / crawler is needed and queries prune by day.
"""
import re

from akm_common.validate import ValidationError, identifier, account_id, region as validate_region

_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_PREFIX_RE = re.compile(r"^[A-Za-z0-9!_.*()/-]*$")
_ORG_RE = re.compile(r"^(o-[a-z0-9]{1,32})?$")

_COLUMNS = """
  eventversion STRING,
  useridentity STRUCT<
    type: STRING,
    principalid: STRING,
    arn: STRING,
    accountid: STRING,
    invokedby: STRING,
    accesskeyid: STRING,
    username: STRING,
    sessioncontext: STRUCT<
      attributes: STRUCT<mfaauthenticated: STRING, creationdate: STRING>,
      sessionissuer: STRUCT<type: STRING, principalid: STRING, arn: STRING, accountid: STRING, username: STRING>,
      sourceidentity: STRING,
      ec2roledelivery: STRING>>,
  eventtime STRING,
  eventsource STRING,
  eventname STRING,
  awsregion STRING,
  sourceipaddress STRING,
  useragent STRING,
  errorcode STRING,
  errormessage STRING,
  requestparameters STRING,
  responseelements STRING,
  additionaleventdata STRING,
  requestid STRING,
  eventid STRING,
  readonly STRING,
  resources ARRAY<STRUCT<arn: STRING, accountid: STRING, type: STRING>>,
  eventtype STRING,
  apiversion STRING,
  recipientaccountid STRING,
  sharedeventid STRING,
  vpcendpointid STRING,
  eventcategory STRING,
  tlsdetails STRUCT<tlsversion: STRING, ciphersuite: STRING, clientprovidedhostheader: STRING>
"""


def _location(bucket, prefix, org_id):
    # These go into DDL string literals, so only characters valid in their AWS formats are accepted.
    if not _BUCKET_RE.match(bucket or "") or not _PREFIX_RE.match(prefix or "") or not _ORG_RE.match(org_id or ""):
        raise ValidationError("invalid CloudTrail bucket, prefix or organization ID")
    base = f"s3://{bucket}/" + ((prefix.strip("/") + "/") if prefix else "")
    org = f"{org_id}/" if org_id else ""
    return base + "AWSLogs/" + org


def create_table_ddl(table, bucket, prefix, org_id, accounts, regions, start="2023/01/01"):
    identifier(table)
    accounts = [account_id(a) for a in accounts]
    regions = [validate_region(r) for r in regions]
    loc = _location(bucket, prefix, org_id)
    return f"""CREATE EXTERNAL TABLE IF NOT EXISTS {table} ({_COLUMNS})
PARTITIONED BY (`account` string, `region` string, `timestamp` string)
ROW FORMAT SERDE 'org.apache.hive.hcatalog.data.JsonSerDe'
STORED AS INPUTFORMAT 'com.amazon.emr.cloudtrail.CloudTrailInputFormat'
OUTPUTFORMAT 'org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat'
LOCATION '{loc}'
TBLPROPERTIES (
  'projection.enabled'='true',
  'projection.account.type'='enum',
  'projection.account.values'='{",".join(accounts)}',
  'projection.region.type'='enum',
  'projection.region.values'='{",".join(regions)}',
  'projection.timestamp.type'='date',
  'projection.timestamp.format'='yyyy/MM/dd',
  'projection.timestamp.interval'='1',
  'projection.timestamp.interval.unit'='DAYS',
  'projection.timestamp.range'='{start},NOW',
  'storage.location.template'='{loc}${{account}}/CloudTrail/${{region}}/${{timestamp}}'
)"""


def update_projection_ddl(table, accounts, regions, bucket, prefix, org_id):
    """Bring an existing table in line with the current settings. CREATE TABLE IF NOT EXISTS leaves a table
    created for an earlier bucket untouched, and projected partitions are read from storage.location.template,
    so the template must be updated as well as the scope."""
    identifier(table)
    accounts = [account_id(a) for a in accounts]
    regions = [validate_region(r) for r in regions]
    loc = _location(bucket, prefix, org_id)
    return (f"ALTER TABLE {table} SET TBLPROPERTIES ("
            f"'projection.account.values'='{','.join(accounts)}', "
            f"'projection.region.values'='{','.join(regions)}', "
            f"'storage.location.template'='{loc}${{account}}/CloudTrail/${{region}}/${{timestamp}}')")


def set_location_ddl(table, bucket, prefix, org_id):
    identifier(table)
    return f"ALTER TABLE {table} SET LOCATION '{_location(bucket, prefix, org_id)}'"
