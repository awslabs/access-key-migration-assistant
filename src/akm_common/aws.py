# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""boto3 session helpers. Discovery and remediation use *different* roles."""
import re
import time

import boto3
from botocore.config import Config

from akm_common.validate import account_id as _acct, iam_name

BOTO_CONFIG = Config(retries={"max_attempts": 10, "mode": "adaptive"}, user_agent_extra="AccessKeyMigrationAssistant/0.1")
_cache = {}


class WritesDisabledError(RuntimeError):
    """Raised when a mutating action is attempted while AKM_ENABLE_WRITES is false."""


class ExternalIdError(RuntimeError):
    """The ExternalId secret is missing, unreadable or not a valid ExternalId."""


# Same rule as the customer role templates (MinLength 16) and infra/lib/config.ts.
EXTERNAL_ID_RE = re.compile(r"^[\w+=,.@:/-]{16,1224}$")
EXTERNAL_ID_CACHE_SECONDS = 900
_external_id_cache = {}


def external_id(settings):
    """The ExternalId to send with sts:AssumeRole.

    Threat model S2: read from the Secrets Manager secret named in AKM_EXTERNAL_ID_SECRET
    (setting externalIdSecretName), so the value is no longer in every function's configuration and the
    CloudFormation template. Cached for EXTERNAL_ID_CACHE_SECONDS. Deployments that still pass externalId in the CDK
    context use AKM_EXTERNAL_ID, as before. Fails closed: if a secret is configured and cannot be read, no role is
    assumed."""
    if settings.external_id:
        return settings.external_id
    name = getattr(settings, "external_id_secret", "") or ""
    if not name:
        return ""
    hit = _external_id_cache.get(name)
    if hit and time.monotonic() - hit[1] < EXTERNAL_ID_CACHE_SECONDS:
        return hit[0]
    try:
        value = (boto3.client("secretsmanager", config=BOTO_CONFIG).get_secret_value(SecretId=name)
                 .get("SecretString") or "").strip()
    except Exception as e:  # noqa: BLE001 - any failure means no ExternalId, so no role is assumed
        raise ExternalIdError(f"Could not read the ExternalId secret {name}: {type(e).__name__}") from e
    if not EXTERNAL_ID_RE.match(value):
        raise ExternalIdError(f"The ExternalId secret {name} must hold the ExternalId as plain text: at least 16 "
                              "characters of letters, digits and +=,.@:/-")
    _external_id_cache[name] = (value, time.monotonic())
    return value


def _assume(account, role_name, purpose, settings, duration=3600):
    account = _acct(account)
    iam_name(role_name)
    cache_key = (account, role_name, purpose)
    if cache_key in _cache:
        return _cache[cache_key]
    sts = boto3.client("sts", config=BOTO_CONFIG)
    params = {
        "RoleArn": f"arn:{settings.partition}:iam::{account}:role/{role_name}",
        "RoleSessionName": f"access-key-migration-{purpose}"[:64],
        "DurationSeconds": duration,
    }
    ext = external_id(settings)
    if ext:
        params["ExternalId"] = ext
    c = sts.assume_role(**params)["Credentials"]
    sess = boto3.Session(
        aws_access_key_id=c["AccessKeyId"],
        aws_secret_access_key=c["SecretAccessKey"],
        aws_session_token=c["SessionToken"],
    )
    _cache[cache_key] = sess
    return sess


def discovery_session(account, settings, purpose="discovery"):
    return _assume(account, settings.discovery_role_name, purpose, settings)


def remediation_session(account, settings, purpose="remediation"):
    if not settings.enable_writes:
        raise WritesDisabledError("Write actions are disabled (AKM_ENABLE_WRITES=false).")
    return _assume(account, settings.remediation_role_name, purpose, settings, duration=3600)


def client(session, service, region=None):
    return session.client(service, region_name=region, config=BOTO_CONFIG)


def local_client(service, region=None):
    return boto3.client(service, region_name=region, config=BOTO_CONFIG)


def paginate(cli, operation, key, **kwargs):
    for page in cli.get_paginator(operation).paginate(**kwargs):
        for item in page.get(key, []):
            yield item
