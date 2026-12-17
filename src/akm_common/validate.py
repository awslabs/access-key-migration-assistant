# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Strict input validation. Everything that reaches SQL, ARNs or IAM calls passes here."""
import re

ACCESS_KEY_ID_RE = re.compile(r"^(AKIA|ASIA)[A-Z0-9]{16}$")
LONG_TERM_KEY_RE = re.compile(r"^AKIA[A-Z0-9]{16}$")
ACCOUNT_ID_RE = re.compile(r"^\d{12}$")
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
PARTITION_DATE_RE = re.compile(r"^\d{4}/\d{2}/\d{2}$")
REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")
ROLE_ARN_RE = re.compile(r"^arn:aws[a-zA-Z-]*:iam::(\d{12}):role/[\w+=,.@/-]+$")
IAM_NAME_RE = re.compile(r"^[\w+=,.@-]{1,64}$")
# A Secrets Manager secret ARN: region and account are captured. Secret names allow letters, digits and /_+=.@-
# and end with a 6-character suffix that Secrets Manager adds.
SECRET_ARN_RE = re.compile(r"^arn:aws[a-zA-Z-]*:secretsmanager:([a-z]{2}(?:-[a-z]+)+-\d):(\d{12}):secret:[\w/+=.@-]{1,512}$")


class ValidationError(ValueError):
    pass


def require(pattern, value, what):
    if not isinstance(value, str) or not pattern.match(value):
        raise ValidationError(f"Invalid {what}: {value!r}")
    return value


def access_key_id(v):
    return require(ACCESS_KEY_ID_RE, v, "access key id")


def long_term_key_id(v):
    return require(LONG_TERM_KEY_RE, v, "long-term access key id")


def account_id(v):
    return require(ACCOUNT_ID_RE, str(v), "account id")


def identifier(v):
    return require(IDENT_RE, v, "SQL identifier")


def region(v):
    return require(REGION_RE, v, "region")


def iam_name(v):
    return require(IAM_NAME_RE, v, "IAM name")


def account_from_role_arn(arn):
    m = ROLE_ARN_RE.match(arn or "")
    return m.group(1) if m else None


def secret_arn_parts(arn):
    """(region, account) of a Secrets Manager secret ARN, or None if it is not one."""
    m = SECRET_ARN_RE.match(arn if isinstance(arn, str) else "")
    return (m.group(1), m.group(2)) if m else None


def mask_key_id(key_id):
    if not key_id or len(key_id) < 8:
        return key_id
    return f"{key_id[:4]}...{key_id[-4:]}"
