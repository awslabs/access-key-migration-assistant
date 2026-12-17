# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Structured JSON logging. Never pass credential material to these helpers."""
import json
import logging
import os

from akm_common.redact import SECRET_LIKE_RE

_logger = logging.getLogger("access-key-migration")
_logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))


def _scrub(value):
    if isinstance(value, str):
        return SECRET_LIKE_RE.sub("[REDACTED]", value)
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if "secret" in k.lower() else _scrub(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub(v) for v in value]
    return value


def info(msg, **fields):
    _logger.info(json.dumps({"msg": msg, **_scrub(fields)}, default=str))


def warn(msg, **fields):
    _logger.warning(json.dumps({"msg": msg, **_scrub(fields)}, default=str))


def error(msg, **fields):
    _logger.error(json.dumps({"msg": msg, **_scrub(fields)}, default=str))
