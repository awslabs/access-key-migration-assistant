# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Pseudonymise identifiers before evidence is sent to the model.

Secrets are never part of evidence in the first place; this is a second line of
defence that also masks account IDs, IP addresses and access key IDs so the model
reasons about tokens (ACCOUNT_1, IP_2, KEY_1) that are rehydrated afterwards.
"""
import re

AKID_RE = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
ACCOUNT_RE = re.compile(r"(?<![\d.])\d{12}(?![\d.])")
IPV4_RE = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
SECRET_LIKE_RE = re.compile(r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])")


class Pseudonymizer:
    def __init__(self):
        self._fwd = {}
        self._rev = {}
        self._counters = {}

    def _token(self, kind, value):
        if value in self._fwd:
            return self._fwd[value]
        self._counters[kind] = self._counters.get(kind, 0) + 1
        tok = f"{kind}_{self._counters[kind]}"
        self._fwd[value] = tok
        self._rev[tok] = value
        return tok

    def mask_text(self, text):
        if not isinstance(text, str):
            return text
        text = SECRET_LIKE_RE.sub("[REDACTED]", text)
        text = AKID_RE.sub(lambda m: self._token("KEY", m.group(0)), text)
        text = IPV4_RE.sub(lambda m: self._token("IP", m.group(0)), text)
        text = ACCOUNT_RE.sub(lambda m: self._token("ACCOUNT", m.group(0)), text)
        return text

    def mask(self, obj):
        if isinstance(obj, dict):
            return {self.mask_text(k) if isinstance(k, str) else k: self.mask(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.mask(v) for v in obj]
        if isinstance(obj, str):
            return self.mask_text(obj)
        return obj

    def unmask_text(self, text):
        if not isinstance(text, str) or not self._rev:
            return text
        # longest tokens first so KEY_10 is not partially replaced by KEY_1
        for tok in sorted(self._rev, key=len, reverse=True):
            text = re.sub(rf"\b{re.escape(tok)}\b", self._rev[tok], text)
        return text

    def unmask(self, obj):
        if isinstance(obj, dict):
            return {k: self.unmask(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.unmask(v) for v in obj]
        if isinstance(obj, str):
            return self.unmask_text(obj)
        return obj
