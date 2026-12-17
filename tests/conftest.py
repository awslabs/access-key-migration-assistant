# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))


@pytest.fixture(autouse=True)
def _preflight_no_new_access_passes(monkeypatch):
    """Migration preflight re-runs CheckNoNewAccess against the user's live IAM policies (steps.live_no_new_access).
    Unit tests make no AWS calls, so it reports PASS unless a test sets another result."""
    from remediation import steps
    monkeypatch.setattr(steps, "live_no_new_access", lambda plan, sess, s: "PASS")
