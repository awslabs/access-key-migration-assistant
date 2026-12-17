# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Rotation policies can be found, approved and run from the dashboard; fractional observation days."""
import pytest

from api import handler
from fixtures import profile


class _S:
    table_name, audit_table_name, enable_writes = "t", "a", True
    allowed_patterns = ["LAMBDA_EXECUTION_ROLE", "MANAGED_ROTATION"]
    observation_window_days = 0.0417


class _Req:
    def __init__(self, body=None, query=None, user="alice@example.com"):
        self.body, self.query, self.user, self.groups = body or {}, query or {}, user, {"access-key-migration-operators"}


SECRET = "arn:aws:secretsmanager:us-east-1:111122223333:secret:access-key-migration-demo/payments-AbCdEf"
CONSUMER = {"type": "LAMBDA_FUNCTION", "region": "us-east-1", "resource_arn": "arn:aws:lambda:us-east-1:111122223333:function:f",
            "match_rules": [{"exec_env_prefix": "AWS_Lambda"}]}


def _create(monkeypatch, body, settings=_S):
    saved = {}
    monkeypatch.setattr(handler.store, "key_bundle", lambda t, k: {"profile": profile()})
    monkeypatch.setattr(handler.store, "get", lambda t, pk, sk: None)
    monkeypatch.setattr(handler.store, "put", lambda t, pk, sk, d, gsi=None, **k: saved.update(d))
    monkeypatch.setattr(handler.audit, "record", lambda *a, **k: None)
    handler.create_rotation_policy(_Req(body), settings)
    return saved


def test_rotation_policy_keeps_a_fractional_window_and_asks_before_each_run(monkeypatch):
    pol = _create(monkeypatch, {"key_id": profile()["key_id"], "secret_arn": SECRET, "consumers": [CONSUMER]})
    assert pol["observation_days"] == 0.0417  # int() would give 0
    assert pol["require_approval_each_run"] is True and pol["status"] == "PENDING_APPROVAL"
    pol = _create(monkeypatch, {"key_id": profile()["key_id"], "secret_arn": SECRET, "consumers": [CONSUMER],
                                "observation_days": "2.5", "require_approval_each_run": False})
    assert pol["observation_days"] == 2.5 and pol["require_approval_each_run"] is False


def test_short_observation_only_where_the_deployment_allows_it(monkeypatch):
    class Prod(_S):
        observation_window_days = 7
    with pytest.raises(handler.ApiError) as e:
        _create(monkeypatch, {"key_id": profile()["key_id"], "secret_arn": SECRET, "consumers": [CONSUMER],
                              "observation_days": 0.5}, Prod)
    assert e.value.status == 400 and "between 1 and 90" in e.value.message
    assert _create(monkeypatch, {"key_id": profile()["key_id"], "secret_arn": SECRET, "consumers": [CONSUMER]},
                   Prod)["observation_days"] == 7.0
    with pytest.raises(handler.ApiError):
        _create(monkeypatch, {"key_id": profile()["key_id"], "secret_arn": SECRET, "consumers": [CONSUMER],
                              "observation_days": "soon"})


def test_rotation_policies_can_be_listed_by_status(monkeypatch):
    rows = [{"user_name": "a", "status": "PENDING_APPROVAL"}, {"user_name": "b", "status": "ACTIVE"}]
    monkeypatch.setattr(handler.store, "query_gsi", lambda t, pk, **k: rows if pk == "ROTATIONS" else [])
    assert [p["user_name"] for p in handler.list_rotation_policies(_Req(query={"status": "PENDING_APPROVAL"}), _S)["policies"]] == ["a"]
    assert len(handler.list_rotation_policies(_Req(), _S)["policies"]) == 2


def test_a_new_policy_cannot_replace_one_with_a_run_in_progress(monkeypatch):
    monkeypatch.setattr(handler.store, "key_bundle", lambda t, k: {"profile": profile()})
    monkeypatch.setattr(handler.store, "get", lambda t, pk, sk: {"current_run": {"execution_arn": "x", "step": "OBSERVING_OLD_KEY_INACTIVE"}})
    monkeypatch.setattr(handler.store, "put", lambda *a, **k: pytest.fail("must not replace the policy"))
    with pytest.raises(handler.ApiError) as e:
        handler.create_rotation_policy(_Req({"key_id": profile()["key_id"], "secret_arn": SECRET, "consumers": [CONSUMER]}), _S)
    assert e.value.status == 409 and "in progress" in e.value.message
