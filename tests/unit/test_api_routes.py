# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Every API route needs a valid sign-in and checks the caller's groups; wrong methods get 405.

These tests walk the dispatcher's own route table, so a new route is covered as soon as it is added: it must reject
a request with no token (401), reject each group it does not list (403), and accept each group it does list. Route
functions are replaced by a stub, so the tests check only the dispatcher, not what each route does.
"""
import json
import re

import pytest

from api import handler

ALL_GROUPS = (handler.VIEW, handler.OPERATE, handler.APPROVE)
SAMPLE = {"key_id": "AKIAIOSFODNN7EXAMPLE", "plan_id": "a1b2c3d4e5f6", "approval_id": "0" * 32,
          "subject": "plan:a1b2c3d4e5f6", "account": "111122223333", "user": "alice", "cid": "c1"}
ROUTES = list(handler._ROUTES)


def _path(rx):
    """A concrete path that the route's pattern matches."""
    path = re.sub(r"\(\?P<(\w+)>[^)]*\)", lambda m: SAMPLE[m.group(1)], rx.pattern[1:-1]).replace("\\", "")
    assert rx.match(path), (rx.pattern, path)
    return path


def _id(route):
    return route[0] + " " + route[1].pattern[1:-1]


class _Settings:
    pass


class _Req:
    """Stands in for handler.Request once the token is accepted: only the caller's groups vary."""
    groups = set()

    def __init__(self, event):
        self.method, self.path = event["httpMethod"], event["path"]
        self.query, self.body, self.user, self.sub = {}, {}, "alice@example.com", "sub-alice"

    require = handler.Request.require


@pytest.fixture
def dispatcher(monkeypatch):
    # Configured, so the 401 below comes from the missing token rather than from missing settings.
    monkeypatch.setenv("AKM_USER_POOL_ID", "us-east-1_EXAMPLE")
    monkeypatch.setenv("AKM_USER_POOL_CLIENT_ID", "exampleclientid")
    monkeypatch.setattr(handler.Settings, "load", classmethod(lambda cls: _Settings()))
    monkeypatch.setattr(handler, "_ROUTES", [(m, rx, lambda req, s, **kw: {"ok": True}, g) for m, rx, _, g in ROUTES])

    def call(method, path, groups=None, stub_request=True):
        if stub_request:
            monkeypatch.setattr(handler, "Request", type("R", (_Req,), {"groups": set(groups or ())}))
        res = handler.handler({"httpMethod": method, "path": path, "headers": {}}, None)
        return res["statusCode"], res["headers"], json.loads(res["body"])
    return call


def test_the_route_table_is_not_empty():
    assert len(ROUTES) >= 20


@pytest.mark.parametrize("route", ROUTES, ids=_id)
def test_every_route_rejects_a_request_without_a_valid_token(dispatcher, route):
    status, _, body = dispatcher(route[0], _path(route[1]), stub_request=False)
    assert status == 401 and "missing or malformed token" in body["error"], body


@pytest.mark.parametrize("route", ROUTES, ids=_id)
def test_every_route_accepts_exactly_the_groups_it_lists(dispatcher, route):
    method, rx, _, allowed = route
    path = _path(rx)
    assert dispatcher(method, path, groups=())[0] == 403
    for group in ALL_GROUPS:
        status, _, body = dispatcher(method, path, groups={group})
        assert status == (200 if group in allowed else 403), (group, body)


def test_a_known_path_with_the_wrong_method_is_405_with_an_allow_header(dispatcher):
    status, headers, body = dispatcher("GET", "/plans/a1b2c3d4e5f6/execute", groups=set(ALL_GROUPS))
    assert status == 405 and headers["Allow"] == "POST" and body["allow"] == ["POST"]
    status, headers, _ = dispatcher("PATCH", "/scan", groups=set(ALL_GROUPS))
    assert status == 405 and headers["Allow"] == "GET, POST"


def test_an_unknown_path_is_still_404(dispatcher):
    status, headers, _ = dispatcher("GET", "/nowhere", groups=set(ALL_GROUPS))
    assert status == 404 and "Allow" not in headers
