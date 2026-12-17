# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Lambda interfaces: the description names a function with or without a UUID suffix, and an interface is linked to
a function only when the function list shows it is the only one using the interface's subnet and security groups
(Lambda shares one interface between such functions)."""
from correlation import handler as corr_handler
from correlation.network_model import build_ip_index, classify_ip, lambda_eni_name, lambda_vpc, resolve_lambda_enis
import correlation.scanners as sc
from correlation.scanners import scan_lambda, scan_region
from fixtures import ACCOUNT, KEY

REGION = "us-east-1"
FN = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:"


def _eni(desc, sgs=("sg-1",), subnet="subnet-1", ip="10.0.2.20", eid="eni-1", **extra):
    return {"NetworkInterfaceId": eid, "VpcId": "vpc-1", "SubnetId": subnet, "InterfaceType": "lambda",
            "RequesterManaged": False, "Description": desc, "Groups": [{"GroupId": g} for g in sgs],
            "PrivateIpAddresses": [{"PrivateIpAddress": ip}], **extra}


def _fn(subnets=("subnet-1", "subnet-2"), sgs=("sg-1",)):
    return {"vpc": {"vpc_id": "vpc-1", "subnet_ids": list(subnets), "security_group_ids": list(sgs)}}


def test_the_name_is_read_with_or_without_the_uuid_suffix():
    # The suffix-less form is what a test deployment's VPC function got on 11 December 2026.
    assert lambda_eni_name(_eni("AWS Lambda VPC ENI-ks0210t-vpc-fn")) == "ks0210t-vpc-fn"
    assert lambda_eni_name(_eni("AWS Lambda VPC ENI-legacy-reporter-0f3b2a1c-1111-2222-3333-444455556666")) == "legacy-reporter"
    assert lambda_eni_name(_eni("AWS Lambda VPC ENI-a-b-c")) == "a-b-c"
    # Only interfaces Lambda created are read; a user-made interface can carry any description.
    assert lambda_eni_name({**_eni("AWS Lambda VPC ENI-payments"), "InterfaceType": "interface"}) is None


def test_the_index_never_links_a_lambda_interface_on_its_own():
    idx = build_ip_index([_eni("AWS Lambda VPC ENI-payments")], [], ACCOUNT, REGION)
    hit = idx["10.0.2.20"]
    assert hit["resource_type"] == "LAMBDA" and hit["resource_arn"] is None
    assert (hit["named_function"], hit["subnet_id"], hit["security_groups"]) == ("payments", "subnet-1", ["sg-1"])
    assert hit["lambda_link"] == "NOT_CHECKED"


def test_the_only_function_with_the_subnet_and_security_groups_is_linked():
    idx = build_ip_index([_eni("AWS Lambda VPC ENI-payments")], [], ACCOUNT, REGION)
    resolve_lambda_enis(idx, {FN + "payments": _fn(), FN + "other": _fn(sgs=("sg-1", "sg-2"))}, {REGION})
    m = classify_ip("10.0.2.20", idx)
    assert m["resource_arn"] == FN + "payments" and m["lambda_link"] == "CONFIRMED"


def test_a_shared_interface_names_no_function():
    idx = build_ip_index([_eni("AWS Lambda VPC ENI-payments")], [], ACCOUNT, REGION)
    resolve_lambda_enis(idx, {FN + "payments": _fn(), FN + "reports": _fn(subnets=("subnet-1",))}, {REGION})
    m = classify_ip("10.0.2.20", idx)
    assert m["resource_arn"] is None and m["lambda_link"] == "SHARED"
    assert m["candidates"] == [FN + "payments", FN + "reports"] and "2 functions" in m["note"]


def test_the_description_does_not_override_the_function_list():
    # The named function no longer uses this subnet; the one that does is linked, and the note says so.
    idx = build_ip_index([_eni("AWS Lambda VPC ENI-old-name")], [], ACCOUNT, REGION)
    resolve_lambda_enis(idx, {FN + "old-name": _fn(subnets=("subnet-9",)), FN + "new-name": _fn()}, {REGION})
    m = classify_ip("10.0.2.20", idx)
    assert m["resource_arn"] == FN + "new-name" and "names old-name" in m["note"]
    # Nothing matches: nothing is linked.
    idx = build_ip_index([_eni("AWS Lambda VPC ENI-gone")], [], ACCOUNT, REGION)
    resolve_lambda_enis(idx, {FN + "gone": _fn(sgs=("sg-7",))}, {REGION})
    assert classify_ip("10.0.2.20", idx)["resource_arn"] is None
    assert idx["10.0.2.20"]["lambda_link"] == "NO_MATCH"


def test_without_the_function_list_nothing_is_linked():
    idx = build_ip_index([_eni("AWS Lambda VPC ENI-payments")], [], ACCOUNT, REGION)
    resolve_lambda_enis(idx, {FN + "payments": _fn()}, set())  # configuration scan off or listing failed here
    m = classify_ip("10.0.2.20", idx)
    assert m["resource_arn"] is None and m["lambda_link"] == "NOT_CHECKED" and "names payments" in m["note"]
    # A function in another Region never matches.
    idx = build_ip_index([_eni("AWS Lambda VPC ENI-payments")], [], ACCOUNT, REGION)
    resolve_lambda_enis(idx, {FN.replace(REGION, "eu-west-1") + "payments": _fn()}, {REGION})
    assert idx["10.0.2.20"]["lambda_link"] == "NO_MATCH"


def test_list_functions_vpc_config_is_kept_without_any_values(monkeypatch):
    assert lambda_vpc({"VpcConfig": {"VpcId": "vpc-1", "SubnetIds": ["subnet-2", "subnet-1"],
                                     "SecurityGroupIds": ["sg-1"]}}) == _fn()["vpc"]
    assert lambda_vpc({"VpcConfig": {"SubnetIds": [], "SecurityGroupIds": []}}) is None
    assert lambda_vpc({}) is None

    class _Lambda:
        def get_paginator(self, _):
            class P:
                def paginate(self, **_):
                    return [{"Functions": [{"FunctionArn": FN + "payments", "FunctionName": "payments",
                                            "VpcConfig": {"VpcId": "vpc-1", "SubnetIds": ["subnet-1"],
                                                          "SecurityGroupIds": ["sg-1"]},
                                            "Environment": {"Variables": {"DB_PASSWORD": "example-value"}}}]}]
            return P()

    monkeypatch.setattr(sc, "client", lambda *a, **k: _Lambda())
    _, _, meta = scan_lambda(None, REGION, [])
    assert meta[FN + "payments"]["vpc"] == {"vpc_id": "vpc-1", "subnet_ids": ["subnet-1"], "security_group_ids": ["sg-1"]}
    assert "example-value" not in str(meta)
    monkeypatch.setattr(sc, "scan_ecs", lambda *a, **k: ([], [], [], [], {}))
    monkeypatch.setattr(sc, "scan_codebuild", lambda *a, **k: ([], []))
    monkeypatch.setattr(sc, "scan_ec2_user_data", lambda *a, **k: ([], {}))
    assert scan_region(None, ACCOUNT, REGION, [])["lambda_listed"] is True


def test_the_correlation_step_resolves_lambda_interfaces_after_listing(monkeypatch):
    calls = []
    idx = build_ip_index([_eni("AWS Lambda VPC ENI-payments")], [], ACCOUNT, REGION)

    class _S:
        table_name, home_region, regions, partition, enable_config_scan = "t", REGION, [REGION], "aws", True

    monkeypatch.setattr(corr_handler.Settings, "load", classmethod(lambda cls: _S()))
    monkeypatch.setattr(corr_handler.store, "list_profiles", lambda *a, **k: [{"key_id": KEY, "present": True}])
    monkeypatch.setattr(corr_handler.store, "get", lambda *a, **k: {})
    monkeypatch.setattr(corr_handler.store, "key_bundle", lambda *a, **k: {})
    monkeypatch.setattr(corr_handler, "discovery_session", lambda *a, **k: None)
    monkeypatch.setattr(corr_handler, "network_index", lambda *a, **k: dict(idx))
    monkeypatch.setattr(corr_handler, "ecs_task_ips", lambda *a, **k: {})
    monkeypatch.setattr(corr_handler, "scan_region", lambda *a, **k: {
        "refs": [], "findings": [], "secret_refs": [], "ecs_services": [], "tags": {}, "lambda_listed": True,
        "lambda": {FN + "payments": {"name": "payments", **_fn()}}})
    real = corr_handler.resolve_lambda_enis
    monkeypatch.setattr(corr_handler, "resolve_lambda_enis",
                        lambda i, f, r: calls.append((sorted(f), sorted(r))) or real(i, f, r))
    put = []
    monkeypatch.setattr(corr_handler.store, "put", lambda t, pk, sk, item: put.append((sk, item)))
    monkeypatch.setattr(corr_handler.store, "update_attrs", lambda *a, **k: None)
    monkeypatch.setattr(corr_handler, "correlate", lambda *a, **k: {"config_refs": [], "owner": {}})
    monkeypatch.setattr(corr_handler, "classify", lambda *a, **k: {"label": "x", "recommended_path": "y",
                                                                     "evidence_completeness": 0, "workload": {"class": None}})
    corr_handler.handler({"account_id": ACCOUNT}, None)
    assert calls == [([FN + "payments"], [REGION])]
