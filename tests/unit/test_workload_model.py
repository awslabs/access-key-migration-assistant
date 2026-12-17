# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
from correlation.workload_model import correlate
from fixtures import profile, usage, KEY

ECS_ARN = "arn:aws:ecs:us-east-1:111122223333:service/payments/payments-api"


def test_config_ref_plus_exec_env_is_high_confidence():
    refs = [{"key_id": KEY, "resource_type": "ECS service", "resource_arn": ECS_ARN, "workload_class": "ECS_FARGATE",
             "region": "us-east-1", "location": "container app environment:AWS_ACCESS_KEY_ID"}]
    c = correlate(profile(), usage(), refs, {}, {ECS_ARN: {"Application": "payments", "Owner": "payments-platform"}})
    assert c["primary"]["resource_arn"] == ECS_ARN and c["primary"]["confidence"] == "HIGH"
    types = {s["type"] for s in c["primary"]["signals"]}
    assert {"CONFIG_REFERENCE", "USER_AGENT", "TAG_MATCH"} <= types
    assert c["owner"]["value"] == "payments-platform" and c["owner"]["confidence"] == "MEDIUM"


def test_exec_env_alone_is_class_level_only():
    c = correlate(profile(), usage(), [], {})
    assert c["primary"]["resource_arn"] is None and c["primary"]["workload_class"] == "ECS_FARGATE"
    assert c["primary"]["confidence"] in ("LOW", "MEDIUM")


def test_external_caller_flags_multiple_consumers():
    callers = [
        {"source_ip": "10.0.1.15", "user_agent": "Boto3 exec-env/AWS_ECS_FARGATE", "count": 900,
         "ua": {"exec_env": "AWS_ECS_FARGATE", "workload_class": "ECS_FARGATE", "kind": "SDK_OR_CLI"}},
        {"source_ip": "203.0.113.7", "user_agent": "aws-cli/2.15", "count": 300,
         "ua": {"tool": "aws-cli", "exec_env": None, "workload_class": None, "kind": "SDK_OR_CLI"}},
    ]
    refs = [{"key_id": KEY, "resource_type": "ECS service", "resource_arn": ECS_ARN, "workload_class": "ECS_FARGATE", "region": "us-east-1", "location": "env"}]
    ip = {"10.0.1.15": {"class": "PRIVATE_UNMAPPED"}, "203.0.113.7": {"class": "PUBLIC_UNMAPPED"}}
    c = correlate(profile(), usage(callers=callers), refs, ip)
    assert c["multiple_consumers_suspected"] is True
    assert any(u["source_ip"] == "203.0.113.7" for u in c["unattributed_callers"])
    assert any(x["key"] == "class:EXTERNAL" for x in c["candidates"])


def test_owner_confirmation_wins():
    c = correlate(profile(), usage(), [], {}, confirmed={"owner": "payments@example.com", "workload_arn": ECS_ARN,
                                                         "workload_class": "ECS_FARGATE", "confirmed_by": "alice"})
    assert c["owner"]["confidence"] == "HIGH" and c["primary"]["resource_arn"] == ECS_ARN and c["primary"]["confidence"] == "HIGH"
