# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
from analysis.user_agent import parse_user_agent


def test_lambda_exec_env():
    ua = parse_user_agent("Boto3/1.34.0 md/Botocore#1.34.0 ua/2.0 os/linux#5.10 lang/python#3.12.1 exec-env/AWS_Lambda_python3.12 cfg/retry-mode#legacy")
    assert ua["tool"] == "boto3" and ua["tool_version"] == "1.34.0"
    assert ua["exec_env"] == "AWS_Lambda_python3.12"
    assert ua["workload_class"] == "LAMBDA"
    assert ua["language"] == "python"


def test_ecs_fargate_java():
    ua = parse_user_agent("aws-sdk-java/2.20.43 Linux/5.10 OpenJDK_64-Bit_Server_VM/17 Java/17.0.6 exec-env/AWS_ECS_FARGATE io/sync http/Apache")
    assert ua["tool"] == "aws-sdk-java"
    assert ua["workload_class"] == "ECS_FARGATE"


def test_cli_without_exec_env_has_no_workload():
    ua = parse_user_agent("aws-cli/2.15.30 md/awscrt#0.19.19 ua/2.0 os/macos#23.4.0 md/arch#arm64 lang/python#3.11.8 md/command#s3.ls")
    assert ua["tool"] == "aws-cli" and ua["workload_class"] is None and ua["os"] == "macos"


def test_service_and_console_and_terraform():
    assert parse_user_agent("cloudformation.amazonaws.com")["kind"] == "AWS_SERVICE"
    assert parse_user_agent("AWS Internal")["kind"] == "CONSOLE"
    tf = parse_user_agent("APN/1.0 HashiCorp/1.0 Terraform/1.6.6 (+https://www.terraform.io) terraform-provider-aws/5.31.0")
    assert tf["tool"] == "terraform" and tf["workload_class"] == "TERRAFORM"


def test_empty_never_raises():
    assert parse_user_agent(None)["kind"] == "EMPTY"


def test_bracketed_user_agent_is_same_client():
    from analysis.user_agent import normalize_user_agent, client_fingerprint
    plain = "aws-cli/2.34.40 md/awscrt#0.32.2 ua/2.1 os/macos#25.6.0 md/arch#arm64 md/prompt#off md/command#sts.get-caller-identity"
    wrapped = "[aws-cli/2.34.40 md/awscrt#0.32.2 ua/2.1 os/macos#25.6.0 md/arch#arm64 md/prompt#off md/command#s3.ls]"
    assert normalize_user_agent(wrapped).startswith("aws-cli/2.34.40")
    assert client_fingerprint(plain) == client_fingerprint(wrapped)
    assert "md/prompt#off" in client_fingerprint(plain) and "md/command" not in client_fingerprint(plain)
    assert parse_user_agent(wrapped)["tool"] == "aws-cli"


def test_sdk_feature_ids_do_not_split_callers():
    from analysis.user_agent import client_fingerprint, cli_command
    a = "Boto3/1.40.61 md/Botocore#1.40.61 ua/2.1 os/macos#25.5.0 lang/python#3.12.13 m/n,b,D,Z cfg/retry-mode#legacy"
    b = "Boto3/1.40.61 md/Botocore#1.40.61 ua/2.1 os/macos#25.5.0 lang/python#3.12.13 m/b,Z,D,n cfg/retry-mode#legacy"
    assert client_fingerprint(a) == client_fingerprint(b) and "md/Botocore#1.40.61" in client_fingerprint(a)
    assert cli_command("[aws-cli/2.34 md/command#s3api.list-multipart-uploads]") == "s3api.list-multipart-uploads"
    assert cli_command(a) is None
