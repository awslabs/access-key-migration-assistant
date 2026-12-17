# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
import os

from correlation.network_model import build_ip_index, classify_ip, resolve_lambda_enis
from correlation.config_scan_model import scan_mapping, scan_text, ecs_secret_references, looks_like_secret_access_key
from fixtures import KEY, ACCOUNT

ENIS = [
    {"NetworkInterfaceId": "eni-1", "VpcId": "vpc-1", "InterfaceType": "lambda",
     "Description": "AWS Lambda VPC ENI-legacy-reporter-0f3b2a1c-1111-2222-3333-444455556666",
     "SubnetId": "subnet-1", "Groups": [{"GroupId": "sg-1"}],
     "PrivateIpAddresses": [{"PrivateIpAddress": "10.0.2.20"}]},
    {"NetworkInterfaceId": "eni-2", "VpcId": "vpc-1", "InterfaceType": "interface", "Description": "",
     "Attachment": {"InstanceId": "i-0abc"}, "PrivateIpAddresses": [{"PrivateIpAddress": "10.0.3.30", "Association": {"PublicIp": "54.1.2.3"}}]},
]
NATS = [{"NatGatewayId": "nat-1", "VpcId": "vpc-1", "NatGatewayAddresses": [{"PublicIp": "3.3.3.3"}]}]


def test_ip_index_and_classification():
    idx = build_ip_index(ENIS, NATS, ACCOUNT, "us-east-1")
    lam = classify_ip("10.0.2.20", idx)
    # The description only names the function; it is linked once the function list confirms it.
    assert lam["class"] == "KNOWN_PRIVATE" and lam["resource_arn"] is None and lam["named_function"] == "legacy-reporter"
    fn = f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:legacy-reporter"
    resolve_lambda_enis(idx, {fn: {"vpc": {"subnet_ids": ["subnet-1"], "security_group_ids": ["sg-1"]}}}, {"us-east-1"})
    lam = classify_ip("10.0.2.20", idx)
    assert lam["resource_arn"] == fn and lam["lambda_link"] == "CONFIRMED"
    ec2 = classify_ip("54.1.2.3", idx)
    assert ec2["class"] == "KNOWN_PUBLIC" and ec2["resource_arn"].endswith("instance/i-0abc")
    assert classify_ip("3.3.3.3", idx)["resource_type"] == "NAT_GATEWAY"
    assert classify_ip("10.9.9.9", idx)["class"] == "PRIVATE_UNMAPPED"
    assert classify_ip("203.0.113.7", idx)["class"] == "PUBLIC_UNMAPPED"
    assert classify_ip("s3.amazonaws.com", idx)["class"] == "AWS_SERVICE"


def test_config_scan_never_returns_values():
    secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    refs, findings = scan_mapping({"PAYMENTS_KEY_ID": KEY, "PAYMENTS_SECRET": secret, "OTHER": "x"}, [KEY],
                                  "Lambda function", "arn:fn", "LAMBDA", "us-east-1", "environment")
    assert refs == [{"key_id": KEY, "resource_type": "Lambda function", "resource_arn": "arn:fn", "workload_class": "LAMBDA",
                     "region": "us-east-1", "location": "environment:PAYMENTS_KEY_ID"}]
    assert findings[0]["finding"] == "PLAINTEXT_SECRET_SUSPECTED"
    assert secret not in str(refs) + str(findings)
    assert looks_like_secret_access_key(secret)
    assert scan_text(f"export AWS_ACCESS_KEY_ID={KEY}", [KEY], "EC2 instance", "arn:i", "EC2", "us-east-1", "user data")[0]["location"] == "user data"


def test_ecs_secret_references():
    refs = ecs_secret_references([{"name": "app", "secrets": [{"name": "AWS_SECRET_ACCESS_KEY", "valueFrom": "arn:aws:secretsmanager:x"}]}], "arn:td", "us-east-1")
    assert refs[0]["value_from"] == "arn:aws:secretsmanager:x"


def test_discovery_role_lets_lambda_decrypt_only_for_the_config_scan():
    # Lambda returns environment variables only if the caller may decrypt them (kms:Decrypt via Lambda).
    import os
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "customer-templates", "discovery-role.yaml")
    t = open(path).read()
    deny = t[t.index("Sid: NeverReadSecrets"):t.index("Sid: ConfigLocationScan")]
    deny = "\n".join(l for l in deny.split("\n") if not l.strip().startswith("#"))
    head = deny[:deny.index("- !If")]
    assert "secretsmanager:GetSecretValue" in head and "ssm:GetParameter*" in head and "kms:Decrypt" not in head
    on, off = deny.split("Sid: NeverDecryptExceptLambdaConfigScan")[1].split("Sid: NeverDecrypt\n")
    assert '"kms:ViaService": "lambda.*.amazonaws.com"' in on and "StringNotLike" in on and "- ConfigScan" in deny
    assert "Action: kms:Decrypt" in off and "Condition" not in off.split("- !If")[0]


def test_remediation_role_may_look_up_new_role_names_but_change_nothing_without_the_path():
    from remediation.templates import ROLE_NAME_PREFIX
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "customer-templates", "remediation-role.yaml")
    t = open(path).read()
    st = t[t.index("Sid: LookUpAccessKeyMigrationNamesBeforeCreate"):]
    st = st[:st.index("- !If")]
    assert "Action: [iam:GetRole, iam:GetInstanceProfile]" in st and "Effect: Allow" in st
    assert f":role/{ROLE_NAME_PREFIX}*" in st and f":instance-profile/{ROLE_NAME_PREFIX}*" in st
    # The only statement that names role/access-key-migration-* or instance-profile/access-key-migration-* (no /access-key-migration/ path) is this one.
    assert t.count(f"role/{ROLE_NAME_PREFIX}*") == 1 and t.count(f"instance-profile/{ROLE_NAME_PREFIX}*") == 1


def test_eks_node_primary_eni_is_eks_not_ec2():
    from correlation.network_model import eks_cluster_from_tags
    assert eks_cluster_from_tags({"eks:cluster-name": "prod"}) == "prod"
    assert eks_cluster_from_tags({"kubernetes.io/cluster/prod": "owned"}) == "prod"
    assert eks_cluster_from_tags({"eks:nodegroup-name": "ng"}) == "unknown"
    assert eks_cluster_from_tags({"Name": "web"}) is None
    idx = build_ip_index(ENIS, NATS, ACCOUNT, "us-east-1", eks_instances={"i-0abc": "prod"})
    m = classify_ip("54.1.2.3", idx)
    assert m["workload_class"] == "EKS" and m["resource_type"] == "EKS_NODE_ENI" and m["eks_cluster"] == "prod"
    plain = classify_ip("54.1.2.3", build_ip_index(ENIS, NATS, ACCOUNT, "us-east-1"))
    assert plain["workload_class"] == "EC2"


def test_observation_days_may_be_fractional(monkeypatch):
    from akm_common.config import Settings
    monkeypatch.setenv("AKM_OBSERVATION_DAYS", "0.05")
    monkeypatch.setenv("AKM_ALLOWED_PATTERNS", "LAMBDA_EXECUTION_ROLE,MANAGED_ROTATION")
    s = Settings.load()
    assert s.observation_window_days == 0.05 and s.allowed_patterns == ["LAMBDA_EXECUTION_ROLE", "MANAGED_ROTATION"]
    monkeypatch.delenv("AKM_ALLOWED_PATTERNS")
    assert Settings.load().allowed_patterns == ["LAMBDA_EXECUTION_ROLE"]
