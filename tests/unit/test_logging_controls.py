# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Logging controls: API access logs, a customer managed key on every log group, and an audit table no role of the
deployment can change.

These tests read the CDK code as text, so they run without Node.js. The synthesized templates and the deployed
result are checked separately, in a test account.
"""
import os
import re

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")


def _read(rel):
    with open(os.path.join(ROOT, rel)) as f:
        return f.read()


API = _read("infra/lib/api-stack.ts")
DATA = _read("infra/lib/data-stack.ts")
APP = _read("infra/bin/access-key-migration.ts")
ASPECT = _read("infra/lib/log-encryption.ts")


def _src_files():
    for d, _, fs in os.walk(os.path.join(ROOT, "src")):
        for f in fs:
            if f.endswith(".py"):
                yield os.path.join(d, f)


def _fields():
    block = re.search(r"API_ACCESS_LOG_FIELDS[^=]*=\s*\{(.*?)\n\};", API, re.S)
    assert block, "API_ACCESS_LOG_FIELDS not found"
    return dict(re.findall(r"(\w+): '(\$context\.[\w.]+)'", block.group(1)))


# ---------------------------------------------------------------- API access logs (F-13)
def test_the_api_stage_writes_access_logs_in_the_defined_format():
    assert "accessLogDestination: new apigw.LogGroupLogDestination(accessLogs)" in API
    assert "AccessLogFormat.custom(JSON.stringify(API_ACCESS_LOG_FIELDS))" in API
    assert re.search(r"new logs\.LogGroup\(this, 'ApiAccessLogs', \{[^}]*RemovalPolicy\.RETAIN", API, re.S)


def test_access_logs_record_who_what_and_the_tls_details():
    f = _fields()
    for name in ("requestId", "requestTime", "sourceIp", "sub", "httpMethod", "resourcePath", "status",
                 "domainName", "tlsVersion", "cipherSuite"):
        assert name in f, name
    assert f["sub"] == "$context.authorizer.claims.sub"


def test_access_logs_do_not_record_email_addresses_or_tokens():
    values = " ".join(_fields().values()).lower()
    assert "email" not in values and "authorization" not in values and "header" not in values


# ---------------------------------------------------------------- log group encryption (F-10)
def test_every_log_group_is_encrypted_by_an_aspect_applied_to_the_whole_app():
    assert "Aspects.of(app).add(new EncryptLogGroups(data.logsKey))" in APP
    assert "node instanceof logs.CfnLogGroup && !node.kmsKeyId" in ASPECT
    assert "node.kmsKeyId = this.key.keyArn" in ASPECT


def test_the_logs_key_is_separate_rotated_and_limited_to_this_deployments_log_groups():
    m = re.search(r"this\.logsKey = new kms\.Key\(this, 'LogsKey', \{(.*?)\}\);", DATA, re.S)
    assert m and "enableKeyRotation: true" in m.group(1) and "RemovalPolicy.RETAIN" in m.group(1)
    assert "logs.${this.region}.amazonaws.com" in DATA
    assert "'kms:EncryptionContext:aws:logs:arn':" in DATA
    assert ":log-group:${cfg.prefix}-*" in DATA


def test_the_evidence_key_is_not_used_for_logs():
    assert "EncryptLogGroups(data.key)" not in APP


# ---------------------------------------------------------------- append-only audit table (F-8)
def test_the_audit_table_policy_denies_changes_and_deletes_to_this_deployments_roles():
    actions = re.search(r"AUDIT_TABLE_DENIED_ACTIONS = \[(.*?)\];", DATA, re.S).group(1)
    for a in ("UpdateItem", "DeleteItem", "BatchWriteItem", "PartiQLUpdate", "PartiQLDelete"):
        assert "'dynamodb:%s'" % a in actions, a
    for a in ("PutItem", "Query", "GetItem"):
        assert "'dynamodb:%s'" % a not in actions, a
    policy = DATA[DATA.index("(this.auditTable.node.defaultChild as dynamodb.CfnTable).resourcePolicy"):]
    policy = policy[:policy.index("};") + 2]
    assert "Effect: 'Deny'" in policy and "Principal: '*'" in policy
    assert "'aws:PrincipalArn': `arn:${this.partition}:iam::${this.account}:role/${cfg.prefix}-*`" in policy


def test_functions_are_granted_only_append_and_read_on_the_audit_table():
    infra = "".join(_read("infra/lib/" + f) for f in os.listdir(os.path.join(ROOT, "infra", "lib")))
    grants = re.findall(r"auditTable\.grant\w*\(([^)]*)\)", infra)
    assert grants, "no audit table grants found"
    for g in grants:
        actions = set(re.findall(r"'(dynamodb:\w+)'", g))
        assert actions and actions <= {"dynamodb:PutItem", "dynamodb:Query"}, g


def test_the_code_writes_audit_records_only_with_a_conditional_put():
    audit = _read("src/akm_common/audit.py")
    assert 'condition="attribute_not_exists(PK)"' in audit
    for path in _src_files():
        text = open(path).read()
        for line in text.splitlines():
            if "audit_table" in line and re.search(r"store\.(update|delete|batch|put)\w*\(", line):
                assert path.endswith(os.path.join("akm_common", "audit.py")), (path, line)
