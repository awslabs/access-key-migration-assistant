# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The IAM names in the customer templates and in the code must match exactly.

The customer templates allow writes only on names the code creates (stack, role and policy paths, tag keys), and the
code reads names the templates create (role names, the boundary tag). A rename that changed one side but not the other
would make every write fail with AccessDenied, or, worse, widen what the templates allow. These tests read both sides
as text, so they also run where PyYAML cannot parse the CloudFormation short-form tags.
"""
import json
import os
import re

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")


def _read(rel):
    with open(os.path.join(ROOT, rel)) as f:
        return f.read()


REM = _read("customer-templates/remediation-role.yaml")
DISC = _read("customer-templates/discovery-role.yaml")
CDK = json.loads(_read("infra/cdk.json"))["context"]["access-key-migration"]


def _src():
    out = {}
    for d, _, fs in os.walk(os.path.join(ROOT, "src")):
        for f in fs:
            if f.endswith(".py"):
                p = os.path.join(d, f)
                out[os.path.relpath(p, ROOT)] = _read(os.path.relpath(p, ROOT))
    return out


SRC = _src()


def _param_default(template, name):
    m = re.search(r"^  " + name + r":\n(?:    .*\n)*?    Default: ([^\n]+)", template, re.M)
    assert m, f"no default for {name}"
    return m.group(1).strip().strip('"')


def test_plan_stack_names_match_the_stack_the_remediation_role_may_create():
    assert 'stack/access-key-migration-plan-*/*"' in REM
    for f in ("src/remediation/steps.py", "src/remediation/stop.py"):
        assert 'f"access-key-migration-plan-{' in SRC[f], f
    # No other plan stack name anywhere in the code.
    names = {m for t in SRC.values() for m in re.findall(r'f"([a-z-]+-plan-)\{', t)}
    assert names == {"access-key-migration-plan-"}, names


def test_roles_policies_and_instance_profiles_use_the_path_the_template_allows():
    for kind in ("role", "policy", "instance-profile"):
        assert f':{kind}/access-key-migration/*"' in REM, kind
    tpl = SRC["src/remediation/templates.py"]
    paths = set(re.findall(r'"Path": "([^"]+)"', tpl))
    assert paths == {"/access-key-migration/"}, paths
    assert 'ACCESS_KEY_MIGRATION_ROLE_PATH = ":role/access-key-migration/"' in SRC["src/remediation/gates.py"]
    assert '":role/access-key-migration/" in role_arn' in SRC["src/remediation/planner.py"]


def test_new_role_names_match_the_lookup_the_template_allows_before_create():
    assert 'ROLE_NAME_PREFIX = "access-key-migration-"' in SRC["src/remediation/templates.py"]
    assert ':role/access-key-migration-*"' in REM and ':instance-profile/access-key-migration-*"' in REM


# Every access-key-migration:* tag key in the code, and why. A new key fails this test until it is added here with its
# reason, so a tag that a template condition depends on cannot appear (or change) unnoticed.
TAG_KEYS = {
    "remediation-allowed": "customer opt-in; remediation-role.yaml conditions require it on users, roles and workloads",
    "managed": "set on roles and stacks the assistant creates; remediation-role.yaml requires it on rotated secrets",
    "workload-boundary": "remediation-role.yaml puts it on the remediation role; the code reads the boundary ARN from it",
    "plan-id": "set on the assistant's own plan stack (CreateStack Tags); no template condition reads it",
    "access-key-user": "optional customer hint on a secret (correlation, read with DescribeSecret); no IAM condition",
    "access-key-id": "optional customer hint on a secret (correlation, read with DescribeSecret); no IAM condition",
}


def test_every_tag_key_the_code_uses_is_the_one_the_templates_use():
    used = {m for t in SRC.values() for m in re.findall(r"access-key-migration:([a-z-]+)", t)}
    assert used == set(TAG_KEYS), sorted(used ^ set(TAG_KEYS))
    # Opt-in and managed tags: the template's conditions and the code's checks use the same keys.
    for key in ("remediation-allowed", "managed"):
        assert f'"aws:ResourceTag/access-key-migration:{key}": "true"' in REM, key
    # Every tag key a template condition reads is either one the code uses or the customer-only "protected".
    conditioned = set(re.findall(r'aws:ResourceTag/access-key-migration:([a-z-]+)', REM + DISC))
    assert conditioned == {"remediation-allowed", "managed", "protected"}, conditioned
    # The boundary tag the code reads is the one the template puts on the remediation role.
    assert 'BOUNDARY_TAG = "access-key-migration:workload-boundary"' in SRC["src/remediation/aws_ops.py"]
    assert re.search(r"Key: access-key-migration:workload-boundary\n\s+Value: !If \[UseOwnBoundary", REM)
    # "protected" is set by the customer and only denied in the template; the code never sets or reads it.
    assert '"aws:ResourceTag/access-key-migration:protected": "true"' in REM and "protected" not in used


def test_the_default_boundary_name_is_only_in_the_template_and_the_code_reads_it_from_the_tag():
    assert "ManagedPolicyName: AccessKeyMigrationWorkloadBoundary" in REM
    # The name may appear in messages, but the code never builds the boundary's ARN itself.
    hard = [f for f, t in SRC.items() if "policy/AccessKeyMigrationWorkloadBoundary" in t]
    assert hard == [], hard


def test_customer_role_names_and_prefix_defaults_match_the_code_and_cdk_settings():
    cfg = SRC["src/akm_common/config.py"]
    for key, tpl, default in (("discoveryRoleName", DISC, "AccessKeyMigrationDiscoveryRole"),
                              ("remediationRoleName", REM, "AccessKeyMigrationRemediationRole")):
        assert _param_default(tpl, "RoleName") == default == CDK[key], key
        assert f'"{default}"' in cfg, key
    assert "RoleName: AccessKeyMigrationPolicyGenerationRole" in DISC
    assert CDK["policyGenerationRoleName"] == "AccessKeyMigrationPolicyGenerationRole"
    assert '"AccessKeyMigrationPolicyGenerationRole"' in cfg


def test_customer_roles_trust_only_the_listed_role_arns():
    # No name-based fallback: a role in the assistant's account that merely has a matching name cannot assume them.
    for tpl in (DISC, REM):
        assert "AccessKeyMigrationPrefix" not in tpl and "ArnLike: { \"aws:PrincipalArn\"" not in tpl
        assert 'ArnEquals: { "aws:PrincipalArn": !Ref AccessKeyMigrationRoleArns }' in tpl
    # The two remediation callers keep fixed names, so their ARNs do not change when the stack is updated.
    stack = _read("infra/lib/remediation-stack.ts")
    assert stack.count("roleName: `${cfg.prefix}-remediation-") == 2