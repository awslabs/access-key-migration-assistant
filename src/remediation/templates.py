# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""CloudFormation templates and workload changes per migration pattern (EC2, ECS, Lambda).

Templates are JSON (valid CloudFormation, no PyYAML needed in Lambda).
"""
import copy
import json
import re

from correlation.config_scan_model import CREDENTIAL_VAR_NAMES

_ECS_READONLY_FIELDS = ("taskDefinitionArn", "revision", "status", "requiresAttributes", "compatibilities",
                        "registeredAt", "registeredBy", "deregisteredAt")
_SAFE_RE = re.compile(r"[^A-Za-z0-9+=,.@_-]")


def safe_name(*parts, limit=64):
    return _SAFE_RE.sub("-", "-".join(p for p in parts if p))[:limit]


def _managed_policy(name, doc, roles, description):
    return {"Type": "AWS::IAM::ManagedPolicy", "Properties": {
        "ManagedPolicyName": name, "Path": "/access-key-migration/", "Description": description[:1000],
        "PolicyDocument": doc, "Roles": roles}}


def _role(name, service, doc_policy_ref, account, region, partition, boundary_arn, extra_condition=None):
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": account}, **(extra_condition or {})}}]}
    props = {"RoleName": name, "Path": "/access-key-migration/", "AssumeRolePolicyDocument": trust,
             "Description": "Created by Access Key Migration Assistant on AWS to replace a long-lived IAM user access key",
             "Tags": [{"Key": "access-key-migration:managed", "Value": "true"}]}
    if boundary_arn:
        props["PermissionsBoundary"] = boundary_arn
    return {"Type": "AWS::IAM::Role", "Properties": props}


ROLE_NAME_PREFIX = "access-key-migration-"


def new_role_name(target, plan_id):
    """access-key-migration-<workload>-<plan id>, at most 64 characters, the plan id never cut off.

    Always starts with "access-key-migration-": for a role that does not exist yet, IAM checks GetRole and GetInstanceProfile
    against role/<name> without the /access-key-migration/ path, so the remediation role allows those two lookups on
    role/access-key-migration-* and instance-profile/access-key-migration-*. A workload already named access-key-migration-... is not prefixed twice."""
    base = safe_name(target.get("short_name") or "workload")
    if base.startswith(ROLE_NAME_PREFIX):
        base = base[len(ROLE_NAME_PREFIX):]
    suffix = "-" + plan_id[:8]
    base = base[:64 - len(ROLE_NAME_PREFIX) - len(suffix)].strip("-") or "workload"
    return ROLE_NAME_PREFIX + base + suffix


def workload_role_arn(plan_id, account, target, partition="aws"):
    """The role the workload will run as after migration: its existing role, or the one the plan creates."""
    if target.get("existing_role_arn"):
        return target["existing_role_arn"]
    if target.get("existing_role_name"):
        return f"arn:{partition}:iam::{account}:role/{target['existing_role_name']}"
    return f"arn:{partition}:iam::{account}:role/access-key-migration/{new_role_name(target, plan_id)}"


def passed_roles(pattern, plan_id, account, target, task_definition=None, partition="aws"):
    """Roles the run passes to a service (iam:PassRole).

    ECS: the task role (the existing one or the role the plan creates) and the task execution role, which the new task
    definition revision keeps. EC2 without a profile: the role the plan creates. Lambda keeps its execution role and
    an EC2 instance with a profile keeps its profile, so nothing is passed."""
    if pattern == "ECS_TASK_ROLE":
        out = [{"role_arn": workload_role_arn(plan_id, account, target, partition), "service": "ecs-tasks.amazonaws.com",
                "why": "task role"}]
        ex = (task_definition or {}).get("executionRoleArn")
        if ex:
            if ":role/" not in ex:  # a role name, not an ARN
                ex = f"arn:{partition}:iam::{account}:role/{ex}"
            out.append({"role_arn": ex, "service": "ecs-tasks.amazonaws.com", "why": "task execution role"})
        return out
    if pattern == "EC2_INSTANCE_PROFILE" and not target.get("existing_role_name"):
        return [{"role_arn": workload_role_arn(plan_id, account, target, partition), "service": "ec2.amazonaws.com",
                 "why": "instance profile role"}]
    return []


def creates_role(template):
    return "AccessKeyMigrationRole" in ((template or {}).get("Resources") or {})


def template_boundary(template):
    role = ((template or {}).get("Resources") or {}).get("AccessKeyMigrationRole") or {}
    return (role.get("Properties") or {}).get("PermissionsBoundary")


def build_template(pattern, plan_id, policy_doc, account, region, target, partition="aws", boundary_arn=None):
    """Return (template_dict, notes). `target` describes the existing workload."""
    desc = f"Access Key Migration Assistant on AWS plan {plan_id}: replace IAM user access key with temporary role credentials ({pattern})"
    res, outputs, notes = {}, {}, []
    policy_name = safe_name("access-key-migration", plan_id)
    existing_role = target.get("existing_role_name")
    if pattern == "EKS_POD_IDENTITY_OR_IRSA":
        # A role for one pod's service account via EKS Pod Identity. Never the node role: every pod on the node
        # could use it. Access Key Migration Assistant does not deploy this; the customer deploys it and links it to the service account.
        role_name = new_role_name(target, plan_id)
        trust = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "pods.eks.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
            "Condition": {"StringEquals": {"aws:SourceAccount": account}}}]}
        props = {"RoleName": role_name, "Path": "/access-key-migration/", "AssumeRolePolicyDocument": trust,
                 "Description": "Created for EKS Pod Identity to replace a long-lived IAM user access key",
                 "Tags": [{"Key": "access-key-migration:managed", "Value": "true"}]}
        if boundary_arn:
            props["PermissionsBoundary"] = boundary_arn
        res["AccessKeyMigrationRole"] = {"Type": "AWS::IAM::Role", "Properties": props}
        res["AccessKeyMigrationPermissions"] = _managed_policy(policy_name, policy_doc, [{"Ref": "AccessKeyMigrationRole"}], desc)
        outputs["RoleArn"] = {"Value": {"Fn::GetAtt": ["AccessKeyMigrationRole", "Arn"]}}
        outputs["RoleName"] = {"Value": {"Ref": "AccessKeyMigrationRole"}}
        outputs["PolicyArn"] = {"Value": {"Ref": "AccessKeyMigrationPermissions"}}
        notes.append(f"Template for your team to deploy: role '{role_name}' under /access-key-migration/, trusted by EKS Pod "
                     "Identity (pods.eks.amazonaws.com). Access Key Migration Assistant does not deploy it and never changes the node role.")
        return {"AWSTemplateFormatVersion": "2010-09-09", "Description": desc[:1024], "Resources": res,
                "Outputs": outputs}, notes
    if existing_role:
        res["AccessKeyMigrationPermissions"] = _managed_policy(policy_name, policy_doc, [existing_role], desc)
        outputs["RoleName"] = {"Value": existing_role}
        notes.append(f"Attaches a new managed policy to the workload's existing role '{existing_role}'.")
    else:
        role_name = new_role_name(target, plan_id)
        if pattern == "ECS_TASK_ROLE":
            service = "ecs-tasks.amazonaws.com"
            cond = {"ArnLike": {"aws:SourceArn": f"arn:{partition}:ecs:{region}:{account}:*"}}
        elif pattern == "EC2_INSTANCE_PROFILE":
            service, cond = "ec2.amazonaws.com", None
        elif pattern == "LAMBDA_EXECUTION_ROLE":
            service, cond = "lambda.amazonaws.com", None
        else:
            raise ValueError(f"Unsupported pattern {pattern}")
        res["AccessKeyMigrationRole"] = _role(role_name, service, None, account, region, partition, boundary_arn, cond)
        mp = _managed_policy(policy_name, policy_doc, [{"Ref": "AccessKeyMigrationRole"}], desc)
        res["AccessKeyMigrationPermissions"] = mp
        outputs["RoleArn"] = {"Value": {"Fn::GetAtt": ["AccessKeyMigrationRole", "Arn"]}}
        outputs["RoleName"] = {"Value": {"Ref": "AccessKeyMigrationRole"}}
        if pattern == "EC2_INSTANCE_PROFILE":
            res["AccessKeyMigrationInstanceProfile"] = {"Type": "AWS::IAM::InstanceProfile", "Properties": {
                "InstanceProfileName": role_name, "Path": "/access-key-migration/", "Roles": [{"Ref": "AccessKeyMigrationRole"}]}}
            outputs["InstanceProfileArn"] = {"Value": {"Fn::GetAtt": ["AccessKeyMigrationInstanceProfile", "Arn"]}}
            outputs["InstanceProfileName"] = {"Value": {"Ref": "AccessKeyMigrationInstanceProfile"}}
        notes.append(f"Creates role '{role_name}' under path /access-key-migration/ trusted by {service}.")
    outputs["PolicyArn"] = {"Value": {"Ref": "AccessKeyMigrationPermissions"}}
    tpl = {"AWSTemplateFormatVersion": "2010-09-09", "Description": desc[:1024], "Resources": res, "Outputs": outputs}
    return tpl, notes


def ecs_task_definition_revision(task_def, key_ids, task_role_arn=None):
    """New task definition input with a task role and AWS credential variables removed.

    Only the standard AWS_* credential variables are removed automatically: the SDK reads them
    implicitly, and they take precedence over container credentials. Custom-named variables
    holding the key need an application change and are reported, not removed.
    """
    td = copy.deepcopy(task_def)
    for f in _ECS_READONLY_FIELDS:
        td.pop(f, None)
    if task_role_arn:
        td["taskRoleArn"] = task_role_arn
    removed, needs_code_change = [], []
    for c in td.get("containerDefinitions", []):
        keep = []
        for e in c.get("environment", []) or []:
            name, value = e.get("name", ""), str(e.get("value", ""))
            if name.upper() in CREDENTIAL_VAR_NAMES:
                removed.append({"container": c.get("name"), "kind": "environment", "name": name})
            else:
                if any(k in value for k in key_ids):
                    needs_code_change.append({"container": c.get("name"), "name": name})
                keep.append(e)
        if "environment" in c:
            c["environment"] = keep
        skeep = []
        for s in c.get("secrets", []) or []:
            if (s.get("name") or "").upper() in CREDENTIAL_VAR_NAMES:
                removed.append({"container": c.get("name"), "kind": "secret", "name": s.get("name"),
                                "value_from": s.get("valueFrom")})
            else:
                skeep.append(s)
        if "secrets" in c:
            c["secrets"] = skeep
    return td, removed, needs_code_change


def without_environment_values(task_def_input):
    """Copy of a task definition (input) with every container environment variable's value removed; names stay.

    Plans store this, not the values: environment variables often hold passwords and tokens, and every dashboard
    user can read a plan. The run rebuilds the real revision from the task definition the plan was reviewed for
    (steps.update_workload)."""
    out = copy.deepcopy(task_def_input or {})
    for c in out.get("containerDefinitions", []) or []:
        if "environment" in c:
            c["environment"] = [{"name": e.get("name", "")} for e in c.get("environment") or []
                                if isinstance(e, dict)]
    return out


def task_role_arn_placeholder():
    return "${AccessKeyMigrationRole.Arn}"


def render_preview(template):
    return json.dumps(template, indent=2, sort_keys=False)
