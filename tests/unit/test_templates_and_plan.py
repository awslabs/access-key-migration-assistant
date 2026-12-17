# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
from remediation.templates import build_template, ecs_task_definition_revision
from remediation.policy_tools import (observed_actions_policy, summarize_policy, merge_policy_documents,
                                     add_observed_actions, iam_actions_for, action_covered,
                                     role_passing_calls, passrole_grants, passrole_resource_is_broad)
from remediation.plan_model import assemble_plan, normalize_target, apply_reviewed_policy
from fixtures import profile, usage, coverage, KEY

POLICY = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::payments/*"}]}


def test_observed_policy_drops_get_caller_identity_and_flags_wildcards():
    doc = observed_actions_policy(usage()["windows"]["180"]["actions"])
    actions = [a for s in doc["Statement"] for a in s["Action"]]
    assert actions == ["s3:GetObject", "s3:PutObject"]
    s = summarize_policy(doc)
    assert s["needs_review"] and s["statements_with_wildcard_resource"] == 1


def test_merge_policies():
    assert len(merge_policy_documents([POLICY, POLICY])["Statement"]) == 2


def test_ecs_template_trust_is_scoped():
    tpl, notes = build_template("ECS_TASK_ROLE", "abc123def456", POLICY, "111122223333", "us-east-1", {"short_name": "payments-api"})
    trust = tpl["Resources"]["AccessKeyMigrationRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]
    assert trust["Principal"]["Service"] == "ecs-tasks.amazonaws.com"
    assert trust["Condition"]["StringEquals"]["aws:SourceAccount"] == "111122223333"
    assert tpl["Resources"]["AccessKeyMigrationRole"]["Properties"]["Path"] == "/access-key-migration/"


def test_existing_role_gets_policy_only():
    tpl, _ = build_template("LAMBDA_EXECUTION_ROLE", "abc123def456", POLICY, "111122223333", "us-east-1", {"existing_role_name": "reporter-exec"})
    assert set(tpl["Resources"]) == {"AccessKeyMigrationPermissions"}
    assert tpl["Resources"]["AccessKeyMigrationPermissions"]["Properties"]["Roles"] == ["reporter-exec"]


def test_ec2_template_has_instance_profile():
    tpl, _ = build_template("EC2_INSTANCE_PROFILE", "abc123def456", POLICY, "111122223333", "us-east-1", {"short_name": "i-0abc"})
    assert "AccessKeyMigrationInstanceProfile" in tpl["Resources"]


def test_ecs_revision_strips_only_standard_credential_vars():
    td = {"taskDefinitionArn": "arn:td:1", "revision": 1, "status": "ACTIVE", "family": "payments",
          "containerDefinitions": [{"name": "app", "environment": [
              {"name": "AWS_ACCESS_KEY_ID", "value": KEY}, {"name": "LEGACY_KEY", "value": KEY}, {"name": "MODE", "value": "prod"}],
              "secrets": [{"name": "AWS_SECRET_ACCESS_KEY", "valueFrom": "arn:secret"}, {"name": "DB_PASSWORD", "valueFrom": "arn:db"}]}]}
    new, removed, custom = ecs_task_definition_revision(td, [KEY], "arn:role")
    env = {e["name"] for e in new["containerDefinitions"][0]["environment"]}
    assert env == {"LEGACY_KEY", "MODE"} and new["taskRoleArn"] == "arn:role"
    assert {r["name"] for r in removed} == {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}
    assert custom == [{"container": "app", "name": "LEGACY_KEY"}]
    assert "taskDefinitionArn" not in new and "revision" not in new


def test_normalize_target():
    t = normalize_target({"resource_arn": "arn:aws:ecs:us-east-1:111122223333:service/payments/payments-api"})
    assert (t["cluster"], t["service"], t["region"]) == ("payments", "payments-api", "us-east-1")
    t = normalize_target({"resource_arn": "arn:aws:lambda:eu-west-1:111122223333:function:legacy-reporter"})
    assert t["workload_class"] == "LAMBDA" and t["function_name"] == "legacy-reporter"


def test_assemble_plan_gates_block_unreviewed_policy():
    bundle = {"profile": profile(), "recommendation": {"label": "ACTIVE_DEPENDENCY_OBSERVED", "evidence_completeness": 85},
              "correlation": {"ip_matches": {"10.0.1.15": {"resource_arn": "arn:aws:ecs:us-east-1:111122223333:service/payments/payments-api"}}}}
    target = normalize_target({"resource_arn": "arn:aws:ecs:us-east-1:111122223333:service/payments/payments-api", "workload_class": "ECS_FARGATE"})
    detail = {"task_definition": {"taskDefinitionArn": "arn:td:1", "family": "payments", "containerDefinitions": [
        {"name": "app", "environment": [{"name": "AWS_ACCESS_KEY_ID", "value": KEY}]}]}}
    doc = observed_actions_policy(usage()["windows"]["180"]["actions"])
    plan = assemble_plan("abc123def456", "alice", bundle, target, doc, "observed", [], None, {"partition": "aws"}, detail)
    assert plan["pattern"] == "ECS_TASK_ROLE" and plan["status"] == "READY_FOR_REVIEW"
    gates = {g["name"]: g for g in plan["gates"]}
    assert not gates["POLICY_REVIEWED"]["passed"] and gates["NOT_ROOT_KEY"]["passed"]
    assert plan["consumers"][0]["match_rules"][0] == {"source_ips": ["10.0.1.15"]}
    assert plan["workload_change"]["removed_credential_entries"][0]["name"] == "AWS_ACCESS_KEY_ID"


def test_cloudtrail_event_names_map_to_iam_actions():
    assert iam_actions_for("s3.amazonaws.com", "ListObjectsV2") == ["s3:ListBucket"]
    assert iam_actions_for("s3.amazonaws.com", "HeadObject") == ["s3:GetObject"]
    assert iam_actions_for("lambda.amazonaws.com", "Invoke") == ["lambda:InvokeFunction"]
    assert iam_actions_for("lambda.amazonaws.com", "GetFunctionConfiguration20150331v2") == ["lambda:GetFunctionConfiguration"]
    assert iam_actions_for("sts.amazonaws.com", "GetCallerIdentity") == []
    assert iam_actions_for("dynamodb.amazonaws.com", "Query") == ["dynamodb:Query"]


def test_generated_policy_gets_missing_data_event_actions():
    # What Access Analyzer would return for an S3-heavy workload: management events only.
    generated = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::payments"}]}
    observed = [{"service": "s3.amazonaws.com", "action": "GetObject", "count": 900},
                {"service": "s3.amazonaws.com", "action": "PutObject", "count": 100},
                {"service": "s3.amazonaws.com", "action": "ListObjects", "count": 50},
                {"service": "sts.amazonaws.com", "action": "GetCallerIdentity", "count": 1}]
    doc, added = add_observed_actions(generated, observed)
    assert [a["action"] for a in added] == ["s3:GetObject", "s3:PutObject"]
    assert added[0]["from_events"] == ["s3.amazonaws.com:GetObject"] and added[0]["count"] == 900
    assert doc["Statement"][0] == generated["Statement"][0]  # generated statements kept as they are
    assert doc["Statement"][-1] == {"Sid": "ObservedNotGeneratedS3", "Effect": "Allow",
                                    "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "*"}
    assert summarize_policy(doc)["needs_review"]  # owner must scope the added actions


def test_covered_actions_are_not_added():
    generated = {"Statement": [{"Effect": "Allow", "Action": ["S3:Get*", "s3:PutObject"], "Resource": "*"},
                               {"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*"}]}
    assert action_covered("s3:GetObject", generated) and action_covered("s3:putobject", generated)
    assert not action_covered("s3:DeleteObject", generated)  # a Deny does not count as covered
    doc, added = add_observed_actions(generated, [{"service": "s3.amazonaws.com", "action": "GetObject", "count": 3}])
    assert added == [] and len(doc["Statement"]) == 2


def test_fallback_policy_uses_iam_action_names():
    doc = observed_actions_policy([{"service": "s3.amazonaws.com", "action": "ListObjectsV2", "count": 4},
                                   {"service": "lambda.amazonaws.com", "action": "Invoke", "count": 2}])
    actions = sorted(a for st in doc["Statement"] for a in st["Action"])
    assert actions == ["lambda:InvokeFunction", "s3:ListBucket"]


def test_reviewed_policy_refreshes_everything_derived_from_it():
    bundle = {"profile": profile(), "recommendation": {"label": "ACTIVE_DEPENDENCY_OBSERVED", "evidence_completeness": 85}, "correlation": {}}
    target = normalize_target({"resource_arn": "arn:aws:ecs:us-east-1:111122223333:service/payments/payments-api", "workload_class": "ECS_FARGATE"})
    detail = {"task_definition": {"taskDefinitionArn": "arn:td:1", "family": "payments", "containerDefinitions": [{"name": "app"}]}}
    draft, _ = add_observed_actions(POLICY, [{"service": "s3.amazonaws.com", "action": "ListBuckets", "count": 3}])
    plan = assemble_plan("abc123def456", "alice", bundle, target, draft, "generated", [], None, {"partition": "aws"}, detail)
    order = [g["name"] for g in plan["gates"]]
    assert not {g["name"]: g for g in plan["gates"]}["POLICY_REVIEWED"]["passed"]
    notes_before = list(plan["template_notes"])
    apply_reviewed_policy(plan, POLICY, [], "bob", "2026-11-17T11:00:00Z", no_new_access_result="PASS")
    gates = {g["name"]: g for g in plan["gates"]}
    assert gates["POLICY_REVIEWED"]["passed"] and [g["name"] for g in plan["gates"]] == order
    assert plan["policy_summary"]["actions"] == 1 and plan["blast_radius"]["permissions"]["actions"] == 1
    assert plan["policy_size_chars"] < 200 and plan["policy_reviewed_by"] == "bob"
    stmt = plan["cfn_template"]["Resources"]["AccessKeyMigrationPermissions"]["Properties"]["PolicyDocument"]["Statement"]
    assert stmt == POLICY["Statement"]
    assert all(n in plan["template_notes"] for n in notes_before)


def _ecs_plan(policy, nna):
    bundle = {"profile": profile(), "recommendation": {"label": "ACTIVE_DEPENDENCY_OBSERVED", "evidence_completeness": 85}, "correlation": {}}
    target = normalize_target({"resource_arn": "arn:aws:ecs:us-east-1:111122223333:service/payments/payments-api", "workload_class": "ECS_FARGATE"})
    detail = {"task_definition": {"taskDefinitionArn": "arn:td:1", "family": "payments", "containerDefinitions": [{"name": "app"}]}}
    return assemble_plan("abc123def456", "alice", bundle, target, policy, "generated", [], nna, {"partition": "aws"}, detail)


def _gate(plan, name):
    return {g["name"]: g for g in plan["gates"]}[name]


def test_review_uses_new_no_new_access_result_not_the_stale_one():
    # Case 1: FAIL at creation (added actions on Resource "*"), PASS once the owner scopes them.
    draft, _ = add_observed_actions(POLICY, [{"service": "s3.amazonaws.com", "action": "PutObject", "count": 3}])
    plan = _ecs_plan(draft, "FAIL")
    order = [g["name"] for g in plan["gates"]]
    assert not _gate(plan, "NO_NEW_ACCESS")["passed"]
    scoped = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "arn:aws:s3:::payments/*"}]}
    apply_reviewed_policy(plan, scoped, [], "bob", "2026-11-17T11:00:00Z", no_new_access_result="PASS")
    assert _gate(plan, "NO_NEW_ACCESS")["passed"] and plan["no_new_access"] == "PASS"
    assert [g["name"] for g in plan["gates"]] == order
    # Case 2: PASS at creation, FAIL once the owner widens the policy.
    plan = _ecs_plan(POLICY, "PASS")
    wide = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    apply_reviewed_policy(plan, wide, [], "bob", "2026-11-17T11:00:00Z", no_new_access_result="FAIL")
    assert not _gate(plan, "NO_NEW_ACCESS")["passed"] and _gate(plan, "POLICY_REVIEWED")["passed"]


def test_review_returns_blocked_plan_to_ready():
    plan = _ecs_plan(POLICY, "PASS")
    plan.update({"status": "BLOCKED", "blocked_gates": [{"name": "NO_NEW_ACCESS"}]})
    apply_reviewed_policy(plan, POLICY, [], "bob", "2026-11-17T11:00:00Z", no_new_access_result="PASS")
    assert plan["status"] == "READY_FOR_REVIEW" and plan["blocked_gates"] == []
    plan["status"] = "EXECUTING"
    apply_reviewed_policy(plan, POLICY, [], "bob", "2026-11-17T11:00:00Z", no_new_access_result="PASS")
    assert plan["status"] == "EXECUTING"  # only BLOCKED is reset


ROLE_PASSING = [{"service": "ec2.amazonaws.com", "action": "RunInstances", "count": 3},
                {"service": "s3.amazonaws.com", "action": "GetObject", "count": 50}]
SCOPED_PASSROLE = {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::111122223333:role/app-instance",
                   "Condition": {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}}


def _plan_with(actions, existing=None):
    bundle = {"profile": profile(), "recommendation": {"label": "ACTIVE_DEPENDENCY_OBSERVED", "evidence_completeness": 85},
              "correlation": {}, "usage": {"windows": {"180": {"actions": actions}}}}
    target = normalize_target({"resource_arn": "arn:aws:ecs:us-east-1:111122223333:service/payments/payments-api", "workload_class": "ECS_FARGATE"})
    detail = {"task_definition": {"taskDefinitionArn": "arn:td:1", "family": "payments", "containerDefinitions": [{"name": "app"}]}}
    return assemble_plan("abc123def456", "alice", bundle, target, POLICY, "generated", [], "PASS", {"partition": "aws"}, detail,
                         existing_policy=existing)


def _with(doc, *extra):
    return {"Version": "2012-10-17", "Statement": list(doc["Statement"]) + list(extra)}


def test_role_passing_calls_use_operation_names():
    calls = role_passing_calls([{"service": "lambda.amazonaws.com", "action": "CreateFunction20150331", "count": 2},
                                {"service": "glue.amazonaws.com", "action": "GetJob", "count": 9},  # read-type: left out
                                *ROLE_PASSING])
    assert calls == [{"operation": "ec2:RunInstances", "count": 3}, {"operation": "lambda:CreateFunction", "count": 2}]


def test_passrole_grants():
    explicit = passrole_grants({"Statement": [SCOPED_PASSROLE]})
    assert explicit["explicit"] and explicit["resources"] == [SCOPED_PASSROLE["Resource"]] and not explicit["any_resource"]
    admin = passrole_grants({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    assert admin["granted"] and not admin["explicit"] and admin["any_resource"]
    assert not passrole_grants(POLICY)["granted"] and passrole_grants(None)["checked"] is False


def test_passrole_gate_blocks_until_scoped_or_confirmed():
    plan = _plan_with(ROLE_PASSING)
    g = _gate(plan, "PASSROLE_COVERED")
    assert not g["passed"] and "ec2:RunInstances" in g["detail"]
    order = [x["name"] for x in plan["gates"]]
    star = dict(SCOPED_PASSROLE, Resource="*")
    apply_reviewed_policy(plan, _with(POLICY, star), [], "bob", "t1", no_new_access_result="PASS")
    assert not _gate(plan, "PASSROLE_COVERED")["passed"]  # PassRole on "*" is never accepted
    apply_reviewed_policy(plan, _with(POLICY, SCOPED_PASSROLE), [], "bob", "t2", no_new_access_result="PASS")
    assert _gate(plan, "PASSROLE_COVERED")["passed"] and [x["name"] for x in plan["gates"]] == order


def test_passrole_confirmation_covers_only_the_calls_it_saw():
    plan = _plan_with(ROLE_PASSING)
    apply_reviewed_policy(plan, POLICY, [], "bob", "t1", no_new_access_result="PASS", passrole_not_needed=True)
    g = _gate(plan, "PASSROLE_COVERED")
    assert g["passed"] and "bob confirmed" in g["detail"] and plan["passrole"]["ack"]["operations"] == ["ec2:RunInstances"]
    # A later scan shows a new role-passing call: the earlier confirmation no longer covers it.
    newer = {"calls": role_passing_calls(ROLE_PASSING + [{"service": "ecs.amazonaws.com", "action": "RunTask", "count": 1}])}
    apply_reviewed_policy(plan, POLICY, [], "bob", "t2", no_new_access_result="PASS", passrole_context=newer)
    assert not _gate(plan, "PASSROLE_COVERED")["passed"]


def test_explicit_grant_in_user_policy_blocks_but_wildcard_only_does_not():
    assert not _gate(_plan_with([], existing={"Statement": [SCOPED_PASSROLE]}), "PASSROLE_COVERED")["passed"]
    g = _gate(_plan_with([], existing={"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}), "PASSROLE_COVERED")
    assert g["passed"] and "broad policy" in g["detail"]
    assert _gate(_plan_with([{"service": "s3.amazonaws.com", "action": "PutObject", "count": 1}], existing=POLICY), "PASSROLE_COVERED")["passed"]



def _passrole(**stmt):
    return {"Effect": "Allow", "Action": "iam:PassRole", **stmt}


def test_broad_passrole_resources():
    broad = ["*", "arn:aws:iam::111122223333:role/*", "arn:aws:iam::*:role/*", "arn:aws:iam::*:role/app-instance",
             "arn:aws:iam::111122223333:*", "arn:aws:iam::111122223333:role/*/*", "arn:*"]
    scoped = ["arn:aws:iam::111122223333:role/app-instance", "arn:aws:iam::111122223333:role/app-*",
              "arn:aws:iam::111122223333:role/service-role/*"]
    assert [r for r in broad if not passrole_resource_is_broad(r)] == []
    assert [r for r in scoped if passrole_resource_is_broad(r)] == []


def test_passrole_gate_blocks_any_role_patterns():
    # The reviewed policy for a key that called ec2:RunInstances.
    cond = {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}
    cases = {
        "star": (_passrole(Resource="*"), False),
        "account role/* with condition": (_passrole(Resource="arn:aws:iam::111122223333:role/*", Condition=cond), False),
        "any account": (_passrole(Resource="arn:aws:iam::*:role/*"), False),
        "NotResource": (_passrole(NotResource="arn:aws:iam::111122223333:role/Admin"), False),
        "NotAction": ({"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"}, False),
        "exact ARN": (SCOPED_PASSROLE, True),
        "name prefix": (_passrole(Resource="arn:aws:iam::111122223333:role/app-*", Condition=cond), True),
        "StringLike service": (_passrole(Resource="arn:aws:iam::111122223333:role/app-instance",
                                         Condition={"StringLike": {"iam:PassedToService": "ec2.amazonaws.com"}}), True),
        # The receiving service must be named: these all leave the workload free to pick it.
        "exact ARN, no condition": (_passrole(Resource="arn:aws:iam::111122223333:role/app-instance"), False),
        "exact ARN, only aws:SourceAccount": (_passrole(Resource="arn:aws:iam::111122223333:role/app-instance",
                                                        Condition={"StringEquals": {"aws:SourceAccount": "111122223333"}}), False),
        "exact ARN, IfExists": (_passrole(Resource="arn:aws:iam::111122223333:role/app-instance",
                                          Condition={"StringEqualsIfExists": {"iam:PassedToService": "ec2.amazonaws.com"}}), False),
        "exact ARN, any service": (_passrole(Resource="arn:aws:iam::111122223333:role/app-instance",
                                             Condition={"StringLike": {"iam:PassedToService": "*"}}), False),
    }
    results = {}
    for label, (stmt, _) in cases.items():
        plan = _plan_with(ROLE_PASSING)
        apply_reviewed_policy(plan, _with(POLICY, stmt), [], "bob", "t1", no_new_access_result="PASS")
        g = _gate(plan, "PASSROLE_COVERED")
        results[label] = g["passed"]
        assert " on ." not in g["detail"]
    assert results == {label: want for label, (_, want) in cases.items()}


def test_notaction_that_excludes_passrole_does_not_grant_it():
    g = passrole_grants({"Statement": [{"Effect": "Allow", "NotAction": ["iam:*"], "Resource": "*"}]})
    assert not g["granted"]
    g = passrole_grants({"Statement": [{"Effect": "Allow", "NotAction": ["s3:*"], "Resource": "*"}]})
    assert g["granted"] and not g["explicit"] and g["any_resource"]


def test_lambda_customer_task_names_the_variables():
    from remediation.plan_model import lambda_customer_task
    ref = {"location": "environment:REPORTER_KEY_ID", "resource_arn": "arn:aws:lambda:us-east-1:111122223333:function:f"}
    one = lambda_customer_task([ref])
    assert one.endswith("then remove the environment variable REPORTER_KEY_ID.") and "variables ." not in one
    two = lambda_customer_task([ref, {**ref, "location": "environment:KEY2"}, ref])
    assert "environment variables REPORTER_KEY_ID, KEY2." in two
    none = lambda_customer_task([])
    assert "did not find where it is configured." in none and "variables ." not in none
    target = normalize_target({"resource_arn": ref["resource_arn"], "workload_class": "LAMBDA"})
    bundle = {"profile": profile(), "recommendation": {"label": "ACTIVE_DEPENDENCY_OBSERVED", "evidence_completeness": 85},
              "correlation": {"config_refs": [ref]}}
    plan = assemble_plan("abc123def456", "alice", bundle, target, POLICY, "generated", [], "PASS", {"partition": "aws"},
                         {"existing_role_name": "f-exec"})
    assert plan["customer_tasks"][0]["detail"] == one


def test_trust_allows():
    from remediation.policy_tools import trust_allows
    user = "arn:aws:iam::111122223333:user/payments"
    role = "arn:aws:iam::111122223333:role/service/reporter-exec"

    def doc(principal, effect="Allow", action="sts:AssumeRole"):
        return {"Version": "2012-10-17", "Statement": [{"Effect": effect, "Principal": principal, "Action": action}]}

    assert not trust_allows(doc({"AWS": user}), role, "111122223333")[0]
    assert trust_allows(doc({"AWS": [user, role]}), role, "111122223333")[0]
    assert trust_allows(doc({"AWS": "arn:aws:iam::111122223333:root"}), role, "111122223333")[0]
    assert trust_allows(doc({"AWS": "111122223333"}), role, "111122223333")[0]
    assert not trust_allows(doc({"Service": "lambda.amazonaws.com"}), role, "111122223333")[0]
    assert not trust_allows(doc({"AWS": role}, action="sts:TagSession"), role, "111122223333")[0]
    both = {"Statement": doc({"AWS": role})["Statement"] + doc({"AWS": role}, "Deny")["Statement"]}
    assert not trust_allows(both, role, "111122223333")[0]
    import json as _json
    assert trust_allows(_json.dumps(doc("*")), role, "111122223333")[0]


def test_lambda_plan_asks_for_the_trust_change_first():
    from remediation.plan_model import role_chain_tasks
    chains = [{"issuing_api": "AssumeRole", "role_arn": "arn:aws:iam::111122223333:role/reports", "in_scope": True,
               "sessions_issued": 4},
              {"issuing_api": "GetSessionToken", "role_arn": None, "sessions_issued": 1}]
    rc, tasks = role_chain_tasks({"chains": chains}, "arn:aws:iam::111122223333:role/f-exec")
    assert rc == [{"role_arn": "arn:aws:iam::111122223333:role/reports", "in_scope": True, "sessions_issued": 4}]
    assert tasks[0]["task"] == "Role trust" and "role/f-exec" in tasks[0]["detail"]
    assert "GetSessionToken" in tasks[1]["detail"]
    assert role_chain_tasks(None, "x") == ([], [])


def test_new_role_arn_matches_the_template():
    from remediation.templates import workload_role_arn, build_template
    target = {"short_name": "payments-api"}
    tpl, _ = build_template("ECS_TASK_ROLE", "abc123def456", POLICY, "111122223333", "us-east-1", target)
    name = tpl["Resources"]["AccessKeyMigrationRole"]["Properties"]["RoleName"]
    assert workload_role_arn("abc123def456", "111122223333", target) == f"arn:aws:iam::111122223333:role/access-key-migration/{name}"
    assert workload_role_arn("p", "1", {"existing_role_name": "x"}) == "arn:aws:iam::1:role/x"


def test_new_role_names_carry_the_lookup_prefix_once_and_keep_the_plan_id():
    from remediation.templates import new_role_name, ROLE_NAME_PREFIX
    assert ROLE_NAME_PREFIX == "access-key-migration-"
    assert new_role_name({"short_name": "payments-api"}, "abc123def456") == "access-key-migration-payments-api-abc123de"
    assert new_role_name({"short_name": "access-key-migration-demo-ecs-reporter"}, "d10cf231b6a9") == "access-key-migration-demo-ecs-reporter-d10cf231"
    assert new_role_name({}, "abc123def456") == "access-key-migration-workload-abc123de"
    assert new_role_name({"short_name": "access-key-migration-"}, "abc123def456") == "access-key-migration-workload-abc123de"
    long_name = new_role_name({"short_name": "a" * 100}, "abc123def456")
    assert len(long_name) == 64 and long_name.startswith("access-key-migration-a") and long_name.endswith("-abc123de")


def test_eks_plan_is_guidance_with_a_pod_identity_role():
    target = normalize_target({"resource_arn": "arn:aws:eks:us-east-1:111122223333:cluster/prod", "workload_class": "EC2"})
    assert target["workload_class"] == "EKS" and target["eks_cluster"] == "prod"
    bundle = {"profile": profile(), "recommendation": {"label": "ACTIVE_DEPENDENCY_OBSERVED", "evidence_completeness": 85},
              "correlation": {}, "usage": {}}
    plan = assemble_plan("abc123def456", "alice", bundle, target, POLICY, "generated", [], "PASS",
                         {"partition": "aws", "allowed_patterns": ["LAMBDA_EXECUTION_ROLE"]}, {})
    assert plan["pattern"] == "EKS_POD_IDENTITY_OR_IRSA"
    role = plan["cfn_template"]["Resources"]["AccessKeyMigrationRole"]["Properties"]
    st = role["AssumeRolePolicyDocument"]["Statement"][0]
    assert st["Principal"] == {"Service": "pods.eks.amazonaws.com"} and "sts:TagSession" in st["Action"]
    assert role["Path"] == "/access-key-migration/"
    gates = {g["name"]: g for g in plan["gates"]}
    assert not gates["SUPPORTED_PATTERN"]["passed"] and not gates["PATTERN_ENABLED"]["passed"]
    tasks = [t["task"] for t in plan["customer_tasks"]]
    assert "EKS: link the role" in tasks and "node role" in " ".join(t["detail"] for t in plan["customer_tasks"])
    assert plan["workload_change"]["type"] == "EKS_MANUAL" and plan["workload_role_arn"].endswith(role["RoleName"])


def test_lambda_plan_needs_the_execution_role_opted_in():
    target = normalize_target({"resource_arn": "arn:aws:lambda:us-east-1:111122223333:function:f", "workload_class": "LAMBDA"})
    bundle = {"profile": profile(), "recommendation": {"label": "ACTIVE_DEPENDENCY_OBSERVED", "evidence_completeness": 85},
              "correlation": {}, "usage": {}}
    view = {"partition": "aws", "allowed_patterns": ["LAMBDA_EXECUTION_ROLE"]}
    for opted, ok in ((True, True), (False, False)):
        plan = assemble_plan("abc123def456", "alice", bundle, target, POLICY, "generated", [], "PASS", view,
                             {"existing_role_name": "f-exec", "existing_role_opted_in": opted})
        gates = {g["name"]: g for g in plan["gates"]}
        assert gates["WORKLOAD_ROLE_OPTED_IN"]["passed"] is ok and gates["PATTERN_ENABLED"]["passed"]
    assert any("cannot undo the code change" in s for s in plan["rollback_steps"])


def test_ecs_and_ec2_plans_need_existing_roles_opted_in():
    bundle = {"profile": profile(), "recommendation": {"label": "ACTIVE_DEPENDENCY_OBSERVED", "evidence_completeness": 85},
              "correlation": {}, "usage": {}}
    view = {"partition": "aws", "allowed_patterns": ["ECS_TASK_ROLE", "EC2_INSTANCE_PROFILE"]}
    ec2 = normalize_target({"resource_arn": "arn:aws:ec2:us-east-1:111122223333:instance/i-0abc", "workload_class": "EC2"})
    plan = assemble_plan("abc123def456", "alice", bundle, ec2, POLICY, "generated", [], "PASS", view,
                         {"existing_role_name": "boot", "existing_role_arn": "arn:aws:iam::111122223333:role/boot",
                          "existing_role_opted_in": False, "association_id": "iip-assoc-1"})
    g = {x["name"]: x for x in plan["gates"]}
    assert plan["pattern"] == "EC2_INSTANCE_PROFILE" and not g["WORKLOAD_ROLE_OPTED_IN"]["passed"]
    assert plan["workload_change"]["type"] == "EC2_EXISTING_PROFILE" and plan["requires_code_change"]
    ecs = normalize_target({"resource_arn": "arn:aws:ecs:us-east-1:111122223333:service/c/s", "workload_class": "ECS_FARGATE"})
    td = {"taskDefinitionArn": "arn:td:1", "family": "s", "containerDefinitions": [{"name": "a", "secrets": [
        {"name": "AWS_ACCESS_KEY_ID", "valueFrom": "arn:secret:k::"}, {"name": "AWS_SECRET_ACCESS_KEY", "valueFrom": "arn:secret:s::"}]}]}
    plan = assemble_plan("abc123def456", "alice", bundle, ecs, POLICY, "generated", [], "PASS", view, {"task_definition": td})
    g = {x["name"]: x for x in plan["gates"]}
    assert g["WORKLOAD_ROLE_OPTED_IN"]["passed"] and g["PATTERN_ENABLED"]["passed"]  # new role under /access-key-migration/
    assert [r["name"] for r in plan["workload_change"]["removed_credential_entries"]] == ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"]
    assert plan["workload_change"]["task_definition_input"]["containerDefinitions"][0]["secrets"] == []
    assert not plan["requires_code_change"]
