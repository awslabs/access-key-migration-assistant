# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
from remediation import gates as G
from fixtures import profile


def test_callers_accounted():
    callers = [{"source_ip": "10.0.1.15", "user_agent": "Boto3 exec-env/AWS_ECS_FARGATE", "ua": {"exec_env": "AWS_ECS_FARGATE"}, "count": 5},
               {"source_ip": "203.0.113.7", "user_agent": "aws-cli/2.15", "ua": {}, "count": 1}]
    consumers = [{"consumer_id": "svc", "match_rules": [{"exec_env_prefix": "AWS_ECS_FARGATE"}]}]
    g = G.callers_accounted(callers, consumers)
    assert not g["passed"] and g["unaccounted"][0]["source_ip"] == "203.0.113.7"
    consumers.append({"consumer_id": "laptop", "match_rules": [{"source_cidrs": ["203.0.113.0/24"], "user_agent_contains": ["aws-cli"]}]})
    assert G.callers_accounted(callers, consumers)["passed"]


def test_empty_rule_never_matches():
    assert G.caller_accounted({"source_ip": "1.1.1.1"}, [{"consumer_id": "x", "match_rules": [{}]}]) is None


def test_key_slot_and_sod_and_writes():
    assert not G.two_key_room(profile(sibling_key_ids=["AKIAXXXXXXXXXXXXXXXX"]))["passed"]
    assert G.two_key_room(profile())["passed"]
    assert not G.separation_of_duties("alice", "alice")["passed"] and G.separation_of_duties("alice", "bob", "s1", "s2")["passed"]
    assert not G.writes_enabled(False)["passed"]


def test_policy_gates():
    assert not G.policy_findings([{"findingType": "SECURITY_WARNING"}])["passed"]
    assert G.policy_findings([{"findingType": "SUGGESTION"}])["passed"]
    assert not G.policy_reviewed({"resource_placeholders": 2, "needs_review": True}, True)["passed"]
    assert not G.policy_reviewed({"resource_placeholders": 0, "needs_review": True}, False)["passed"]
    assert G.policy_reviewed({"resource_placeholders": 0, "needs_review": True}, True)["passed"]
    assert G.no_new_access("PASS")["passed"] and not G.no_new_access("FAIL")["passed"]
    # A check that did not run never passes. Only TOO_LARGE is non-blocking (shown, owner compares manually).
    too_large = G.no_new_access("TOO_LARGE")
    assert not too_large["passed"] and too_large["blocking"] is False
    for r in ("ERROR:ValidationException", "NO_EXISTING_POLICY", None):
        g = G.no_new_access(r)
        assert not g["passed"] and g["blocking"] is True, r
    assert "ValidationException" in G.no_new_access("ERROR:ValidationException")["detail"]


def test_health_and_quiet():
    assert not G.healthy([{"name": "a", "state": "ALARM"}])["passed"]
    assert G.healthy([{"name": "a", "state": "OK"}], {"healthy": True})["passed"]
    assert not G.old_key_quiet([{"event_name": "GetObject"}])["passed"]
    assert G.all_passed([G.gate("a", True, ""), G.gate("b", False, "", blocking=False)])


def test_healthy_fails_on_alarms_that_watch_nothing():
    ok = {"name": "ok", "state": "OK"}
    assert not G.healthy([ok, {"name": "typo", "state": "MISSING"}])["passed"]
    assert "no data" in G.healthy([{"name": "new", "state": "INSUFFICIENT_DATA"}])["detail"]
    assert not G.healthy([], require_signal=True)["passed"]
    assert G.healthy([])["passed"]  # rotation still allows no alarms
    m = {"function": "f", "since": "t", "errors": 0, "invocations": 3}
    assert G.healthy([], metrics=m, require_signal=True)["passed"]
    assert not G.healthy([ok], metrics={**m, "errors": 2})["passed"]
    assert not G.healthy([], metrics={**m, "invocations": 0, "require_invocations": True})["passed"]
    assert G.healthy([], metrics={**m, "invocations": 0})["passed"]
    assert not G.healthy([], metrics={"function": "f", "error": "AccessDenied"})["passed"]


def test_health_signals_needs_something_watching():
    assert G.health_signals("LAMBDA_EXECUTION_ROLE", [], None)["passed"]  # the function's own metrics
    assert not G.health_signals("ECS_TASK_ROLE", [], None)["passed"]
    assert G.health_signals("ECS_TASK_ROLE", [], "arn:aws:lambda:us-east-1:1:function:hc")["passed"]
    assert not G.health_signals("ECS_TASK_ROLE", ["a"], None, [{"name": "a", "state": "MISSING"}])["passed"]


def test_role_trust_gate():
    assert G.role_trust([])["passed"]
    no = {"role_arn": "r", "checked": True, "trusted": False, "reason": "x"}
    assert not G.role_trust([no])["passed"]
    g = G.role_trust([{"role_arn": "other", "checked": False, "reason": "outside"}])
    assert g["passed"] and not g["blocking"]


def test_pattern_enabled_and_one_plan_per_key():
    assert G.pattern_enabled("LAMBDA_EXECUTION_ROLE", ["LAMBDA_EXECUTION_ROLE"])["passed"]
    g = G.pattern_enabled("EC2_INSTANCE_PROFILE", ["LAMBDA_EXECUTION_ROLE"])
    assert not g["passed"] and "LAMBDA_EXECUTION_ROLE" in g["detail"]
    assert not G.pattern_enabled("LAMBDA_EXECUTION_ROLE", [])["passed"]
    assert G.one_plan_per_key([])["passed"]
    assert "p1" in G.one_plan_per_key([{"plan_id": "p1"}])["detail"]


def test_workload_role_opted_in():
    assert G.workload_role_opted_in(None, None)["passed"]
    assert G.workload_role_opted_in("f-exec", True)["passed"]
    assert "access-key-migration:remediation-allowed" in G.workload_role_opted_in("f-exec", False)["detail"]
    assert not G.workload_role_opted_in("f-exec", None)["passed"]


def test_eks_is_never_a_supported_automated_pattern():
    g = G.supported_pattern("EKS")
    assert not g["passed"] and "Pod Identity" in g["detail"]
