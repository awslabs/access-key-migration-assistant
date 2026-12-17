# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""revise_policy re-runs CheckNoNewAccess against the user's current policies (AWS calls stubbed)."""
from remediation import planner
from remediation.plan_model import assemble_plan, normalize_target
from fixtures import profile

USER_POLICY = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "arn:aws:s3:::payments/*"}]}


def _pairs(doc):
    out = set()
    for st in doc["Statement"]:
        acts = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
        res = st["Resource"] if isinstance(st["Resource"], list) else [st["Resource"]]
        out |= {(a, r) for a in acts for r in res}
    return out


def fake_check(aa, new_doc, existing_doc):
    """Stand-in for CheckNoNewAccess: PASS only if every action/resource pair is already granted."""
    return "PASS" if _pairs(new_doc) <= _pairs(existing_doc) else "FAIL"


class Settings:
    table_name, audit_table_name, home_region, partition = "t", "a", "us-east-1", "aws"


def _plan(policy, nna):
    bundle = {"profile": profile(), "recommendation": {"label": "ACTIVE_DEPENDENCY_OBSERVED", "evidence_completeness": 85}, "correlation": {}}
    target = normalize_target({"resource_arn": "arn:aws:ecs:us-east-1:111122223333:service/payments/payments-api", "workload_class": "ECS_FARGATE"})
    return assemble_plan("abc123def456", "alice", bundle, target, policy, "generated", [], nna, {"partition": "aws"},
                         {"task_definition": {"taskDefinitionArn": "arn:td:1", "family": "payments", "containerDefinitions": [{"name": "app"}]}})


def _stub(monkeypatch):
    monkeypatch.setattr(planner, "discovery_session", lambda *a, **k: None)
    monkeypatch.setattr(planner, "client", lambda *a, **k: None)
    monkeypatch.setattr(planner, "validate_policy", lambda aa, doc: [])
    monkeypatch.setattr(planner, "existing_user_policy", lambda iam, name, prof: USER_POLICY)
    monkeypatch.setattr(planner, "check_no_new_access", fake_check)
    monkeypatch.setattr(planner.store, "key_bundle", lambda table, key: {"profile": profile()})


def _nna(plan):
    return {g["name"]: g for g in plan["gates"]}["NO_NEW_ACCESS"]


def test_scoping_the_added_actions_clears_a_failed_check(monkeypatch):
    _stub(monkeypatch)
    star = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": "*"}]}
    plan = _plan(star, fake_check(None, star, USER_POLICY))
    assert plan["no_new_access"] == "FAIL" and not _nna(plan)["passed"]
    plan["status"] = "BLOCKED"
    planner.revise_policy(plan, USER_POLICY, "bob@example.com", Settings)
    assert plan["no_new_access"] == "PASS" and _nna(plan)["passed"] and plan["status"] == "READY_FOR_REVIEW"


def test_widening_the_policy_fails_a_check_that_passed(monkeypatch):
    _stub(monkeypatch)
    plan = _plan(USER_POLICY, "PASS")
    wide = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    planner.revise_policy(plan, wide, "bob@example.com", Settings)
    assert plan["no_new_access"] == "FAIL" and not _nna(plan)["passed"]


def test_review_records_passrole_confirmation_for_current_calls(monkeypatch):
    _stub(monkeypatch)
    usage = {"windows": {"180": {"actions": [{"service": "ec2.amazonaws.com", "action": "RunInstances", "count": 2}]}}}
    monkeypatch.setattr(planner.store, "key_bundle", lambda table, key: {"profile": profile(), "usage": usage})
    plan = _plan(USER_POLICY, "PASS")  # created before the scan saw RunInstances
    planner.revise_policy(plan, USER_POLICY, "bob@example.com", Settings)
    gate = {g["name"]: g for g in plan["gates"]}["PASSROLE_COVERED"]
    assert not gate["passed"] and plan["passrole"]["calls"] == [{"operation": "ec2:RunInstances", "count": 2}]
    planner.revise_policy(plan, USER_POLICY, "bob@example.com", Settings, passrole_not_needed=True)
    gate = {g["name"]: g for g in plan["gates"]}["PASSROLE_COVERED"]
    assert gate["passed"] and plan["passrole"]["ack"]["by"] == "bob@example.com"


def test_generation_window_follows_key_age_and_shrinks_on_quota_errors(monkeypatch):
    assert planner.generation_days(180) == 90 and planner.generation_days(30) == 30
    assert planner.generation_days(180, 0) == 1 and planner.generation_days(180, 12) == 13
    assert [planner.shorter_window(d) for d in (90, 30, 10, 3, 1)] == [30, 10, 3, 1, None]
    quota = {"code": "SERVICE_QUOTA_EXCEEDED_ERROR",
             "message": "CloudTrail log files processed per policy generation limit exceeded.  Please fix before trying again."}
    started = []

    class AA:
        def get_generated_policy(self, **kw):
            done = len(started) >= 2
            return {"jobDetails": {"status": "SUCCEEDED" if done else "FAILED", **({} if done else {"jobError": quota})},
                    "generatedPolicyResult": {"generatedPolicies": []}}

        def start_policy_generation(self, **kw):
            d = kw["cloudTrailDetails"]
            started.append(round((d["endTime"] - d["startTime"]).total_seconds() / 86400))
            return {"jobId": f"job-{len(started)}"}

    class S:
        table_name, home_region, partition, trail_arn = "t", "us-east-1", "aws", "arn:aws:cloudtrail:us-east-1:111122223333:trail/t"
        policy_generation_role_name = "AccessKeyMigrationPolicyGenerationRole"

    saved = {}
    monkeypatch.setattr(planner, "discovery_session", lambda *a, **k: None)
    monkeypatch.setattr(planner, "client", lambda *a, **k: AA())
    monkeypatch.setattr(planner.store, "key_bundle", lambda t, k: {"profile": profile(age_days=200)})
    monkeypatch.setattr(planner.store, "put", lambda t, pk, sk, item: saved.update({sk: item}))
    ctx = {"key_id": "K", "account_id": "111122223333", "plan_id": "abc123def456",
           "generation": {"status": "IN_PROGRESS", "job_id": "job-0", "days": 90, "attempts": 3, "retries": []}}
    ctx = planner.check_generation(ctx, S)          # 90 days hit the quota: retried with 30
    g = ctx["generation"]
    assert g["status"] == "IN_PROGRESS" and g["days"] == 30 and g["job_id"] == "job-1" and started == [30]
    assert g["retries"][0]["days"] == 90 and "limit exceeded" in g["retries"][0]["reason"]
    ctx = planner.check_generation(ctx, S)          # 30 days too: retried with 10
    assert ctx["generation"]["days"] == 10 and started == [30, 10]
    ctx = planner.check_generation(ctx, S)          # 10 days succeeds
    assert ctx["generation"]["status"] == "SUCCEEDED" and len(ctx["generation"]["retries"]) == 2 and "GENERATED" in saved


def test_check_no_new_access_reports_why_it_did_not_run(monkeypatch):
    monkeypatch.setattr(planner, "warn", lambda *a, **k: None)
    class AA:
        def __init__(self, err=None): self.err = err
        def check_no_new_access(self, **kw):
            if self.err:
                resp = {"Error": {"Code": self.err, "Message": "x"}}
                e = planner.ClientError(resp, "CheckNoNewAccess")
                e.response = resp
                raise e
            return {"result": "PASS"}
    new = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "*"}]}
    assert planner.check_no_new_access(AA(), new, USER_POLICY) == "PASS"
    assert planner.check_no_new_access(AA("ValidationException"), new, USER_POLICY) == "ERROR:ValidationException"
    assert planner.check_no_new_access(AA(), new, {"Version": "2012-10-17", "Statement": []}) == "NO_EXISTING_POLICY"
    big = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                                                   "Resource": "arn:aws:s3:::" + "x" * planner.MAX_EXISTING_POLICY_CHARS}]}
    assert planner.check_no_new_access(AA(), new, big) == "TOO_LARGE"


def test_a_second_plan_waits_for_access_analyzer_instead_of_falling_back(monkeypatch):
    """Access Analyzer runs one policy generation at a time; in the sandbox a second plan silently used observed
    actions only (it waits for its turn)."""
    busy = {"n": 2}

    def quota_error():
        resp = {"Error": {"Code": "ServiceQuotaExceededException", "Message": "busy"}}
        err = planner.ClientError(resp, "StartPolicyGeneration")  # botocore's ClientError, as planner catches it
        err.response = resp
        return err

    class AA:
        def start_policy_generation(self, **kw):
            if busy["n"] > 0:
                busy["n"] -= 1
                raise quota_error()
            return {"jobId": "job-q"}

    class S:
        table_name, home_region, partition, trail_arn = "t", "us-east-1", "aws", "arn:aws:cloudtrail:us-east-1:111122223333:trail/t"
        policy_generation_role_name = "AccessKeyMigrationPolicyGenerationRole"
        windows = [30, 90, 180]

    monkeypatch.setattr(planner, "discovery_session", lambda *a, **k: None)
    monkeypatch.setattr(planner, "client", lambda *a, **k: AA())
    monkeypatch.setattr(planner, "warn", lambda *a, **k: None)
    monkeypatch.setattr(planner.store, "key_bundle", lambda t, k: {"profile": profile(age_days=200)})
    ctx = planner.start_generation({"key_id": "K", "plan_id": "abc123def456"}, S)
    g = ctx["generation"]
    assert g["status"] == "IN_PROGRESS" and g["job_id"] is None and g["queued"]
    ctx = planner.check_generation(ctx, S)          # still busy
    assert ctx["generation"]["job_id"] is None and ctx["generation"]["status"] == "IN_PROGRESS"
    ctx = planner.check_generation(ctx, S)          # its turn
    assert ctx["generation"]["job_id"] == "job-q" and ctx["generation"]["status"] == "IN_PROGRESS"
    # Gives up after the queue limit, with a reason the plan page shows.
    busy["n"] = 10 ** 6
    ctx = {"key_id": "K", "account_id": "1", "plan_id": "p", "generation": {"status": "IN_PROGRESS", "job_id": None,
                                                                          "days": 90, "attempts": planner.MAX_QUEUE_CHECKS}}
    g = planner.check_generation(ctx, S)["generation"]
    assert g["status"] == "FAILED" and "busy with another plan" in g["reason"]
