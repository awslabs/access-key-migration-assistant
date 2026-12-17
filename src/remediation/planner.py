# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Plan-generation workflow steps (read-only; no customer resources are changed)."""
import json
import uuid
from datetime import timedelta

from botocore.exceptions import ClientError

from akm_common import audit, store
from akm_common.aws import discovery_session, client
from akm_common.config import Settings
from akm_common.log import warn
from akm_common.timeutil import utcnow, iso
from correlation.network_model import eks_cluster_from_tags
from remediation.aws_ops import role_boundary, workload_boundary
from remediation.plan_model import apply_reviewed_policy, assemble_plan, normalize_target
from remediation.policy_tools import (add_observed_actions, denied_only_actions, describe_policy_source,
                                     describe_scoping, drop_denied_only, merge_policy_documents,
                                     observed_actions, observed_actions_policy, passrole_grants, role_passing_calls,
                                     scope_to_existing_access)

MAX_EXISTING_POLICY_CHARS = 60000


def _settings_view(s, boundary_arn=None):
    return {"partition": s.partition, "observation_window_days": s.observation_window_days,
            "permissions_boundary_arn": boundary_arn, "allowed_patterns": list(s.allowed_patterns),
            "prefix": getattr(s, "prefix", "access-key-migration")}


# Access Analyzer stops a policy generation that would read more CloudTrail log files than its quota allows.
# Busy trails (for example with S3 data events for every bucket) hit it over 90 days; a shorter window still
# covers recent use, so the job is retried with fewer days.
GENERATION_WINDOWS = (90, 30, 10, 3, 1)
MAX_GENERATION_RETRIES = 4
# Access Analyzer allows one policy generation job at a time per account; a second plan waits for its turn.
QUEUE_CODES = ("ServiceQuotaExceededException", "ConflictException")
MAX_QUEUE_CHECKS = 60  # 30 s apart: 30 minutes


def generation_days(max_days, key_age_days=None):
    """Days of CloudTrail to analyse: at most 90 (the service limit), the longest evidence window, and the key's age
    (logs from before the key existed cannot contain its calls)."""
    days = min(90, int(max_days))
    if key_age_days is not None:
        days = min(days, max(1, int(key_age_days) + 1))
    return days


def shorter_window(days):
    """Next window to try after a log-file quota failure, or None if none is shorter."""
    for d in GENERATION_WINDOWS:
        if d < days:
            return d
    return None


def is_log_file_quota_error(job_error):
    e = job_error or {}
    return e.get("code") == "SERVICE_QUOTA_EXCEEDED_ERROR" or "limit exceeded" in (e.get("message") or "").lower()


def _start_job(aa, prof, s, days, now):
    r = aa.start_policy_generation(
        policyGenerationDetails={"principalArn": prof["user_arn"]},
        cloudTrailDetails={"trails": [{"cloudTrailArn": s.trail_arn, "allRegions": True}],
                           "accessRole": f"arn:{s.partition}:iam::{prof['account_id']}:role/{s.policy_generation_role_name}",
                           "startTime": now - timedelta(days=days), "endTime": now})
    return r["jobId"]


def start_generation(ctx, s):
    bundle = store.key_bundle(s.table_name, ctx["key_id"])
    prof = bundle["profile"]
    ctx["account_id"] = prof["account_id"]
    ctx["plan_id"] = ctx.get("plan_id") or uuid.uuid4().hex[:12]
    if not s.trail_arn:
        ctx["generation"] = {"status": "SKIPPED", "reason": "AKM_TRAIL_ARN not configured"}
        return ctx
    sess = discovery_session(prof["account_id"], s, "policygen")
    aa = client(sess, "accessanalyzer", s.home_region)
    now = utcnow()
    days = generation_days(max(s.windows), prof.get("age_days"))
    try:
        job_id = _start_job(aa, prof, s, days, now)
        ctx["generation"] = {"status": "IN_PROGRESS", "job_id": job_id, "days": days, "attempts": 0, "retries": []}
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code in QUEUE_CODES:
            # Access Analyzer runs one policy generation at a time: another plan's job is still running. Wait for a
            # turn (CheckGeneration retries the start every 30 s) instead of falling back to observed actions.
            warn("policy generation busy, queued", plan_id=ctx["plan_id"], error=code)
            ctx["generation"] = {"status": "IN_PROGRESS", "job_id": None, "queued": True, "days": days, "attempts": 0,
                                 "retries": [], "queued_reason": code}
        else:
            warn("policy generation failed to start", plan_id=ctx["plan_id"], error=code)
            ctx["generation"] = {"status": "FAILED", "reason": code}
    return ctx


def check_generation(ctx, s):
    g = ctx.get("generation") or {}
    if g.get("status") != "IN_PROGRESS":
        return ctx
    sess = discovery_session(ctx["account_id"], s, "policygen")
    aa = client(sess, "accessanalyzer", s.home_region)
    if not g.get("job_id"):  # queued behind another plan's generation job
        g["attempts"] = g.get("attempts", 0) + 1
        try:
            prof = store.key_bundle(s.table_name, ctx["key_id"])["profile"]
            g.update(job_id=_start_job(aa, prof, s, g.get("days") or 90, utcnow()), queued=False, waited_checks=g["attempts"],
                     attempts=0)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code not in QUEUE_CODES or g["attempts"] > MAX_QUEUE_CHECKS:
                g["status"] = "FAILED"
                g["reason"] = (f"Access Analyzer was busy with another plan's policy generation for "
                               f"{g['attempts'] * 30 // 60} min" if code in QUEUE_CODES else code)
        ctx["generation"] = g
        return ctx
    r = aa.get_generated_policy(jobId=g["job_id"], includeResourcePlaceholders=True, includeServiceLevelTemplate=False)
    status = r["jobDetails"]["status"]
    g["attempts"] = g.get("attempts", 0) + 1
    if status == "SUCCEEDED":
        policies = [json.loads(p["policy"]) for p in r.get("generatedPolicyResult", {}).get("generatedPolicies", [])]
        store.put(s.table_name, f"PLAN#{ctx['plan_id']}", "GENERATED", {"policies": policies, "job_id": g["job_id"]})
        g["status"] = "SUCCEEDED"
    elif status in ("FAILED", "CANCELED"):
        err = r["jobDetails"].get("jobError") or {}
        shorter = shorter_window(g.get("days") or 90)
        retries = g.setdefault("retries", [])
        if status == "FAILED" and is_log_file_quota_error(err) and shorter and len(retries) < MAX_GENERATION_RETRIES:
            prof = store.key_bundle(s.table_name, ctx["key_id"])["profile"]
            retries.append({"job_id": g["job_id"], "days": g.get("days"), "reason": err.get("message")})
            try:
                g.update(job_id=_start_job(aa, prof, s, shorter, utcnow()), days=shorter, attempts=0)
            except ClientError as e:
                g["status"] = "FAILED"
                g["reason"] = e.response["Error"]["Code"]
        else:
            g["status"] = "FAILED"
            g["reason"] = err.get("message")
    elif g["attempts"] > 60:
        g["status"] = "FAILED"
        g["reason"] = "timed out waiting for policy generation"
    ctx["generation"] = g
    return ctx


def _policy_version_document(iam, arn):
    pol = iam.get_policy(PolicyArn=arn)["Policy"]
    return iam.get_policy_version(PolicyArn=arn, VersionId=pol["DefaultVersionId"])["PolicyVersion"]["Document"]


def _all(iam, op, key, **kw):
    """Every page of an IAM list call."""
    out = []
    for page in iam.get_paginator(op).paginate(**kw):
        out += page.get(key) or []
    return out


def existing_user_policy(iam, user_name, prof=None):
    """Everything the IAM user is allowed now, read live from IAM: its inline and attached policies and those of
    its groups, every page. The last scan's list (prof) is not used: a policy attached since then would be missed,
    and CheckNoNewAccess would compare against too little."""
    docs = []
    for name in _all(iam, "list_user_policies", "PolicyNames", UserName=user_name):
        docs.append(iam.get_user_policy(UserName=user_name, PolicyName=name)["PolicyDocument"])
    for ap in _all(iam, "list_attached_user_policies", "AttachedPolicies", UserName=user_name):
        docs.append(_policy_version_document(iam, ap["PolicyArn"]))
    for g in _all(iam, "list_groups_for_user", "Groups", UserName=user_name):
        group = g["GroupName"]
        for name in _all(iam, "list_group_policies", "PolicyNames", GroupName=group):
            docs.append(iam.get_group_policy(GroupName=group, PolicyName=name)["PolicyDocument"])
        for ap in _all(iam, "list_attached_group_policies", "AttachedPolicies", GroupName=group):
            docs.append(_policy_version_document(iam, ap["PolicyArn"]))
    docs = [json.loads(d) if isinstance(d, str) else d for d in docs]
    return merge_policy_documents(docs)


def role_opted_in(iam, role_arn):
    """True when the remediation role may attach a policy to this role: under /access-key-migration/ or tagged
    access-key-migration:remediation-allowed=true (customer-templates/remediation-role.yaml). None if it cannot be read."""
    if ":role/access-key-migration/" in role_arn:
        return True
    try:
        role = iam.get_role(RoleName=role_arn.rsplit("/", 1)[-1])["Role"]
    except ClientError:
        return None
    return {t["Key"]: t["Value"] for t in role.get("Tags", []) or []}.get("access-key-migration:remediation-allowed") == "true"


def workload_detail(sess, target):
    cls, region = target.get("workload_class"), target.get("region")
    out = {}
    if cls and cls.startswith("ECS"):
        ecs = client(sess, "ecs", region)
        svc = ecs.describe_services(cluster=target["cluster"], services=[target["service"]])["services"][0]
        td = ecs.describe_task_definition(taskDefinition=svc["taskDefinition"])["taskDefinition"]
        out["task_definition"] = td
        if td.get("taskRoleArn"):
            out["existing_role_name"] = td["taskRoleArn"].rsplit("/", 1)[-1]
            out["existing_role_arn"] = td["taskRoleArn"]
            out["existing_role_opted_in"] = role_opted_in(client(sess, "iam"), td["taskRoleArn"])
        if svc.get("launchType") == "FARGATE" and cls == "ECS":
            target["workload_class"] = "ECS_FARGATE"
    elif cls == "LAMBDA":
        fn = client(sess, "lambda", region).get_function_configuration(FunctionName=target["resource_arn"])
        out["existing_role_name"] = fn["Role"].rsplit("/", 1)[-1]
        out["existing_role_arn"] = fn["Role"]
        out["existing_role_opted_in"] = role_opted_in(client(sess, "iam"), fn["Role"])
    elif cls in ("EC2", "EKS") and target.get("instance_id"):
        ec2 = client(sess, "ec2", region)
        # An EKS node is never migrated as a plain EC2 server: its role is shared by every pod on the node.
        inst = [i for r in ec2.describe_instances(InstanceIds=[target["instance_id"]]).get("Reservations", [])
                for i in r.get("Instances", [])]
        cluster = eks_cluster_from_tags({t["Key"]: t["Value"] for t in (inst[0].get("Tags") if inst else []) or []})
        if cls == "EKS" or cluster:
            return {"eks_cluster": cluster or target.get("eks_cluster")}
        assoc = ec2.describe_iam_instance_profile_associations(
            Filters=[{"Name": "instance-id", "Values": [target["instance_id"]]},
                     {"Name": "state", "Values": ["associated"]}]).get("IamInstanceProfileAssociations", [])
        if assoc:
            prof_name = assoc[0]["IamInstanceProfile"]["Arn"].rsplit("/", 1)[-1]
            roles = client(sess, "iam").get_instance_profile(InstanceProfileName=prof_name)["InstanceProfile"]["Roles"]
            out["association_id"] = assoc[0]["AssociationId"]
            if roles:
                out["existing_role_name"] = roles[0]["RoleName"]
                out["existing_role_arn"] = roles[0]["Arn"]
                out["existing_role_opted_in"] = role_opted_in(client(sess, "iam"), roles[0]["Arn"])
    if out.get("existing_role_name"):
        # Access Key Migration Assistant may attach its policy to an existing role only if the role carries the workload boundary
        # (gate EXISTING_ROLE_BOUNDED; the remediation role enforces the same in IAM).
        out["existing_role_boundary"] = role_boundary(client(sess, "iam"), out["existing_role_name"])
    return out


def validate_policy(aa, doc):
    findings, token = [], None
    while True:
        kw = {"policyDocument": json.dumps(doc), "policyType": "IDENTITY_POLICY"}
        if token:
            kw["nextToken"] = token
        r = aa.validate_policy(**kw)
        findings += [{"findingType": f["findingType"], "issueCode": f["issueCode"], "details": f["findingDetails"][:300]}
                     for f in r.get("findings", [])]
        token = r.get("nextToken")
        if not token:
            return findings


def check_no_new_access(aa, new_doc, existing_doc):
    """"PASS" or "FAIL" from Access Analyzer, or why it could not run: "TOO_LARGE", "NO_EXISTING_POLICY", "ERROR:<code>"."""
    if not (existing_doc or {}).get("Statement"):
        return "NO_EXISTING_POLICY"
    if len(json.dumps(existing_doc)) > MAX_EXISTING_POLICY_CHARS:
        return "TOO_LARGE"
    try:
        return aa.check_no_new_access(newPolicyDocument=json.dumps(new_doc), existingPolicyDocument=json.dumps(existing_doc),
                                      policyType="IDENTITY_POLICY")["result"]
    except ClientError as e:
        code = e.response["Error"]["Code"]
        warn("check_no_new_access failed", error=code)
        return f"ERROR:{code}"


def assemble(ctx, s):
    bundle = store.key_bundle(s.table_name, ctx["key_id"])
    prof = bundle["profile"]
    target = normalize_target(ctx.get("target"), bundle.get("recommendation"))
    sess = discovery_session(prof["account_id"], s, "planner")
    aa = client(sess, "accessanalyzer", s.home_region)
    gen = store.get(s.table_name, f"PLAN#{ctx['plan_id']}", "GENERATED")
    actions, truncated = observed_actions(bundle.get("usage"))
    # Read the user's current policies first: observed actions get their resources from them.
    existing = existing_user_policy(client(sess, "iam"), prof["user_name"], prof)
    added = []
    if gen and gen.get("policies"):
        # Access Analyzer omits data events (S3 object calls, Lambda Invoke, ...): add the observed ones back.
        # It also includes actions from refused calls, which the key never had: leave those out.
        doc, dropped = drop_denied_only(merge_policy_documents(gen["policies"]), actions)
        doc, added = add_observed_actions(doc, actions)
        doc, scoping = scope_to_existing_access(doc, existing)
        source = describe_policy_source("IAM Access Analyzer policy generation", added, truncated, dropped)
    else:
        doc, scoping = scope_to_existing_access(observed_actions_policy(actions), existing)
        why = (ctx.get("generation") or {}).get("reason")
        if not why and gen is not None and not gen.get("policies"):
            why = ("it found no calls in the window it read (common for a key used only recently, or with a short "
                   f"window: {(ctx.get('generation') or {}).get('days')} day(s))")
        source = describe_policy_source("Observed CloudTrail actions (fallback"
                                        + ("" if scoping["scoped"] and not scoping["unscoped"] else "; resources must be scoped")
                                        + ")" + (f" - Access Analyzer policy generation did not produce a policy: {why}" if why else ""),
                                        [], truncated, sorted(denied_only_actions(actions)))
    source += describe_scoping(scoping)
    findings = validate_policy(aa, doc)
    nna = check_no_new_access(aa, doc, existing)
    detail = workload_detail(sess, target)
    if "eks_cluster" in detail:
        target = {**target, "workload_class": "EKS", "eks_cluster": detail["eks_cluster"]}
        detail = {}
    boundary = workload_boundary(sess, getattr(s, "remediation_role_name", "AccessKeyMigrationRemediationRole"))  # Tag on the customer's remediation role
    plan = assemble_plan(ctx["plan_id"], ctx.get("requested_by"), bundle, target, doc, source, findings, nna,
                         _settings_view(s, boundary), detail, existing_policy=existing,
                         requested_by_sub=ctx.get("requested_by_sub"))
    plan["generation"] = ctx.get("generation")
    if added and nna == "FAIL":
        for g in plan["gates"]:
            if g["name"] == "NO_NEW_ACCESS":
                g["detail"] += (" Expected while the added observed actions use Resource \"*\": scope them during review"
                                " and the check runs again.")
    plan["policy_additions"] = added
    plan["policy_scoping"] = scoping
    plan["observed_actions_truncated"] = truncated
    store.put(s.table_name, f"PLAN#{plan['plan_id']}", "META", plan, gsi=("PLANS", f"{plan['created_at']}#{prof['key_id']}"))
    audit.record(s.audit_table_name, plan["plan_id"], "PLAN_CREATED", ctx.get("requested_by") or "system",
                 {"key_id": prof["key_id"], "pattern": plan["pattern"], "policy_source": source,
                  "observed_actions_added": [a["action"] for a in added],
                  "role_passing_calls": [c["operation"] for c in plan["passrole"]["calls"]]})
    return {"plan_id": plan["plan_id"], "key_id": prof["key_id"], "status": plan["status"]}


def revise_policy(plan, new_doc, reviewer, s, passrole_not_needed=None, reviewer_sub=None):
    """Owner edits/approves the policy; re-validate and re-render (called by the API)."""
    sess = discovery_session(plan["account_id"], s, "planner")
    aa = client(sess, "accessanalyzer", s.home_region)
    findings = validate_policy(aa, new_doc)
    # Re-run CheckNoNewAccess against the user's policies as they are now: the reviewed policy may be
    # narrower or wider than the one the plan was created with.
    bundle = store.key_bundle(s.table_name, plan["key_id"]) or {}
    prof = bundle.get("profile") or {}
    existing = existing_user_policy(client(sess, "iam"), plan["user_name"], prof)
    nna = check_no_new_access(aa, new_doc, existing)
    # Refresh the PassRole evidence too: a newer scan can show new role-passing calls.
    actions, truncated = observed_actions(bundle.get("usage"))
    passrole = {"calls": role_passing_calls(actions), "existing": passrole_grants(existing), "truncated": truncated}
    return apply_reviewed_policy(plan, new_doc, findings, reviewer, iso(utcnow()), s.partition, no_new_access_result=nna,
                                 passrole_context=passrole, passrole_not_needed=passrole_not_needed,
                                 boundary_arn=workload_boundary(sess, getattr(s, "remediation_role_name", "AccessKeyMigrationRemediationRole")),
                                 reviewer_sub=reviewer_sub)


def save_narrative(ctx, s):
    n = ctx.get("narrative_result") or {}
    n = n.get("result", n) if isinstance(n, dict) else {}
    n = n if isinstance(n, dict) else {}
    if n.get("answer"):
        store.update_attrs(s.table_name, f"PLAN#{ctx['plan_id']}", "META",
                           {"narrative": {k: n.get(k) for k in ("answer", "observed", "inferred", "unknowns", "fallback")}})
    return ctx


def record_failure(ctx, s):
    store.put(s.table_name, f"PLAN#{ctx['plan_id']}", "META",
              {"plan_id": ctx["plan_id"], "key_id": ctx.get("key_id"), "status": "PLAN_FAILED",
               "error": str(ctx.get("error"))[:1000], "requested_by": ctx.get("requested_by"), "created_at": iso(utcnow())},
              gsi=("PLANS", f"{iso(utcnow())}#{ctx.get('key_id')}"))
    audit.record(s.audit_table_name, ctx["plan_id"], "PLAN_FAILED", "system", {"error": ctx.get("error")}, "FAILED")
    return ctx


ACTIONS = {"start_generation": start_generation, "check_generation": check_generation,
           "save_narrative": save_narrative, "record_failure": record_failure}


def handler(event, context):
    s = Settings.load()
    action = event["action"]
    ctx = event.get("ctx") or {}
    if action == "assemble":
        return assemble(ctx, s)
    return ACTIONS[action](ctx, s)
