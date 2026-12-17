# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Role-migration execution steps (Phase 4). Every mutating step:
  * re-checks AKM_ENABLE_WRITES (remediation_session raises if disabled),
  * runs with the separate AccessKeyMigrationRemediationRole,
  * writes an audit record.
The Step Functions workflow places a human approval before each production change.
"""
import json
from datetime import timedelta

from botocore.exceptions import ClientError

from akm_common import audit, store
from akm_common.aws import discovery_session, remediation_session, client
from akm_common.config import Settings
from akm_common.jsonutil import from_ddb, to_ddb
from akm_common.labels import ACTIVE_PLAN_STATUSES
from akm_common.timeutil import utcnow, iso, to_dt
from remediation import gates as G
from remediation.plan_model import content_sha256
from remediation.planner import check_no_new_access, existing_user_policy
from remediation.policy_tools import observed_actions, passrole_grants, role_passing_calls
from remediation.aws_ops import (key_used_since, alarm_states, invoke_health_lambda, lambda_metrics, role_trust_check,
                                 workload_running, workload_boundary, can_pass_roles, role_boundary)
from remediation.templates import (creates_role, ecs_task_definition_revision, template_boundary,
                                   without_environment_values)
from remediation.notify import notify


class GateFailed(Exception):
    pass


class ValidationFailed(Exception):
    pass


class WorkloadNotReady(Exception):
    pass


def _plan(s, ctx):
    plan = store.get(s.table_name, f"PLAN#{ctx['plan_id']}", "META")
    if not plan:
        raise GateFailed("Plan not found")
    return plan


def _set_status(s, plan_id, status, **extra):
    current = store.get(s.table_name, f"PLAN#{plan_id}", "META") or {}
    if current.get("status") == "STOPPED":
        # The run was stopped while this step was already running (Step Functions does not interrupt a running
        # Lambda). Keep the plan STOPPED; the step's own audit event still records what it changed.
        store.update_attrs(s.table_name, f"PLAN#{plan_id}", "META", {"changed_after_stop": True, "next_action": (
            (current.get("next_action") or "") + " A step that was already running when the run was stopped finished "
            f"afterwards (it would have set the plan to {status}): check the audit trail for what it changed.").strip()})
        audit.record(s.audit_table_name, plan_id, "STEP_FINISHED_AFTER_STOP", "system", {"would_set": status}, "WARN")
        return
    store.update_attrs(s.table_name, f"PLAN#{plan_id}", "META", {"status": status, **extra})


def _regions(bundle, plan):
    regions = {plan["target"].get("region")}
    for w in ((bundle.get("usage") or {}).get("windows") or {}).values():
        regions |= {r["region"] for r in w.get("regions", [])}
    return sorted(r for r in regions if r)


def _require_approval(ctx, name):
    a = (ctx.get("approvals") or {}).get(name) or {}
    if a.get("decision") != "APPROVED":
        raise GateFailed(f"Approval {name} missing")
    return a


def preflight(ctx, s):
    plan = _plan(s, ctx)
    bundle = store.key_bundle(s.table_name, plan["key_id"])
    prof = bundle["profile"]
    consumers = (plan.get("consumers") or []) + (bundle.get("consumers") or [])
    callers = (((bundle.get("usage") or {}).get("windows") or {}).get("90") or {}).get("callers", [])
    # Re-check PassRole against the latest scan, like the callers: a role-passing call seen after review must block.
    # The user's own grants come from the last review (a plan with none is treated as not checked).
    pr = plan.get("passrole") or {}
    actions, truncated = observed_actions(bundle.get("usage"))
    passrole_gate = G.passrole_covered(role_passing_calls(actions), pr.get("existing") or passrole_grants(None),
                                       passrole_grants(plan.get("policy_document")), pr.get("ack"), truncated)
    # Health signals are re-checked against the account: a misspelled or deleted alarm would watch nothing.
    vp = plan.get("validation_plan") or {}
    sess = discovery_session(plan["account_id"], s, "preflight")
    signals = G.health_signals(plan.get("pattern"), vp.get("health_alarms"), vp.get("health_check_lambda_arn"),
                               alarm_states(sess, plan["target"]["region"], vp.get("health_alarms") or []))
    others = [p for p in store.query_gsi(s.table_name, "PLANS", newest_first=True, limit=500)
              if p.get("key_id") == plan["key_id"] and p.get("plan_id") != plan["plan_id"]
              and p.get("status") in ACTIVE_PLAN_STATUSES]
    health_fn = G.health_check_lambda(vp.get("health_check_lambda_arn"), plan["account_id"], plan["target"].get("region"),
                                      getattr(s, "prefix", "access-key-migration"))
    # The template and policy must be the reviewed ones (hash stored with them), and the ones the run started with.
    content_gate = G.content_unchanged(plan.get("approved_content_sha256"), content_sha256(plan),
                                       ctx.get("approved_content_sha256"))
    # Replaces the stored NO_NEW_ACCESS gate (the later evaluation wins below).
    nna_gate = G.no_new_access(live_no_new_access(plan, sess, s))
    gates = [G.writes_enabled(s.enable_writes), *[g for g in plan.get("gates", [])],
             G.key_status(prof), passrole_gate, G.callers_accounted(callers, consumers), signals,
             health_fn, G.pattern_enabled(plan.get("pattern"), s.allowed_patterns), G.one_plan_per_key(others),
             content_gate, nna_gate, *_run_start_iam_gates(plan, sess, s)]
    # De-duplicate by gate name, keeping the latest evaluation.
    gates = list({g["name"]: g for g in gates}.values())
    ctx.update({"key_id": plan["key_id"], "account_id": plan["account_id"], "user_name": plan["user_name"],
                "pattern": plan["pattern"], "region": plan["target"].get("region"),
                "approved_content_sha256": plan.get("approved_content_sha256"),
                "requires_code_change": bool(plan.get("requires_code_change")),
                "regions": _regions(bundle, plan), "gates": gates,
                # grace for old tasks/connections to drain + ~15 min CloudTrail LookupEvents delivery delay
                "validation_wait_seconds": (int(plan["validation_plan"].get("cutover_grace_minutes", 20)) + 15) * 60,
                "requested_by": plan.get("requested_by"), "requested_by_sub": plan.get("requested_by_sub")})
    audit.record(s.audit_table_name, plan["plan_id"], "PREFLIGHT", "system", {"gates": gates},
                 "OK" if G.all_passed(gates) else "BLOCKED")
    if not G.all_passed(gates):
        _set_status(s, plan["plan_id"], "BLOCKED", blocked_gates=G.failures(gates))
        raise GateFailed("; ".join(f"{g['name']}: {g['detail']}" for g in G.failures(gates)))
    _set_status(s, plan["plan_id"], "EXECUTING")
    return ctx


def live_no_new_access(plan, sess, s):
    """CheckNoNewAccess for the plan's policy against the user's policies as IAM has them now (read live, every
    page): a policy removed from the user since the review would make the new role a step up. TOO_LARGE stays
    a non-blocking "compare by hand" result, as at review (gates.no_new_access)."""
    aa = client(sess, "accessanalyzer", s.home_region)
    return check_no_new_access(aa, plan.get("policy_document"),
                               existing_user_policy(client(sess, "iam"), plan["user_name"]))


def _run_start_iam_gates(plan, discovery_sess, s):
    """The two IAM checks that need the customer's remediation role, made before any change.

    PERMISSIONS_BOUNDARY: the plan's new role carries the boundary tagged on the remediation role.
    PASSED_ROLES_ALLOWED: the remediation role may pass every role the run passes (simulated on itself). Plans with
    no passed_roles have them worked out from the plan.
    EXISTING_ROLE_BOUNDED: an existing workload role still carries that boundary now (the customer may have
    changed it since the plan was made). IAM refuses the attach otherwise."""
    from remediation.templates import passed_roles
    tpl = plan.get("cfn_template")
    role_name = getattr(s, "remediation_role_name", "AccessKeyMigrationRemediationRole")
    current_boundary = workload_boundary(discovery_sess, role_name)
    boundary = G.permissions_boundary(creates_role(tpl), template_boundary(tpl), current_boundary, at_run_start=True)
    existing = (plan.get("target") or {}).get("existing_role_name")
    bounded = []
    if existing and plan.get("pattern") in ("LAMBDA_EXECUTION_ROLE", "ECS_TASK_ROLE", "EC2_INSTANCE_PROFILE"):
        bounded = [G.existing_role_bounded(existing, role_boundary(client(discovery_sess, "iam"), existing), current_boundary)]
    roles = plan.get("passed_roles")
    if roles is None:
        td = ((plan.get("workload_change") or {}).get("task_definition_input")) or {}
        roles = passed_roles(plan.get("pattern"), plan["plan_id"], plan["account_id"], plan.get("target") or {}, td,
                             s.partition)
    if not s.enable_writes:
        return [boundary, *bounded, G.passed_roles_allowed(roles)]  # WRITES_ENABLED already blocks; no write session
    outside = G.roles_outside_akm(roles)
    simulated = {}
    if outside:
        rsess = remediation_session(plan["account_id"], s, "preflight")
        role_arn = f"arn:{s.partition}:iam::{plan['account_id']}:role/{role_name}"
        simulated = can_pass_roles(rsess, role_arn, outside)
    return [boundary, *bounded, G.passed_roles_allowed(roles, simulated)]


_PLAN_TAG, _MANAGED_TAG = "access-key-migration:plan-id", "access-key-migration:managed"


def _same_template(a, b):
    """Templates compared as data, after the same conversion a DynamoDB round trip makes."""
    if isinstance(a, str):
        a = json.loads(a)
    if isinstance(b, str):
        b = json.loads(b)
    return from_ddb(to_ddb(a)) == from_ddb(to_ddb(b))


def existing_plan_stack(cfn, name, plan):
    """The stack id of an earlier attempt of this deploy step, or ValidationFailed.

    A stack with the plan's name is reused only if this assistant created it for this plan: the plan and managed
    tags, still being created or created, and the plan's own template. Anything else (a stack someone else made
    with that name, or a failed or changed one) is never treated as the plan's role."""
    st = cfn.describe_stacks(StackName=name)["Stacks"][0]
    tags = {t.get("Key"): t.get("Value") for t in st.get("Tags") or []}
    problems = []
    if tags.get(_PLAN_TAG) != plan["plan_id"] or tags.get(_MANAGED_TAG) != "true":
        problems.append("it does not carry this plan's tags")
    if st.get("StackStatus") not in ("CREATE_IN_PROGRESS", "CREATE_COMPLETE"):
        problems.append(f"its status is {st.get('StackStatus')}")
    if not st.get("StackId"):
        problems.append("it has no stack id")
    if not problems:
        body = cfn.get_template(StackName=st["StackId"], TemplateStage="Original").get("TemplateBody")
        if not _same_template(body, plan["cfn_template"]):
            problems.append("its template is not the plan's")
    if problems:
        raise ValidationFailed(f"A stack named {name} already exists, but " + "; ".join(problems) + ". Nothing was "
                               "created and the workload was not changed. Check the stack, delete it if it is not "
                               "needed, and run the plan again.")
    return st["StackId"]


def deploy_role(ctx, s):
    a = _require_approval(ctx, "deploy")
    plan = _plan(s, ctx)
    # Recomputed from the plan as stored now: a template or policy changed after review (or after this run's
    # preflight) is never deployed.
    gate = G.content_unchanged(plan.get("approved_content_sha256"), content_sha256(plan), ctx.get("approved_content_sha256"))
    if not gate["passed"]:
        audit.record(s.audit_table_name, plan["plan_id"], "DEPLOY_REFUSED", "system", {"gate": gate}, "BLOCKED")
        raise ValidationFailed(gate["detail"])
    sess = remediation_session(plan["account_id"], s, "migrate")
    cfn = client(sess, "cloudformation", plan["target"]["region"])
    name = f"access-key-migration-plan-{plan['plan_id']}"
    try:
        stack_id = cfn.create_stack(StackName=name, TemplateBody=json.dumps(plan["cfn_template"]),
                                    Capabilities=["CAPABILITY_NAMED_IAM"], OnFailure="DELETE",
                                    Tags=[{"Key": _PLAN_TAG, "Value": plan["plan_id"]},
                                          {"Key": _MANAGED_TAG, "Value": "true"}]).get("StackId")
    except ClientError as e:
        if _error_code(e) != "AlreadyExistsException":
            raise
        stack_id = existing_plan_stack(cfn, name, plan)  # a retry of this step after the create call went through
    # The stack id still resolves after CloudFormation deletes a failed stack; the name does not.
    ctx["stack"] = {"name": name, "id": stack_id, "done": False}
    audit.record(s.audit_table_name, plan["plan_id"], "DEPLOY_ROLE_STARTED", a.get("approver"), {"stack": name})
    return ctx


# Still moving: creating, or rolling back / deleting after a failed create (OnFailure=DELETE). Wait for the end
# state so a stuck delete is found and reported, instead of failing on the first in-progress status.
_STACK_IN_PROGRESS = {"CREATE_IN_PROGRESS", "ROLLBACK_IN_PROGRESS", "DELETE_IN_PROGRESS"}


def _error_code(e):
    return ((getattr(e, "response", None) or {}).get("Error") or {}).get("Code")


def _stack_events(cfn, ref):
    try:
        return cfn.describe_stack_events(StackName=ref).get("StackEvents") or []  # newest first
    except ClientError:
        return []


def first_create_failure(events):
    """The first resource that failed to create, oldest first, e.g. 'AccessKeyMigrationRole: ... not authorized ...'."""
    for ev in reversed(events):
        reason = ev.get("ResourceStatusReason") or ""
        if (ev.get("ResourceStatus") == "CREATE_FAILED" and ev.get("ResourceType") != "AWS::CloudFormation::Stack"
                and "Resource creation cancelled" not in reason):
            return f"{ev.get('LogicalResourceId')}: {reason[:400]}"
    return None


def stuck_resources(events):
    """Resources whose latest event is DELETE_FAILED: {logical_id: (resource_type, physical_id)}."""
    latest = {}
    for ev in events:  # newest first: keep the first event seen per resource
        if ev.get("ResourceType") == "AWS::CloudFormation::Stack":
            continue
        latest.setdefault(ev.get("LogicalResourceId"), ev)
    return {lid: (ev.get("ResourceType"), ev.get("PhysicalResourceId") or "")
            for lid, ev in latest.items() if ev.get("ResourceStatus") == "DELETE_FAILED"}


_IAM_LOOKUPS = {
    "AWS::IAM::Role": lambda iam, pid: iam.get_role(RoleName=pid),
    "AWS::IAM::InstanceProfile": lambda iam, pid: iam.get_instance_profile(InstanceProfileName=pid),
    "AWS::IAM::ManagedPolicy": lambda iam, pid: iam.get_policy(PolicyArn=pid),
}


def resource_gone(iam, rtype, physical_id):
    """True only when IAM says the resource does not exist. Unknown types, empty ids and lookup errors are False."""
    lookup = _IAM_LOOKUPS.get(rtype)
    if not lookup or not physical_id:
        return False
    try:
        lookup(iam, physical_id)
    except ClientError as e:
        return _error_code(e) == "NoSuchEntity"
    return False


def clean_up_failed_stack(cfn, iam, ref, events):
    """A failed create left the plan stack in DELETE_FAILED. When every resource CloudFormation could not delete
    provably never existed, delete the stack again and skip those resources. Anything that still exists is left
    for a person: Access Key Migration Assistant never retries a delete of a resource it cannot prove is gone."""
    stuck = stuck_resources(events)
    gone = sorted(lid for lid, (rtype, pid) in stuck.items() if resource_gone(iam, rtype, pid))
    if not stuck or len(gone) != len(stuck):
        left = sorted(f"{lid} ({stuck[lid][1] or stuck[lid][0]})" for lid in stuck if lid not in gone)
        return {"removed": False, "left": left}
    cfn.delete_stack(StackName=ref, RetainResources=gone)
    return {"removed": True, "skipped_never_created": gone}


def check_stack(ctx, s):
    sess = remediation_session(ctx["account_id"], s, "migrate")
    cfn = client(sess, "cloudformation", ctx["region"])
    name = ctx["stack"]["name"]
    ref = ctx["stack"].get("id") or name
    try:
        st = cfn.describe_stacks(StackName=ref)["Stacks"][0]
    except ClientError as e:
        if "does not exist" not in str(e):
            raise
        st = {"StackStatus": "DELETE_COMPLETE"}  # looked up by name after CloudFormation deleted it
    status = st["StackStatus"]
    ctx["stack"]["status"] = status
    if status == "CREATE_COMPLETE":
        ctx["stack"]["done"] = True
        ctx["stack"]["outputs"] = {o["OutputKey"]: o["OutputValue"] for o in st.get("Outputs", [])}
        return ctx
    if status in _STACK_IN_PROGRESS:
        return ctx
    events = _stack_events(cfn, ref)
    msg = f"Stack {name} ended in {status}."
    cause = first_create_failure(events)
    if cause:
        msg += f" First failure: {cause}"
    if status == "DELETE_FAILED":
        cleanup = clean_up_failed_stack(cfn, client(sess, "iam"), ref, events)
        audit.record(s.audit_table_name, ctx["plan_id"], "PLAN_STACK_CLEANUP", "system", {"stack": name, **cleanup},
                     outcome="OK" if cleanup["removed"] else "FAILED")
        msg += (" The stack was removed; the resources it could not delete were never created."
                if cleanup["removed"] else
                f" The stack was left in DELETE_FAILED because these resources may still exist: "
                f"{', '.join(cleanup['left']) or 'unknown'}. Check and delete them, then delete the stack.")
    raise ValidationFailed(msg)


def _expected_outputs(plan, outputs):
    """The stack's RoleArn and InstanceProfileName outputs must name what the plan creates; otherwise no workload is
    pointed at them. Returns the problems found (empty when they match)."""
    problems = []
    res = (plan.get("cfn_template") or {}).get("Resources") or {}
    if "AccessKeyMigrationRole" in res and outputs.get("RoleArn") != plan.get("workload_role_arn"):
        problems.append(f"RoleArn is {outputs.get('RoleArn')}, not {plan.get('workload_role_arn')}")
    profile = ((res.get("AccessKeyMigrationInstanceProfile") or {}).get("Properties") or {}).get("InstanceProfileName")
    if profile and outputs.get("InstanceProfileName") != profile:
        problems.append(f"InstanceProfileName is {outputs.get('InstanceProfileName')}, not {profile}")
    return problems


def update_workload(ctx, s):
    plan = _plan(s, ctx)
    wc = plan["workload_change"]
    sess = remediation_session(plan["account_id"], s, "migrate")
    region = plan["target"]["region"]
    outputs = ctx["stack"].get("outputs", {})
    wrong = _expected_outputs(plan, outputs)
    if wrong:
        raise ValidationFailed("The plan stack's outputs are not the plan's: " + "; ".join(wrong) + ". The workload was not "
                               "changed.")
    if wc["type"] == "ECS_UPDATE_SERVICE":
        # The plan holds the reviewed revision without environment values. Rebuild it from the exact task definition
        # the plan was made from (a revision never changes), and refuse if the service moved to another one since
        # the review or if the rebuilt revision is not the reviewed one. Nothing has been changed at this point.
        ecs = client(sess, "ecs", region)
        svc = ecs.describe_services(cluster=wc["cluster"], services=[wc["service"]])["services"][0]
        if svc.get("taskDefinition") != wc["current_task_definition"]:
            raise ValidationFailed(f"The service now runs {svc.get('taskDefinition')}, not {wc['current_task_definition']} "
                                   "that this plan was reviewed for. Nothing was changed; generate a new plan.")
        td = ecs.describe_task_definition(taskDefinition=wc["current_task_definition"])["taskDefinition"]
        rebuilt, _, _ = ecs_task_definition_revision(td, [plan["key_id"]], None)
        if without_environment_values(rebuilt) != wc["task_definition_input"]:
            raise ValidationFailed("The task definition rebuilt for the run differs from the one in the reviewed plan. "
                                   "Nothing was changed; generate a new plan.")
    ctx["workload"] = {"type": wc.get("type"), "done": False}
    if wc["type"] == "ECS_UPDATE_SERVICE":
        td_input = dict(rebuilt)
        if outputs.get("RoleArn"):
            td_input["taskRoleArn"] = outputs["RoleArn"]
        new_arn = ecs.register_task_definition(**td_input)["taskDefinition"]["taskDefinitionArn"]
        ecs.update_service(cluster=wc["cluster"], service=wc["service"], taskDefinition=new_arn)
        ctx["workload"].update({"previous_task_definition": wc["current_task_definition"], "new_task_definition": new_arn,
                                "cluster": wc["cluster"], "service": wc["service"]})
    elif wc["type"] == "EC2_ASSOCIATE_PROFILE":
        ec2 = client(sess, "ec2", region)
        r = ec2.associate_iam_instance_profile(IamInstanceProfile={"Name": outputs["InstanceProfileName"]},
                                               InstanceId=wc["instance_id"])
        ctx["workload"].update({"association_id": r["IamInstanceProfileAssociation"]["AssociationId"], "done": True})
    else:
        ctx["workload"]["done"] = True  # Lambda / existing EC2 profile: policy attached by the stack
    audit.record(s.audit_table_name, plan["plan_id"], "WORKLOAD_UPDATED", "system", ctx["workload"])
    return ctx


def check_workload(ctx, s):
    wl = ctx.get("workload") or {}
    if wl.get("type") != "ECS_UPDATE_SERVICE" or wl.get("done"):
        return ctx
    sess = remediation_session(ctx["account_id"], s, "migrate")
    svc = client(sess, "ecs", ctx["region"]).describe_services(cluster=wl["cluster"], services=[wl["service"]])["services"][0]
    primary = next((d for d in svc.get("deployments", []) if d.get("status") == "PRIMARY"), {})
    state = primary.get("rolloutState")
    if state == "FAILED":
        raise ValidationFailed(f"ECS deployment failed: {primary.get('rolloutStateReason')}")
    wl["done"] = state == "COMPLETED"
    wl["rollout_state"] = state
    ctx["workload"] = wl
    return ctx


def mark_cutover(ctx, s):
    """Cut-over = workload running on role credentials (after ECS rollout or confirmed customer change).

    Every role the key assumes must trust the workload's role by now, or the workload's AssumeRole calls are
    denied. Failing here goes to RollbackWorkload while the old key is still active."""
    plan = _plan(s, ctx)
    checks = []
    for ch in plan.get("role_chains") or []:
        if not ch.get("in_scope"):
            checks.append({"role_arn": ch["role_arn"], "checked": False, "reason": "outside the scanned accounts"})
            continue
        sess = discovery_session(ch["role_arn"].split(":")[4], s, "trust")
        checks.append(role_trust_check(sess, ch["role_arn"], plan.get("workload_role_arn"), s.partition))
    trust = G.role_trust(checks) | {"checks": checks}
    ctx["role_trust"] = trust
    audit.record(s.audit_table_name, plan["plan_id"], "ROLE_TRUST_CHECK", "system", trust, "OK" if trust["passed"] else "FAILED")
    if not trust["passed"]:
        raise ValidationFailed(trust["detail"])
    ctx["cutover_at"] = iso(utcnow())
    audit.record(s.audit_table_name, ctx["plan_id"], "CUTOVER_MARKED", "system", {"at": ctx["cutover_at"]})
    return ctx


def _health(ctx, s, plan, since, require_invocations):
    """WORKLOAD_HEALTHY from the plan's alarms, its health-check Lambda and, for Lambda functions, the function's
    own Errors/Invocations since `since`. At least one signal is required."""
    sess = discovery_session(plan["account_id"], s, "validate")
    vp = plan.get("validation_plan") or {}
    region = plan["target"]["region"]
    alarms = alarm_states(sess, region, vp.get("health_alarms") or [])
    # Checked again before every invoke: the workflow's own role makes the call.
    hc_gate = G.health_check_lambda(vp.get("health_check_lambda_arn"), plan["account_id"], region,
                                    getattr(s, "prefix", "access-key-migration"))
    if hc_gate["passed"]:
        lam = invoke_health_lambda(vp.get("health_check_lambda_arn"), {"plan_id": plan["plan_id"], "phase": ctx.get("phase")})
    else:
        lam = {"healthy": False, "error": hc_gate["detail"]}
    fn = (plan.get("workload_change") or {}).get("function") if plan.get("pattern") == "LAMBDA_EXECUTION_ROLE" else None
    metrics = lambda_metrics(sess, region, fn, since, require_invocations) if fn else None
    health = G.healthy(alarms, lam, metrics, require_signal=True) | ({"metrics": metrics} if metrics else {})
    # A workload that is not running cannot show it works without the key, even if its signals look fine, and a
    # failed signal from a stopped workload is not a failed migration: say which it is.
    state = workload_running(sess, plan)
    if state:
        health["workload_state"] = state
        if state.get("checked") and not state.get("running"):
            health["passed"] = False
            health["detail"] = (f"The workload is not running: {state['detail']} Access Key Migration Assistant cannot check a workload that is "
                                f"not running. Other signals: {health.get('detail')}")
    return health, sess


def validate(ctx, s):
    plan = _plan(s, ctx)
    ctx["phase"] = "post-cutover"
    # The function must have run since cut-over without errors: validation is what allows deactivation.
    health, sess = _health(ctx, s, plan, ctx["cutover_at"], require_invocations=True)
    grace = int(plan["validation_plan"].get("cutover_grace_minutes", 20))
    since = to_dt(ctx["cutover_at"]) + timedelta(minutes=grace)
    events = key_used_since(sess, plan["key_id"], since, ctx["regions"]) if utcnow() > since else []
    quiet = G.old_key_quiet(events)
    ctx["validation"] = {"health": health, "old_key_quiet": quiet, "at": iso(utcnow())}
    audit.record(s.audit_table_name, plan["plan_id"], "VALIDATION", "system", ctx["validation"],
                 "OK" if health["passed"] and quiet["passed"] else "FAILED")
    if not (health["passed"] and quiet["passed"]):
        raise ValidationFailed(f"{health['detail']} | {quiet['detail']}")
    return ctx


def deactivate_key(ctx, s):
    a = _require_approval(ctx, "deactivate")
    plan = _plan(s, ctx)
    bundle = store.key_bundle(s.table_name, plan["key_id"])
    gates = [G.writes_enabled(s.enable_writes), G.telemetry_sufficient(bundle.get("recommendation")),
             (ctx.get("validation") or {}).get("old_key_quiet") or G.old_key_quiet(None)]
    if not G.all_passed(gates):
        raise GateFailed("; ".join(g["detail"] for g in G.failures(gates)))
    sess = remediation_session(plan["account_id"], s, "migrate")
    client(sess, "iam").update_access_key(UserName=plan["user_name"], AccessKeyId=plan["key_id"], Status="Inactive")
    now = utcnow()
    ctx["deactivated_at"] = iso(now)
    ctx["observation"] = {"until": iso(now + timedelta(days=s.observation_window_days)), "healthy": True, "done": False,
                          "checks": 0, "check_interval_seconds": s.observation_check_seconds}
    _set_status(s, plan["plan_id"], "OBSERVING", deactivated_at=ctx["deactivated_at"])
    audit.record(s.audit_table_name, plan["plan_id"], "KEY_DEACTIVATED", a.get("approver"), {"key_id": plan["key_id"]})
    notify(s.approvals_topic_arn, "Access Key Migration Assistant: key deactivated (reversible)",
           f"Plan {plan['plan_id']}: key {plan['key_id_masked']} deactivated. Observation until {ctx['observation']['until']}.")
    return ctx


def health_check(ctx, s):
    plan = _plan(s, ctx)
    ctx["phase"] = "observation"
    # Not running is not a failure during observation (rarely-invoked functions), errors are; delete_key then
    # requires at least one run over the whole window.
    health, sess = _health(ctx, s, plan, ctx["deactivated_at"], require_invocations=False)
    attempts = key_used_since(sess, plan["key_id"], ctx["deactivated_at"], ctx["regions"])
    obs = ctx["observation"]
    obs["checks"] += 1
    obs["last_check"] = iso(utcnow())
    obs["healthy"] = health["passed"] and not attempts
    if health.get("metrics") is not None:
        obs["invocations"] = health["metrics"].get("invocations", 0)
    obs["detail"] = health["detail"] if not attempts else f"{len(attempts)} attempt(s) to use the deactivated key observed."
    if health.get("workload_state"):
        obs["workload_state"] = health["workload_state"]
    obs["done"] = utcnow() >= to_dt(obs["until"])
    ctx["observation"] = obs
    return ctx


def reactivation_next_action(plan, workload=None, observation=None):
    """What the owner must do after Access Key Migration Assistant reactivated the key, by workload type (reactivating the key alone may
    not fix the workload, because the workload was changed to stop using it)."""
    wl = workload or {}
    st = (observation or {}).get("workload_state") or {}
    if st.get("checked") and not st.get("running"):
        return (f"The key is active again because the workload was not running during the observation window: "
                f"{st.get('detail')} This is usually a scheduler, a clean-up job or a scale-down, not a failed "
                "migration. Start the workload again, confirm it works on its new role, keep it out of schedulers while "
                "the plan runs, then generate a new plan.")
    region = (plan.get("target") or {}).get("region") or "<region>"
    pattern = plan.get("pattern")
    if pattern == "LAMBDA_EXECUTION_ROLE":
        return ("The key is active again, but the function was changed to stop using it, so this may not fix the failure. "
                "Redeploy the previous function code and environment variables (or add what the execution role is "
                "missing, for example a permission or a trust policy), confirm the function is healthy, then generate a "
                "new plan.")
    if pattern == "ECS_TASK_ROLE":
        back = (f" To go back: aws ecs update-service --cluster {wl['cluster']} --service {wl['service']} --task-definition "
                f"{wl['previous_task_definition']} --region {region}." if wl.get("previous_task_definition") else "")
        return ("The key is active again, but the service now runs a task definition without the key, so this does not "
                "fix the tasks." + back + " Or add what the new task role is missing. Confirm the service is healthy, "
                "then generate a new plan.")
    if pattern == "EC2_INSTANCE_PROFILE":
        return ("The key is active again. First check the instance is running: a stopped instance (for example by a "
                "scheduler or clean-up automation) also fails the health check. If the owner changed the instance to "
                "stop using the key (credentials file, environment or application config), put that back, or add what "
                "the instance role is missing. Confirm the workload is healthy, then generate a new plan.")
    if plan.get("requires_code_change"):
        return ("The key is active again, but the workload was changed to stop using it, so this may not fix the "
                "failure. Put back the previous code or configuration, confirm the workload is healthy, then generate a "
                "new plan.")
    return "The key is active again. Check the workload is healthy, find the cause, then generate a new plan."

def reactivate_key(ctx, s):
    plan = _plan(s, ctx)
    sess = remediation_session(plan["account_id"], s, "rollback")
    client(sess, "iam").update_access_key(UserName=plan["user_name"], AccessKeyId=plan["key_id"], Status="Active")
    reason = (ctx.get("observation") or {}).get("detail") or ctx.get("error")
    next_action = reactivation_next_action(plan, ctx.get("workload"), ctx.get("observation"))
    _set_status(s, plan["plan_id"], "NEEDS_ATTENTION", reactivated_at=iso(utcnow()), next_action=next_action)
    audit.record(s.audit_table_name, plan["plan_id"], "KEY_REACTIVATED", "system", {"reason": reason, "next_action": next_action})
    notify(s.approvals_topic_arn, "Access Key Migration Assistant: key REACTIVATED (rollback)",
           f"Plan {plan['plan_id']}: health check failed during observation; the old key {plan.get('key_id_masked')} "
           f"was reactivated.\nReason: {reason}\nNext: {next_action}")
    return ctx


def rollback_workload(ctx, s):
    plan = _plan(s, ctx)
    wl = ctx.get("workload") or {}
    rolled_back = False
    if s.enable_writes and wl:
        sess = remediation_session(plan["account_id"], s, "rollback")
        if wl.get("type") == "ECS_UPDATE_SERVICE" and wl.get("previous_task_definition"):
            client(sess, "ecs", plan["target"]["region"]).update_service(
                cluster=wl["cluster"], service=wl["service"], taskDefinition=wl["previous_task_definition"])
            rolled_back = True
        elif wl.get("type") == "EC2_ASSOCIATE_PROFILE" and wl.get("association_id"):
            client(sess, "ec2", plan["target"]["region"]).disassociate_iam_instance_profile(AssociationId=wl["association_id"])
            rolled_back = True
    undone = {"ECS_UPDATE_SERVICE": f"Access Key Migration Assistant moved the service back to {wl.get('previous_task_definition')}. ",
              "EC2_ASSOCIATE_PROFILE": "Access Key Migration Assistant removed the instance profile it had attached. "}.get(wl.get("type"), "") if rolled_back else ""
    next_action = ("The old key was never deactivated. " + undone + (
        "Access Key Migration Assistant cannot undo a code or configuration change: if the owner already made one, put back the previous "
        "version or fix what failed, then generate a new plan." if plan.get("requires_code_change")
        else "Fix the cause, then generate a new plan."))
    _set_status(s, plan["plan_id"], "ROLLED_BACK", error=str(ctx.get("error"))[:1000], next_action=next_action)
    audit.record(s.audit_table_name, plan["plan_id"], "WORKLOAD_ROLLED_BACK", "system",
                 {"workload": wl, "error": ctx.get("error"), "next_action": next_action})
    notify(s.approvals_topic_arn, "Access Key Migration Assistant: migration rolled back",
           f"Plan {plan['plan_id']} rolled back: {ctx.get('error')}\nNext: {next_action}")
    return ctx


def delete_key(ctx, s):
    a = _require_approval(ctx, "delete")
    plan = _plan(s, ctx)
    obs = ctx.get("observation") or {}
    if not (obs.get("done") and obs.get("healthy")):
        raise GateFailed("Observation window not completed healthily")
    if plan.get("pattern") == "LAMBDA_EXECUTION_ROLE" and not obs.get("invocations"):
        raise GateFailed("The function did not run during the observation window, so nothing shows it works without "
                         "the key. The key stays inactive; run the function, then start a new plan to delete it.")
    sess = remediation_session(plan["account_id"], s, "migrate")
    iam = client(sess, "iam")
    keys = {k["AccessKeyId"]: k for k in iam.list_access_keys(UserName=plan["user_name"])["AccessKeyMetadata"]}
    if keys.get(plan["key_id"], {}).get("Status") != "Inactive":
        raise GateFailed("Key is not Inactive; refusing to delete")
    iam.delete_access_key(UserName=plan["user_name"], AccessKeyId=plan["key_id"])
    ctx["deleted_at"] = iso(utcnow())
    audit.record(s.audit_table_name, plan["plan_id"], "KEY_DELETED", a.get("approver"), {"key_id": plan["key_id"]})
    return ctx


def finalize(ctx, s):
    _set_status(s, ctx["plan_id"], "COMPLETED", completed_at=iso(utcnow()))
    audit.record(s.audit_table_name, ctx["plan_id"], "PLAN_COMPLETED", "system", {"deleted_at": ctx.get("deleted_at")})
    return ctx


def keep_inactive(ctx, s):
    """Deletion was rejected: the key stays Inactive (reversible) for the customer to decide later."""
    _set_status(s, ctx["plan_id"], "KEY_INACTIVE_NOT_DELETED")
    audit.record(s.audit_table_name, ctx["plan_id"], "DELETE_DECLINED", "system", {"error": ctx.get("error")})
    return ctx


def record_failure(ctx, s):
    current = store.get(s.table_name, f"PLAN#{ctx['plan_id']}", "META") or {}
    if current.get("status") == "BLOCKED":
        # Preflight stopped before any change was made. Keep BLOCKED (not FAILED) so the plan can be
        # revised and executed again; PREFLIGHT in the audit trail already lists the failing gates.
        audit.record(s.audit_table_name, ctx["plan_id"], "PLAN_BLOCKED", "system", {"error": ctx.get("error")}, "BLOCKED")
        notify(s.approvals_topic_arn, "Access Key Migration Assistant: plan blocked", f"Plan {ctx['plan_id']}: {ctx.get('error')}")
        return ctx
    _set_status(s, ctx["plan_id"], "FAILED", error=str(ctx.get("error"))[:1000])
    audit.record(s.audit_table_name, ctx["plan_id"], "PLAN_FAILED", "system", {"error": ctx.get("error")}, "FAILED")
    notify(s.approvals_topic_arn, "Access Key Migration Assistant: plan failed", f"Plan {ctx['plan_id']}: {ctx.get('error')}")
    return ctx


ACTIONS = {f.__name__: f for f in (preflight, deploy_role, check_stack, update_workload, check_workload, mark_cutover, validate,
                                   deactivate_key, health_check, reactivate_key, rollback_workload, delete_key,
                                   finalize, keep_inactive, record_failure)}


def handler(event, context):
    return ACTIONS[event["action"]](event["ctx"], Settings.load())
