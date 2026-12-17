# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Deterministic safety gates. A failed blocking gate stops the workflow before any write."""
import ipaddress
import re
from datetime import timedelta

from akm_common.labels import INSUFFICIENT_TELEMETRY, SUPPORTED_MIGRATION_CLASSES
from akm_common.timeutil import iso, to_dt, utcnow
from akm_common.validate import secret_arn_parts

# A rotation policy may skip the approval before each scheduled run only if two
# approvers (neither of them its creator) approved the policy, and only after this many runs were approved and
# succeeded. A rolled-back run sets the count back to zero. Runs started by hand always wait for an approver.
ROTATION_OPT_OUT_APPROVERS = 2
ROTATION_APPROVED_RUNS_BEFORE_OPT_OUT = 2
# The opt-out lapses this many days after the policy was approved (setting
# rotationOptOutDays, AKM_ROTATION_OPT_OUT_DAYS). Runs then wait for an approver until two approvers approve it again.
ROTATION_OPT_OUT_MAX_DAYS = 90
# An unqualified Lambda function ARN (no version or alias): region, account, function name.
_LAMBDA_FN_ARN_RE = re.compile(r"^arn:aws[a-z-]*:lambda:([a-z]{2}(?:-[a-z]+)+-\d):(\d{12}):function:([A-Za-z0-9_-]{1,64})$")
# What a health-check Lambda's name starts with, after the deployment's prefix.
HEALTH_FN_NAME_INFIX = "-health-"


def gate(name, passed, detail, blocking=True):
    return {"name": name, "passed": bool(passed), "detail": detail, "blocking": blocking}


def writes_enabled(enabled):
    return gate("WRITES_ENABLED", enabled, "Write actions are enabled for this deployment." if enabled
                else "AKM_ENABLE_WRITES is false: remediation is disabled.")


def not_root(profile):
    root = (profile.get("flags") or {}).get("is_root")
    return gate("NOT_ROOT_KEY", not root, "Root user keys are excluded from automated remediation." if root else "IAM user key.")


def not_quarantined(profile):
    q = (profile.get("flags") or {}).get("quarantined")
    return gate("NOT_QUARANTINED", not q, "Compromised-key quarantine policy attached: route to incident response."
                if q else "No quarantine policy attached.")


def key_status(profile, expected="Active"):
    st = profile.get("status")
    return gate("KEY_STATUS", st == expected, f"Key status is {st}; expected {expected}.")


def supported_pattern(workload_class):
    ok = workload_class in SUPPORTED_MIGRATION_CLASSES
    if workload_class == "EKS":
        return gate("SUPPORTED_PATTERN", False, "EKS pods are not migrated automatically: Access Key Migration Assistant has no access inside "
                    "the cluster. Follow the Pod Identity steps under Customer tasks; Access Key Migration Assistant prepared the role and policy.")
    return gate("SUPPORTED_PATTERN", ok, f"Workload class {workload_class} is " + ("supported." if ok else "not supported for automated migration."))


def telemetry_sufficient(recommendation):
    label = (recommendation or {}).get("label")
    return gate("TELEMETRY_SUFFICIENT", label and label != INSUFFICIENT_TELEMETRY,
                f"Evidence label is {label}." if label else "No evidence classification available.")


def two_key_room(profile):
    siblings = profile.get("sibling_key_ids") or []
    return gate("SECOND_KEY_SLOT_FREE", not siblings,
                "IAM users can have at most two access keys; a free slot is needed to rotate." if siblings
                else "A second key slot is free.")


def same_principal(policy_user_id, live_user_id):
    """SAME_PRINCIPAL: a rotation policy applies to the IAM user it was approved for. A user deleted and created
    again with the same name has a new user ID and gets nothing from the old policy."""
    name = "SAME_PRINCIPAL"
    if not policy_user_id:
        return gate(name, False, "The rotation policy does not record the IAM user's ID (policies created before this "
                    "version did not). Create the policy again.")
    if not live_user_id:
        return gate(name, False, "The IAM user could not be found.")
    if live_user_id != policy_user_id:
        return gate(name, False, "The IAM user with this name is not the one the policy was approved for (its user ID "
                    "changed: the user was deleted and created again). Create a new policy for it.")
    return gate(name, True, "The IAM user is the one the policy was approved for.")


def health_check_lambda(arn, account, region, prefix):
    """HEALTH_CHECK_LAMBDA: the workflow invokes a plan's health-check Lambda with its own role, so the function
    must be the customer's: in the plan's account and Region, named `<prefix>-health-...` (the only names the
    workflow's role may invoke). A plan without one passes."""
    name = "HEALTH_CHECK_LAMBDA"
    if not arn:
        return gate(name, True, "The plan has no health-check Lambda.")
    m = _LAMBDA_FN_ARN_RE.match(str(arn))
    if not m:
        return gate(name, False, "The health-check Lambda must be an unqualified Lambda function ARN (no version or alias).")
    fn_region, fn_account, fn_name = m.groups()
    if fn_account != str(account) or fn_region != region:
        return gate(name, False, f"The health-check Lambda must be in the plan's account {account} and Region {region}; "
                    f"it is in {fn_account}, {fn_region}.")
    if not fn_name.startswith(f"{prefix}{HEALTH_FN_NAME_INFIX}"):
        return gate(name, False, f"The health-check Lambda's name must start with {prefix}{HEALTH_FN_NAME_INFIX}.")
    return gate(name, True, f"Health-check Lambda {fn_name} is in the plan's account and Region.")


def secret_in_key_account(secret_arn, account):
    """The secret a rotation writes the new key to must be in the IAM user's own account. Otherwise the remediation
    role would write a live key into a secret someone else owns."""
    parts = secret_arn_parts(secret_arn)
    if not parts:
        return gate("SECRET_IN_KEY_ACCOUNT", False, "The policy's secret is not a valid Secrets Manager secret ARN.")
    if parts[1] != str(account):
        return gate("SECRET_IN_KEY_ACCOUNT", False, f"The secret is in account {parts[1]}, not in the key's account "
                    f"{account}. The new key is only ever written to a secret in the key's own account.")
    return gate("SECRET_IN_KEY_ACCOUNT", True, "The secret is in the key's own account.")


def separation_of_duties(requested_by, approver, requested_by_sub=None, approver_sub=None, others=None):
    """The approver must be a different person from the requester.

    Compares the Cognito user ID (`sub`, which never changes) as well as the email address. A user who
    changes their email address is still the same person, so the email alone could be got round. That is why a
    person recorded without a sub is refused rather than compared by email: the approver, a requester, or anyone in
    `others`. Every request records the sub. A step with no requester at all (a run the rotation schedule started)
    has only `others` to compare.

    `others` lists everyone else who shaped what is being approved, as dicts
    {"user": email, "sub": Cognito user ID, "role": what they did} - for a migration, whoever reviewed or changed
    the policy and whoever started the run; for a rotation run, whoever created the rotation policy; for a rotation
    policy that needs two approvers, whoever approved it first. The approver must differ from each of them too."""
    name = "SEPARATION_OF_DUTIES"
    if not approver or approver == requested_by:
        return gate(name, False, "Approver must differ from the requester.")
    if not approver_sub:
        return gate(name, False, "The approver's user ID is missing, so separation of duties cannot be checked.")
    if requested_by and not requested_by_sub:
        return gate(name, False, "The request was recorded without the requester's user ID, so separation of duties "
                    "cannot be checked. Create the plan or policy again.")
    if requested_by_sub and approver_sub == requested_by_sub:
        return gate(name, False, "Approver must differ from the requester.")
    for o in others or []:
        o_user, o_sub = (o or {}).get("user"), (o or {}).get("sub")
        what = (o or {}).get("role") or "took part in this change"
        if (o_user and approver == o_user) or (o_sub and approver_sub == o_sub):
            return gate(name, False, f"Approver must differ from everyone who shaped this change; you {what}.")
        if o_user and not o_sub:
            return gate(name, False, f"Someone who {what} was recorded without a user ID, so separation of duties "
                        "cannot be checked. Create the plan or policy again.")
    detail = "Approver differs from requester." if not others else \
        "Approver differs from the requester and from everyone else who shaped this change."
    return gate(name, True, detail)


def distinct_policy_approvers(policy):
    """The approvals of a rotation policy that count: one per person (Cognito user ID), never its creator, and only
    entries recorded with a user ID. The API already refuses a second approval from the same person; this does not
    rely on that."""
    pol = policy or {}
    creator, creator_sub = pol.get("created_by"), pol.get("created_by_sub")
    seen, out = set(), []
    for a in pol.get("policy_approvals") or []:
        if not isinstance(a, dict) or not a.get("by") or not a.get("sub"):
            continue
        if a["sub"] in seen or a["sub"] == creator_sub or a["by"] == creator:
            continue
        seen.add(a["sub"])
        out.append(a)
    return out


def rotation_run_needs_approval(policy, trigger, now=None, max_days=None):
    """(needs_approval, reason) for one rotation run (rules above). A policy without the field, or
    with one approver and no run count, always waits: the safe default.

    `trigger` must be the confirmed trigger: "schedule" only once CloudTrail shows the rotation schedule
    started the run (rotation.verify_trigger), never the run's input alone. The opt-out lapses `max_days` (default
    ROTATION_OPT_OUT_MAX_DAYS) after the policy was approved; a policy with no approval date always waits."""
    pol = policy or {}
    if pol.get("require_approval_each_run", True) is not False:
        return True, "The rotation policy requires an approval before each run."
    if trigger != "schedule":
        return True, "Runs started by hand always wait for an approver."
    approvers = distinct_policy_approvers(pol)
    if len(approvers) < ROTATION_OPT_OUT_APPROVERS:
        return True, (f"Skipping the approval needs {ROTATION_OPT_OUT_APPROVERS} approvers of the policy; it has "
                      f"{len(approvers)}. Create the policy again to opt out.")
    max_days = int(max_days or ROTATION_OPT_OUT_MAX_DAYS)
    since = to_dt(pol.get("approved_at")) or max((to_dt(a.get("at")) for a in approvers if to_dt(a.get("at"))), default=None)
    if not since:
        return True, ("The policy has no approval date, so whether its opt-out has lapsed cannot be checked; runs wait "
                      "for an approver. Create the policy again to opt out.")
    lapses = since + timedelta(days=max_days)
    if (to_dt(now) or utcnow()) >= lapses:
        return True, (f"The opt-out lapsed on {iso(lapses)}, {max_days} days after the policy was approved. Runs wait "
                      "for an approver until two approvers approve the policy again: create it again.")
    done = int(pol.get("approved_successful_runs") or 0)
    if done < ROTATION_APPROVED_RUNS_BEFORE_OPT_OUT:
        return True, (f"{done} of the first {ROTATION_APPROVED_RUNS_BEFORE_OPT_OUT} runs have been approved and "
                      "succeeded; runs wait for an approver until then (a rolled-back run starts the count again).")
    return False, (f"Approval skipped: two people approved the policy and {done} approved runs have succeeded since "
                   "it was approved or last rolled back.")


def existing_role_bounded(role_name, role_boundary, workload_boundary_arn):
    """EXISTING_ROLE_BOUNDED : Access Key Migration Assistant may attach its policy to an existing workload
    role only if that role carries the workload permissions boundary; the remediation role enforces the same rule in IAM.
    `role_boundary` is the role's boundary ARN, "" when it has none, or None when the role could not be read."""
    if not role_name:
        return gate("EXISTING_ROLE_BOUNDED", True, "Access Key Migration Assistant creates a new role, which always carries the boundary.")
    if not workload_boundary_arn:
        return gate("EXISTING_ROLE_BOUNDED", False, "The workload permissions boundary is unknown: the remediation role's "
                    "access-key-migration:workload-boundary tag is missing or could not be read.")
    if role_boundary is None:
        return gate("EXISTING_ROLE_BOUNDED", False, f"Could not read the permissions boundary of role {role_name}.")
    if role_boundary == workload_boundary_arn:
        return gate("EXISTING_ROLE_BOUNDED", True, f"Role {role_name} carries the workload boundary.")
    name = workload_boundary_arn.rsplit("/", 1)[-1]
    have = f"has boundary {role_boundary}" if role_boundary else "has no permissions boundary"
    return gate("EXISTING_ROLE_BOUNDED", False, (
        f"Role {role_name} {have}. Access Key Migration Assistant adds its policy only to roles that carry the workload boundary {name}, so "
        f"IAM limits what the policy can grant. IAM -> Roles -> {role_name} -> Permissions boundary -> Set boundary -> "
        f"{name}, then generate the plan again. Check first that the boundary allows everything the role needs (the "
        "default AccessKeyMigrationWorkloadBoundary denies IAM, Organizations and account changes); if it does not, follow the "
        "plan's steps by hand instead."))


ACCESS_KEY_MIGRATION_ROLE_PATH = ":role/access-key-migration/"


def roles_outside_akm(roles):
    """Roles not under /access-key-migration/: the remediation role may pass them only if the customer listed them."""
    return [r for r in roles or [] if ACCESS_KEY_MIGRATION_ROLE_PATH not in r["role_arn"]]


def passed_roles_allowed(roles, simulated=None):
    """Every role a run passes to ECS or EC2 must be one the remediation role may pass.

    `roles`: [{"role_arn", "service", "why"}] from templates.passed_roles. Roles under /access-key-migration/ are always allowed by
    the remediation role. Others must be listed in its PassableRoleArns parameter. `simulated` is
    {role_arn: True/False} from aws_ops.can_pass_roles (preflight); None at plan time, when it is not checked yet."""
    roles = roles or []
    outside = roles_outside_akm(roles)
    if not outside:
        return gate("PASSED_ROLES_ALLOWED", True, "The run passes only roles Access Key Migration Assistant creates under /access-key-migration/."
                    if roles else "The run passes no role to a service.")
    names = ", ".join(f"{r['role_arn']} ({r.get('why') or r['service']})" for r in outside)
    if simulated is None:
        return gate("PASSED_ROLES_ALLOWED", False, f"The run passes {names}. Add each to the PassableRoleArns parameter of "
                    "the AccessKeyMigrationRemediationRole stack; Access Key Migration Assistant checks this when the run starts.", blocking=False)
    denied = [r for r in outside if not simulated.get(r["role_arn"])]
    if denied:
        return gate("PASSED_ROLES_ALLOWED", False, "The remediation role may not pass " + ", ".join(
            f"{r['role_arn']} ({r.get('why') or r['service']})" for r in denied) + ". Add each to the PassableRoleArns "
            "parameter of the AccessKeyMigrationRemediationRole stack, then run again.")
    return gate("PASSED_ROLES_ALLOWED", True, f"The remediation role may pass {names}.")


def permissions_boundary(creates_role, template_boundary, current_boundary, at_run_start=False):
    """A role Access Key Migration Assistant creates must carry the account's workload permissions boundary.

    `current_boundary` comes from the access-key-migration:workload-boundary tag on the remediation role (None if the role or the
    tag is missing). At plan time a missing tag is information only; at the start of a run it blocks, because the
    remediation role refuses to create a role without the boundary."""
    if not creates_role:
        return gate("PERMISSIONS_BOUNDARY", True, "The plan creates no new role.")
    if not current_boundary:
        detail = ("The AccessKeyMigrationRemediationRole in this account has no access-key-migration:workload-boundary tag (not deployed, or "
                  "from an older release). Deploy or update it from customer-templates/remediation-role.yaml.")
        return gate("PERMISSIONS_BOUNDARY", False, detail, blocking=at_run_start)
    if template_boundary != current_boundary:
        return gate("PERMISSIONS_BOUNDARY", False, f"The plan's role would carry {template_boundary or 'no boundary'}, but the "
                    f"account requires {current_boundary}. Click Validate and mark reviewed to rebuild the template.",
                    blocking=at_run_start)
    return gate("PERMISSIONS_BOUNDARY", True, f"The new role carries the permissions boundary {current_boundary}.")


def policy_findings(findings):
    bad = [f for f in findings or [] if f.get("findingType") in ("ERROR", "SECURITY_WARNING")]
    return gate("POLICY_VALIDATION", not bad, f"{len(bad)} blocking Access Analyzer findings." if bad
                else "No ERROR or SECURITY_WARNING findings from ValidatePolicy.")


def policy_reviewed(summary, reviewed):
    summary = summary or {}
    placeholders = summary.get("resource_placeholders", 0) > 0
    ok = not placeholders and (reviewed or not summary.get("needs_review"))
    if ok:
        detail = "Policy reviewed by an owner." if reviewed else "Policy has no wildcards or placeholders."
    elif placeholders:
        detail = "Generated policy contains resource placeholders (${...}) that an owner must replace."
    else:
        detail = "Policy contains wildcard actions or resources: an owner must review and mark it reviewed."
    return gate("POLICY_REVIEWED", ok, detail)


def no_new_access(result):
    """Gate on CheckNoNewAccess. Only a PASS passes. A comparison that did not run is never a silent pass:
    TOO_LARGE is shown as not passed but does not block (an owner compares manually); NO_EXISTING_POLICY,
    an API error ("ERROR:<code>") or no result at all block until the check runs and passes."""
    if result == "PASS":
        return gate("NO_NEW_ACCESS", True, "CheckNoNewAccess result: PASS (the new role does not exceed the user's current access).")
    if result == "FAIL":
        return gate("NO_NEW_ACCESS", False, "CheckNoNewAccess result: FAIL (new role must not exceed the user's current access).")
    if result == "TOO_LARGE":
        return gate("NO_NEW_ACCESS", False, "CheckNoNewAccess not run: the user's current policies are too large to compare. "
                    "An owner must confirm the new policy grants nothing the user cannot already do.", blocking=False)
    if result == "NO_EXISTING_POLICY":
        return gate("NO_NEW_ACCESS", False, "CheckNoNewAccess not run: no policy was found for the user, so any role "
                    "permission would be new access. Check the user's permissions before planning.")
    if isinstance(result, str) and result.startswith("ERROR:"):
        return gate("NO_NEW_ACCESS", False, f"CheckNoNewAccess could not run ({result[6:]}). Resolve the policy "
                    "(replace placeholders, fix validation errors), then review it again so the check reruns.")
    return gate("NO_NEW_ACCESS", False, "CheckNoNewAccess has not run for this policy. Review the policy so the check runs.")


def content_unchanged(stored_sha, live_sha, run_sha=None):
    """CONTENT_UNCHANGED: the plan's template and policy hash the same as when it was made or last reviewed
    (approved_content_sha256), and the same as when this run started. Anything that changed them without
    going through a review (a direct table write) blocks the run."""
    name = "CONTENT_UNCHANGED"
    if not stored_sha:
        return gate(name, False, "The plan does not record a hash of its template and policy (plans made before this "
                    "version did not). Create the plan again.")
    if live_sha != stored_sha:
        return gate(name, False, "The plan's template or policy changed after it was made or reviewed. Nothing was "
                    "deployed. Review the policy again, or create a new plan.")
    if run_sha is not None and run_sha != stored_sha:
        return gate(name, False, "The plan's template or policy changed after this run started. Nothing was deployed.")
    return gate(name, True, "The template and policy are the ones that were reviewed.")


def passrole_covered(calls, existing, proposed, ack=None, truncated=False):
    """iam:PassRole is invisible to CloudTrail, so neither Access Analyzer nor observed activity puts it in a plan.

    calls: observed role-passing operations (policy_tools.role_passing_calls)
    existing / proposed: policy_tools.passrole_grants() for the user's current policy and the plan's policy
    ack: owner confirmation that PassRole is not needed; only valid for the operations it covered
    """
    name = "PASSROLE_COVERED"
    existing, proposed, ack = existing or {}, proposed or {}, ack or None
    ops = [c["operation"] for c in calls or []]
    shown = ", ".join(ops[:5]) + (", ..." if len(ops) > 5 else "")
    if proposed.get("granted"):
        if proposed.get("any_resource"):
            wide = proposed.get("broad") or ['"*"']
            return gate(name, False, "The policy allows iam:PassRole on " + ", ".join(str(w) for w in wide[:3]) + ", which lets "
                        "the workload pass almost any role, including administrator roles, even with an iam:PassedToService "
                        "condition. Scope it to the specific role ARNs (or a narrow name prefix) the workload passes.")
        res = proposed.get("resources") or []
        if not res:
            return gate(name, False, "The policy appears to allow iam:PassRole but no role resource could be identified. "
                        "Scope it to specific role ARNs.")
        loose = proposed.get("no_service_condition") or []
        if loose:
            return gate(name, False, "The policy allows iam:PassRole on " + ", ".join(str(r) for r in loose[:3]) + " without "
                        "saying which service may receive the role. Add a StringEquals (or StringLike) condition on "
                        "iam:PassedToService for the exact service, for example ec2.amazonaws.com; an ...IfExists "
                        "condition does not count.")
        return gate(name, True, "The policy allows iam:PassRole on " + ", ".join(res[:3]) + (", ..." if len(res) > 3 else "") + ".")
    acked = bool(ack) and set(ops) <= set(ack.get("operations") or [])
    confirmed = f"{ack.get('by')} confirmed iam:PassRole is not needed ({ack.get('at')})" if ack else ""
    if ops:
        if acked:
            return gate(name, True, f"{confirmed} for {shown}.")
        where = (existing.get("resources") or []) + (existing.get("broad") or [])
        hint = (" The user's current policy allows it on: " + ", ".join(str(w) for w in where[:3]) + ".") if where else ""
        return gate(name, False, f"The key was used for {shown}, which need iam:PassRole when the call sets a role. "
                    "CloudTrail does not record iam:PassRole, so no generated or observed policy includes it. Add an "
                    "iam:PassRole statement scoped to the roles the workload passes, with an iam:PassedToService "
                    "condition, or confirm it is not needed." + hint)
    if existing.get("explicit"):
        on = (existing.get("resources") or []) + (existing.get("broad") or [])
        where = (" on " + ", ".join(str(w) for w in on[:3])) if on else ""
        if acked:
            return gate(name, True, f"{confirmed}; the user's current policy allows it explicitly{where}.")
        return gate(name, False, f"The user's current policy explicitly allows iam:PassRole{where}. No role-passing calls "
                    "were observed, but CloudTrail cannot show whether the key uses it. Add a scoped iam:PassRole "
                    "statement or confirm it is not needed.")
    parts = ["No role-passing API calls observed."]
    if existing.get("granted"):
        parts.append('The user\'s broad policy ("*", "iam:*" or NotAction) would also allow iam:PassRole; nothing suggests the key uses it.')
    if existing and not existing.get("checked", True):
        parts.append("The user's current policy was not checked.")
    if truncated:
        parts.append("The observed action list is capped at 40, so check CloudTrail for role-passing calls.")
    return gate(name, True, " ".join(parts))


def _rule_matches(rule, caller):
    checks = 0
    ip = caller.get("source_ip")
    ua = caller.get("user_agent") or ""
    exec_env = ((caller.get("ua") or {}).get("exec_env")) or ""
    if rule.get("source_ips"):
        checks += 1
        if ip not in rule["source_ips"]:
            return False
    if rule.get("source_cidrs"):
        checks += 1
        try:
            addr = ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            return False
        if not any(addr in ipaddress.ip_network(c, strict=False) for c in rule["source_cidrs"]):
            return False
    if rule.get("user_agent_contains"):
        checks += 1
        if not any(s in ua for s in rule["user_agent_contains"]):
            return False
    if rule.get("exec_env_prefix"):
        checks += 1
        if not exec_env.startswith(rule["exec_env_prefix"]):
            return False
    return checks > 0


def caller_accounted(caller, consumers):
    for c in consumers or []:
        for rule in c.get("match_rules", []) or []:
            if _rule_matches(rule, caller):
                return c.get("consumer_id")
    return None


def callers_accounted(callers, consumers):
    """Every observed caller fingerprint must map to a registered consumer before deactivation."""
    unaccounted = []
    for c in callers or []:
        if not caller_accounted(c, consumers):
            unaccounted.append({"source_ip": c.get("source_ip"), "user_agent": (c.get("user_agent") or "")[:120],
                                "count": c.get("count")})
    return gate("ALL_CALLERS_ACCOUNTED", not unaccounted,
                f"{len(unaccounted)} observed caller fingerprint(s) are not mapped to a registered consumer." if unaccounted
                else f"All {len(callers or [])} observed caller fingerprints map to registered consumers.") | {"unaccounted": unaccounted}


def old_key_quiet(events_after_cutover):
    n = len(events_after_cutover or [])
    return gate("OLD_KEY_QUIET", n == 0, "No use of the old key observed since cut-over." if n == 0
                else f"{n} event(s) signed by the old key after cut-over.") | {"events": (events_after_cutover or [])[:10]}


def healthy(alarm_states, lambda_result=None, metrics=None, require_signal=False):
    """WORKLOAD_HEALTHY. Fails on an alarm in ALARM, and also on an alarm that does not exist (MISSING) or has no
    data (INSUFFICIENT_DATA): neither is watching the workload. `metrics` are the Lambda function's own Errors and
    Invocations since cut-over (aws_ops.lambda_metrics); with `require_invocations` the function must have run.
    With `require_signal`, passing needs at least one signal: no alarms, no health Lambda and no metrics fails."""
    alarm_states = alarm_states or []
    problems = []
    by_state = {}
    for a in alarm_states:
        by_state.setdefault(a.get("state"), []).append(a["name"])
    if by_state.get("ALARM"):
        problems.append(f"Alarms in ALARM: {by_state['ALARM']}")
    if by_state.get("MISSING"):
        problems.append(f"Alarms not found (check the names): {by_state['MISSING']}")
    if by_state.get("INSUFFICIENT_DATA"):
        problems.append(f"Alarms with no data, so not watching anything yet: {by_state['INSUFFICIENT_DATA']}")
    if lambda_result is not None and lambda_result.get("healthy") is not True:
        problems.append("Health-check Lambda reported unhealthy.")
    if metrics is not None:
        if metrics.get("error"):
            problems.append(f"Could not read the function's metrics ({metrics['error']}).")
        else:
            if metrics.get("errors", 0) > 0:
                problems.append(f"Function {metrics.get('function')} had {metrics['errors']:g} error(s) since {metrics.get('since')} "
                                "(Lambda retries a failed asynchronous run up to twice, so one failed run can count up to 3).")
            if metrics.get("require_invocations") and metrics.get("invocations", 0) <= 0:
                problems.append(f"Function {metrics.get('function')} has not run since {metrics.get('since')}, so nothing "
                                "shows it works on the new role yet.")
    if require_signal and not alarm_states and lambda_result is None and metrics is None:
        problems.append("No health signal: add a CloudWatch alarm or a health-check Lambda to the plan.")
    if problems:
        return gate("WORKLOAD_HEALTHY", False, " ".join(problems))
    parts = [f"{len(alarm_states)} alarm(s) OK"] if alarm_states else []
    if lambda_result is not None:
        parts.append("health-check Lambda healthy")
    if metrics is not None:
        parts.append(f"function: {metrics.get('invocations', 0):g} run(s), 0 errors since {metrics.get('since')}")
    return gate("WORKLOAD_HEALTHY", True, ("All health checks passing: " + ", ".join(parts) + ".") if parts
                else "All health checks passing.")


def health_signals(pattern, health_alarms, health_check_lambda_arn, alarm_states=None):
    """HEALTH_SIGNALS: before any write, the plan must have something that would notice a broken workload.
    Lambda functions always have their own Errors/Invocations metrics; other workloads need an alarm or a
    health-check Lambda. With `alarm_states` (checked at preflight), every named alarm must exist."""
    names = list(health_alarms or [])
    missing = [a["name"] for a in alarm_states or [] if a.get("state") == "MISSING"]
    if missing:
        return gate("HEALTH_SIGNALS", False, f"Health alarms not found in the account (check the names): {missing}.")
    has_metrics = pattern == "LAMBDA_EXECUTION_ROLE"
    if not (names or health_check_lambda_arn or has_metrics):
        return gate("HEALTH_SIGNALS", False, "No health signal: add at least one CloudWatch alarm (or a health-check "
                    "Lambda) that goes into ALARM when this workload fails, then generate the plan again.")
    parts = ([f"{len(names)} alarm(s)"] if names else []) + (["health-check Lambda"] if health_check_lambda_arn else []) \
        + (["the function's Errors and Invocations metrics"] if has_metrics else [])
    return gate("HEALTH_SIGNALS", True, "Watched by " + ", ".join(parts) + ".")


def role_trust(checks):
    """ROLE_TRUST_UPDATED: every role the key assumes must trust the workload's role before cut-over.
    `checks` come from aws_ops.role_trust_check; roles outside the scanned accounts cannot be checked (non-blocking)."""
    blocking = [c for c in checks or [] if c.get("checked") and not c.get("trusted")]
    unchecked = [c["role_arn"] for c in checks or [] if not c.get("checked")]
    if blocking:
        return gate("ROLE_TRUST_UPDATED", False, "Not yet trusted by " + "; ".join(
            f"{c['role_arn']} ({c.get('reason')})" for c in blocking) + ". Add the workload role to their trust policies.")
    detail = f"All {len(checks or [])} assumed role(s) trust the workload role." if checks else "The key assumes no roles."
    if unchecked:
        return gate("ROLE_TRUST_UPDATED", True, f"Could not check {unchecked}: confirm by hand.", blocking=False)
    return gate("ROLE_TRUST_UPDATED", True, detail)


def pattern_enabled(pattern, allowed):
    """PATTERN_ENABLED: the deployment only executes patterns it lists (allowedMigrationPatterns)."""
    allowed = list(allowed or [])
    ok = pattern in allowed
    return gate("PATTERN_ENABLED", ok, f"{pattern} is enabled in this deployment." if ok else (
        f"{pattern} is not enabled in this deployment (enabled: {', '.join(allowed) or 'none'}). Only patterns that "
        "have been tested end to end are enabled; this plan can be reviewed and followed by hand, not executed."))


def workload_role_opted_in(role_name, opted_in):
    """WORKLOAD_ROLE_OPTED_IN: an existing workload role must be tagged before Access Key Migration Assistant may add a policy to it."""
    if not role_name:
        return gate("WORKLOAD_ROLE_OPTED_IN", True, "Access Key Migration Assistant creates a new role under /access-key-migration/.")
    if opted_in is None:
        return gate("WORKLOAD_ROLE_OPTED_IN", False, f"Could not read the tags of role {role_name}.")
    return gate("WORKLOAD_ROLE_OPTED_IN", opted_in, f"Role {role_name} is opted in." if opted_in else (
        f"Role {role_name} is not tagged access-key-migration:remediation-allowed=true, so Access Key Migration Assistant may not add the policy to it. "
        "IAM -> Roles -> the role -> Tags -> add the tag, then generate the plan again."))


def one_plan_per_key(other_active_plans):
    """ONE_PLAN_PER_KEY: no other plan for the same key may be executing or observing."""
    others = [p.get("plan_id") for p in other_active_plans or []]
    return gate("ONE_PLAN_PER_KEY", not others, "No other plan for this key is running." if not others else
                f"Plan(s) {', '.join(others)} for this key are already running or observing. Let them finish first.")


def all_passed(gates):
    return all(g["passed"] for g in gates if g.get("blocking", True))


def failures(gates):
    return [g for g in gates if g.get("blocking", True) and not g["passed"]]
