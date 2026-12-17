# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Managed recurring rotation (Phase 5) - a fallback lifecycle control, not a substitute for roles.

Hard constraints:
  * an IAM user can have at most two keys -> a free slot is required,
  * the secret is only available at creation -> it is created and written to Secrets Manager in the
    SAME invocation and never returned, logged, put in workflow state or sent to the model,
  * failed or unverified runs never delete the old key.
"""
import json
import uuid
from datetime import timedelta

from botocore.exceptions import BotoCoreError, ClientError

from akm_common import audit, store
from akm_common.aws import discovery_session, remediation_session, client, local_client
from akm_common.config import Settings
from akm_common.timeutil import utcnow, iso, to_dt
from akm_common.validate import mask_key_id
from remediation import gates as G
from remediation import trigger_check as TC
from remediation.aws_ops import key_used_since, alarm_states
from remediation.notify import notify

AUTOMATABLE_CONSUMERS = ("ECS_SERVICE", "LAMBDA_FUNCTION")


class GateFailed(Exception):
    pass


class ValidationFailed(Exception):
    pass


class RunRefused(Exception):
    """This run must not start: another run holds the user, or a scheduled run is not due.

    Recorded as a refusal (policy last_refused), never as the result of the run that is in progress."""


class KeySlotTaken(Exception):
    """The user no longer has exactly the one active key preflight saw; no key was created."""


RUN_FIELD = "current_run"

# Threat model T7: only these fields of a run's input are used. Anything else in it (an "approvals" or
# "require_approval" value, say) is dropped, so the caller of StartExecution cannot fill in what the workflow decides.
RUN_INPUT_FIELDS = ("account_id", "user_name", "trigger", "requested_by", "requested_by_sub", "requested_at",
                    "execution_arn")
# A scheduled run that would skip its approval waits for CloudTrail to show who started it: checked every
# TRIGGER_CHECK_WAIT_SECONDS (the WaitForTrail state in rotation.asl.json), up to TRIGGER_CHECK_ATTEMPTS times.
TRIGGER_CHECK_WAIT_SECONDS = 300
TRIGGER_CHECK_ATTEMPTS = 6


def _opt_out_days(s):
    return int(getattr(s, "rotation_opt_out_days", 0) or G.ROTATION_OPT_OUT_MAX_DAYS)


def policy_pk(account, user):
    return f"ROTATION#{account}#{user}"


def _live_user_id(iam, user_name):
    """The IAM user's ID as IAM reports it now, or None if the user cannot be read (for example, it was deleted)."""
    try:
        return iam.get_user(UserName=user_name)["User"].get("UserId")
    except ClientError as e:
        if (e.response.get("Error") or {}).get("Code") == "NoSuchEntity":
            return None
        raise


def _policy(s, ctx, in_flight=False):
    """The policy. A new run needs it enabled; a run already past preflight carries on if it is disabled later
    (disabling stops future runs, it does not undo this one)."""
    p = store.get(s.table_name, policy_pk(ctx["account_id"], ctx["user_name"]), "POLICY")
    if not p or (p.get("status") == "DISABLED" and not in_flight):
        raise GateFailed("Rotation policy not found or disabled")
    return p


def _execution(ctx):
    return ctx.get("execution_arn") or ""


def _run_step(s, ctx, step):
    if _execution(ctx):
        store.update_run(s.table_name, policy_pk(ctx["account_id"], ctx["user_name"]), "POLICY", RUN_FIELD,
                         _execution(ctx), {"step": step, "step_at": iso(utcnow())})


def run_due(pol, now, trigger):
    """A scheduled run is due one interval after the last successful run (or after approval). Manual runs are
    always due. Guards against a schedule that fires early, for example at creation."""
    if trigger != "schedule":
        return True, "Started by hand."
    days = float(pol.get("interval_days") or 90)
    last = ((pol.get("last_run") or {}).get("at") if (pol.get("last_run") or {}).get("outcome") == "SUCCEEDED" else None)
    since = last or pol.get("approved_at")
    if not since:
        return True, "No earlier run."
    due_at = to_dt(since) + timedelta(days=max(days - 1, 0))
    if now >= due_at:
        return True, f"Due since {iso(due_at)}."
    return False, f"Not due until {iso(due_at)} (every {days:g} days; last {'run' if last else 'approval'} {since})."


def _subject(ctx):
    return f"rotation:{ctx['account_id']}:{ctx['user_name']}"


def preflight(ctx, s):
    ctx = {k: ctx[k] for k in RUN_INPUT_FIELDS if k in ctx}  # Nothing else from the input (T7)
    ctx["approvals"] = {}
    pol = _policy(s, ctx)
    # The input says how the run started: "manual" from the dashboard, "schedule" from the rotation schedule (older
    # schedules say nothing). Threat model T7: that claim only ever makes a run stricter. A run that says "schedule" must
    # be due (run_due), and it skips its approval only once CloudTrail shows the schedule's role started it
    # (verify_trigger). An unknown value is treated as a run started by hand, which always waits for an approver.
    claimed = ctx.get("trigger") or "schedule"
    ctx["trigger"] = claimed if claimed in ("schedule", "manual") else "manual"
    now = utcnow()
    due, why = run_due(pol, now, ctx["trigger"])
    if not due:
        raise RunRefused(why)
    if not _execution(ctx):
        ctx["execution_arn"] = f"local-{uuid.uuid4().hex[:12]}"
    run = {"execution_arn": _execution(ctx), "started_at": iso(now), "trigger": ctx["trigger"],
           "requested_by": ctx.get("requested_by"), "step": "PREFLIGHT", "step_at": iso(now)}
    if not store.claim_run(s.table_name, policy_pk(ctx["account_id"], ctx["user_name"]), "POLICY", RUN_FIELD, run):
        cur = (store.get(s.table_name, policy_pk(ctx["account_id"], ctx["user_name"]), "POLICY") or {}).get(RUN_FIELD) or {}
        raise RunRefused(f"Another rotation run is in progress for {ctx['user_name']}: started {cur.get('started_at')} "
                         f"({cur.get('trigger') or 'unknown'}{' by ' + cur['requested_by'] if cur.get('requested_by') else ''}), "
                         f"now at {cur.get('step')}, execution {str(cur.get('execution_arn')).split(':')[-1]}.")
    sess = discovery_session(ctx["account_id"], s, "rotation-read")
    iam = client(sess, "iam")
    # The policy was approved for one IAM user. A user deleted and created again with the same name is a different
    # principal with a new user ID: nothing carries over to it. (After the approval wait, create_and_store requires the
    # old key preflight saw, which a re-created user cannot have.)
    principal_gate = G.same_principal(pol.get("user_id"), _live_user_id(iam, ctx["user_name"]))
    keys = iam.list_access_keys(UserName=ctx["user_name"])["AccessKeyMetadata"]
    active = [k for k in keys if k["Status"] == "Active"]
    old_key = active[0]["AccessKeyId"] if len(active) == 1 else None
    bundle = store.key_bundle(s.table_name, old_key) if old_key else {}
    prof = bundle.get("profile") or {"flags": {}, "status": "Active", "sibling_key_ids": [k["AccessKeyId"] for k in keys[1:]]}
    prof["sibling_key_ids"] = [k["AccessKeyId"] for k in keys if k["AccessKeyId"] != old_key]
    # Checked before the secret is even described: a policy stored before this check may name another account's secret.
    secret_gate = G.secret_in_key_account(pol.get("secret_arn"), ctx["account_id"])
    desc = {}
    if secret_gate["passed"]:
        sm = client(sess, "secretsmanager", pol["secret_region"])
        desc = sm.describe_secret(SecretId=pol["secret_arn"])
    tags = {t["Key"]: t["Value"] for t in desc.get("Tags", [])}
    callers = (((bundle.get("usage") or {}).get("windows") or {}).get("90") or {}).get("callers", [])
    consumers = pol.get("consumers", [])
    gates = [
        G.writes_enabled(s.enable_writes),
        principal_gate,
        G.gate("SINGLE_ACTIVE_KEY", old_key is not None, f"{len(active)} active keys; exactly one is required."),
        G.two_key_room(prof),
        G.not_root(prof), G.not_quarantined(prof),
        secret_gate,
        G.gate("SECRET_MANAGED", tags.get("access-key-migration:managed") == "true",
               "Secret must carry tag access-key-migration:managed=true."),
        G.gate("SECRET_NOT_SELF_ROTATING", not desc.get("RotationEnabled"),
               "Secret already has Secrets Manager rotation enabled; use one rotation mechanism."),
        G.gate("CONSUMERS_AUTOMATABLE", bool(consumers) and all(c.get("type") in AUTOMATABLE_CONSUMERS for c in consumers),
               "Every consumer must be an ECS service or Lambda function Access Key Migration Assistant can redeploy."),
        G.callers_accounted(callers, consumers),
        G.telemetry_sufficient(bundle.get("recommendation")),
    ]
    # Approval may be skipped only for scheduled runs of a policy two people approved, after its first approved
    # runs succeeded (gates.rotation_run_needs_approval). Before, any operator could opt out at creation.
    # Threat model T7: the trigger is not confirmed yet. If the policy would let a scheduled run skip its approval, the
    # run first waits for CloudTrail to confirm the schedule started it; until then the approval stays on.
    needs_approval, approval_reason = G.rotation_run_needs_approval(pol, ctx["trigger"], now, _opt_out_days(s))
    verify = not needs_approval
    if verify:
        needs_approval = True
        approval_reason = ("Confirming in CloudTrail that the rotation schedule started this run; the approval is "
                           "skipped only if it did.")
    ctx.update({"old_key_id": old_key, "gates": gates, "secret_arn": pol["secret_arn"], "secret_region": pol["secret_region"],
                "regions": sorted({c.get("region") for c in consumers if c.get("region")} | {s.home_region}),
                "require_approval": needs_approval, "approval_reason": approval_reason, "started_at": iso(utcnow()),
                "verify_trigger": verify, "trigger_confirmed": False,
                "trigger_check": {"attempts": 0, "max_attempts": TRIGGER_CHECK_ATTEMPTS, "retry": False},
                "validation": {"attempts": 0, "max_attempts": int(pol.get("validation_attempts", 24)), "retry": False}})
    audit.record(s.audit_table_name, _subject(ctx), "ROTATION_PREFLIGHT", "system",
                 {"gates": gates, "trigger": ctx["trigger"], "execution": _execution(ctx).split(":")[-1],
                  "approval_required": needs_approval, "approval_reason": approval_reason, "trigger_check": verify},
                 "OK" if G.all_passed(gates) else "BLOCKED")
    if not G.all_passed(gates):
        notify(s.approvals_topic_arn, "Access Key Migration Assistant: rotation blocked", f"{_subject(ctx)}: " +
               "; ".join(g["detail"] for g in G.failures(gates)))
        raise GateFailed("; ".join(f"{g['name']}: {g['detail']}" for g in G.failures(gates)))
    _run_step(s, ctx, "CONFIRMING_SCHEDULE" if verify else
              ("WAITING_FOR_APPROVAL" if ctx["require_approval"] else "CREATING_KEY"))
    return ctx


def verify_trigger(ctx, s):
    """Threat model T7: a scheduled run may skip its approval only if CloudTrail shows the rotation
    schedule's role started it. Looks up this execution's StartExecution call in the Access Key Migration Assistant account's CloudTrail
    event history, and is retried every few minutes while CloudTrail catches up. Anything else - another principal,
    no event in time, an error - leaves the approval on. The policy is read again, so an opt-out that lapsed or a
    policy disabled while the run waited also leaves it on."""
    chk = dict(ctx.get("trigger_check") or {})
    chk["attempts"] = int(chk.get("attempts") or 0) + 1
    chk["max_attempts"] = int(chk.get("max_attempts") or TRIGGER_CHECK_ATTEMPTS)
    chk["retry"] = False
    now = utcnow()
    started = to_dt(ctx.get("started_at")) or now
    principal = None
    try:
        records = TC.lookup_start_records(local_client("cloudtrail", s.home_region), started, now)
        status, principal = TC.classify_start(TC.find_start(records, _execution(ctx)), getattr(s, "scheduler_role_arn", ""))
    except (ClientError, BotoCoreError) as e:
        status = "ERROR"
        chk["last_error"] = str(e)[:300]
    chk.update({"status": status, "principal": principal, "checked_at": iso(now)})
    if status in ("NOT_FOUND", "ERROR") and chk["attempts"] < chk["max_attempts"]:
        chk["retry"] = True
        ctx["trigger_check"] = chk
        return ctx
    if status == "SCHEDULER":
        ctx["trigger_confirmed"] = True
        pol = _policy(s, ctx, in_flight=True)
        if pol.get("status") == "DISABLED":
            needs, reason = True, "The policy was disabled while the run waited; it waits for an approver."
        else:
            needs, reason = G.rotation_run_needs_approval(pol, "schedule", now, _opt_out_days(s))
        ctx["require_approval"], ctx["approval_reason"] = needs, "CloudTrail confirms the rotation schedule started this run. " + reason
    elif status == "OTHER":
        ctx["require_approval"] = True
        ctx["approval_reason"] = (f"This run says it was scheduled, but CloudTrail shows {principal or 'another principal'} "
                                  "started it, not the rotation schedule, so it waits for an approver.")
        notify(s.approvals_topic_arn, "Access Key Migration Assistant: rotation run not started by its schedule",
               f"{_subject(ctx)}: execution {_execution(ctx).split(':')[-1]} said it was scheduled but was started by "
               f"{principal or 'another principal'}. It waits for an approver; check who started it.")
    else:
        minutes = TRIGGER_CHECK_WAIT_SECONDS * chk["max_attempts"] // 60
        ctx["require_approval"] = True
        ctx["approval_reason"] = (f"CloudTrail did not show who started this run within about {minutes} minutes, so it "
                                  "waits for an approver.")
    ctx["trigger_check"] = chk
    audit.record(s.audit_table_name, _subject(ctx), "ROTATION_TRIGGER_CHECKED", "system",
                 {"status": status, "principal": principal, "attempts": chk["attempts"],
                  "approval_required": ctx["require_approval"], "approval_reason": ctx["approval_reason"]},
                 "OK" if status == "SCHEDULER" else "WARN")
    _run_step(s, ctx, "WAITING_FOR_APPROVAL" if ctx["require_approval"] else "CREATING_KEY")
    return ctx


def create_and_store(ctx, s):
    pol = _policy(s, ctx)
    fields = pol.get("secret_fields") or {"access_key_id": "AccessKeyId", "secret_access_key": "SecretAccessKey"}
    # Again right before the key is created and written: the run context, not only the policy, must name a secret
    # in the user's own account.
    for arn in (ctx.get("secret_arn"), pol.get("secret_arn")):
        if not G.secret_in_key_account(arn, ctx["account_id"])["passed"]:
            raise GateFailed("SECRET_IN_KEY_ACCOUNT: the secret is not in the key's account; no key was created.")
    sess = remediation_session(ctx["account_id"], s, "rotation")
    iam = client(sess, "iam")
    sm = client(sess, "secretsmanager", ctx["secret_region"])
    desc = sm.describe_secret(SecretId=ctx["secret_arn"])
    previous = next(v for v, st in desc["VersionIdsToStages"].items() if "AWSCURRENT" in st)
    # Count again right before creating: preflight ran before the approval wait, which can last days.
    keys = iam.list_access_keys(UserName=ctx["user_name"])["AccessKeyMetadata"]
    others = sorted(k["AccessKeyId"][-4:] for k in keys if k["AccessKeyId"] != ctx.get("old_key_id"))
    old = next((k for k in keys if k["AccessKeyId"] == ctx.get("old_key_id")), None)
    if others or not old or old.get("Status") != "Active":
        raise KeySlotTaken(f"{ctx['user_name']} no longer has exactly one active key (the one preflight saw): "
                           f"old key {'missing' if not old else old.get('Status')}, other keys {others or 'none'}. "
                           "No key was created.")
    try:
        current = json.loads(sm.get_secret_value(SecretId=ctx["secret_arn"], VersionStage="AWSCURRENT").get("SecretString") or "{}")
        if not isinstance(current, dict):
            current = {}
    except ValueError:
        current = {}
    created = iam.create_access_key(UserName=ctx["user_name"])["AccessKey"]
    new_key_id = created["AccessKeyId"]
    token = str(uuid.uuid4())
    try:
        current[fields["access_key_id"]] = new_key_id
        current[fields["secret_access_key"]] = created["SecretAccessKey"]
        sm.put_secret_value(SecretId=ctx["secret_arn"], ClientRequestToken=token,
                            SecretString=json.dumps(current), VersionStages=["AWSCURRENT"])
    except Exception:
        iam.delete_access_key(UserName=ctx["user_name"], AccessKeyId=new_key_id)
        raise
    finally:
        created.clear()
        current.clear()
    ctx.update({"new_key_id": new_key_id, "previous_secret_version": previous, "new_secret_version": token,
                "secret_written_at": iso(utcnow())})
    audit.record(s.audit_table_name, _subject(ctx), "ROTATION_KEY_CREATED", "system",
                 {"new_key_id": new_key_id, "secret_version": token})
    _run_step(s, ctx, "VALIDATING_NEW_KEY")
    return ctx


def refresh_consumers(ctx, s, reason="rotation"):
    pol = _policy(s, ctx, in_flight=True)
    sess = remediation_session(ctx["account_id"], s, "rotation")
    refreshed = []
    for c in pol.get("consumers", []):
        if c["type"] == "ECS_SERVICE":
            client(sess, "ecs", c["region"]).update_service(cluster=c["cluster"], service=c["service"], forceNewDeployment=True)
        elif c["type"] == "LAMBDA_FUNCTION":
            lam = client(sess, "lambda", c["region"])
            cfg = lam.get_function_configuration(FunctionName=c["resource_arn"])
            env = dict((cfg.get("Environment") or {}).get("Variables") or {})
            env["ACCESS_KEY_MIGRATION_CREDENTIAL_VERSION"] = ctx.get("new_secret_version") if reason == "rotation" else ctx.get("previous_secret_version")
            lam.update_function_configuration(FunctionName=c["resource_arn"], Environment={"Variables": env})
        refreshed.append(c["consumer_id"])
    ctx["refreshed_at"] = iso(utcnow())
    ctx["consumers_ready"] = False
    audit.record(s.audit_table_name, _subject(ctx), "ROTATION_CONSUMERS_REFRESHED", "system", {"consumers": refreshed, "reason": reason})
    return ctx


def check_consumers(ctx, s):
    pol = _policy(s, ctx, in_flight=True)
    sess = remediation_session(ctx["account_id"], s, "rotation")
    ready = True
    for c in pol.get("consumers", []):
        if c["type"] == "ECS_SERVICE":
            svc = client(sess, "ecs", c["region"]).describe_services(cluster=c["cluster"], services=[c["service"]])["services"][0]
            primary = next((d for d in svc.get("deployments", []) if d.get("status") == "PRIMARY"), {})
            if primary.get("rolloutState") == "FAILED":
                raise ValidationFailed(f"ECS deployment failed for {c['consumer_id']}")
            ready &= primary.get("rolloutState") == "COMPLETED"
        elif c["type"] == "LAMBDA_FUNCTION":
            cfg = client(sess, "lambda", c["region"]).get_function_configuration(FunctionName=c["resource_arn"])
            if cfg.get("LastUpdateStatus") == "Failed":
                raise ValidationFailed(f"Lambda update failed for {c['consumer_id']}")
            ready &= cfg.get("LastUpdateStatus") == "Successful"
    ctx["consumers_ready"] = ready
    return ctx


def validate_new_key(ctx, s):
    pol = _policy(s, ctx, in_flight=True)
    sess = discovery_session(ctx["account_id"], s, "rotation-read")
    v = ctx["validation"]
    v["attempts"] += 1
    grace = timedelta(minutes=int(pol.get("cutover_grace_minutes", 20)))
    new_seen = key_used_since(sess, ctx["new_key_id"], ctx["refreshed_at"], ctx["regions"])
    old_after = key_used_since(sess, ctx["old_key_id"], to_dt(ctx["refreshed_at"]) + grace, ctx["regions"])         if utcnow() > to_dt(ctx["refreshed_at"]) + grace else []
    alarms = alarm_states(sess, ctx["regions"][0], pol.get("health_alarms") or [])
    health = G.healthy(alarms)
    quiet = G.old_key_quiet(old_after)
    need_new = pol.get("require_new_key_observed", True)
    v.update({"new_key_observed": bool(new_seen), "old_key_quiet": quiet, "health": health, "at": iso(utcnow())})
    if not health["passed"]:
        raise ValidationFailed(health["detail"])
    settled = utcnow() > to_dt(ctx["refreshed_at"]) + grace + timedelta(minutes=15)  # LookupEvents delay
    ok = quiet["passed"] and settled and (new_seen or not need_new)
    v["passed"] = bool(ok)
    v["retry"] = not ok and v["attempts"] < v["max_attempts"]
    if not ok and not v["retry"]:
        raise ValidationFailed(f"New key observed: {bool(new_seen)}; {quiet['detail']}")
    ctx["validation"] = v
    return ctx


def deactivate_old(ctx, s):
    if not ctx["validation"].get("passed"):
        raise GateFailed("Validation has not passed")
    sess = remediation_session(ctx["account_id"], s, "rotation")
    client(sess, "iam").update_access_key(UserName=ctx["user_name"], AccessKeyId=ctx["old_key_id"], Status="Inactive")
    now = utcnow()
    ctx["deactivated_at"] = iso(now)
    pol = _policy(s, ctx, in_flight=True)
    days = float(pol.get("observation_days", s.observation_window_days))  # fractional, like migrations
    ctx["observation"] = {"until": iso(now + timedelta(days=days)), "healthy": True, "done": False, "checks": 0,
                          "check_interval_seconds": s.observation_check_seconds}
    audit.record(s.audit_table_name, _subject(ctx), "ROTATION_OLD_KEY_DEACTIVATED", "system", {"old_key_id": ctx["old_key_id"]})
    _run_step(s, ctx, "OBSERVING_OLD_KEY_INACTIVE")
    notify(s.approvals_topic_arn, "Access Key Migration Assistant: old key turned off", deactivation_message(ctx, days))
    return ctx


def deactivation_message(ctx, days):
    """Email sent when rotation turns the old key off. Says what happened, what happens next and how to undo."""
    old, new = mask_key_id(ctx["old_key_id"]), mask_key_id(ctx.get("new_key_id"))
    until = ctx["observation"]["until"]
    return (f"{_subject(ctx)}: the old key {old} is now Inactive. The workload uses the new key {new}.\n\n"
            f"Access Key Migration Assistant watches for {days:g} day(s), until {until} UTC. It deletes the old key only if the health "
            f"alarms stay OK and nothing tries to use the old key. If either fails, it turns the old key back on "
            f"and sends another email.\n\n"
            f"To undo now, stop the rotation run on the Access Key Migration Assistant dashboard, or run:\n"
            f"aws iam update-access-key --user-name {ctx['user_name']} --access-key-id {ctx['old_key_id']} --status Active")


def health_check(ctx, s):
    pol = _policy(s, ctx, in_flight=True)
    sess = discovery_session(ctx["account_id"], s, "rotation-read")
    health = G.healthy(alarm_states(sess, ctx["regions"][0], pol.get("health_alarms") or []))
    attempts = key_used_since(sess, ctx["old_key_id"], ctx["deactivated_at"], ctx["regions"])
    obs = ctx["observation"]
    obs["checks"] += 1
    obs["healthy"] = health["passed"] and not attempts
    obs["detail"] = health["detail"] if not attempts else f"{len(attempts)} attempt(s) to use the deactivated key."
    obs["done"] = utcnow() >= to_dt(obs["until"])
    ctx["observation"] = obs
    return ctx


def delete_old(ctx, s):
    obs = ctx.get("observation") or {}
    if not (obs.get("done") and obs.get("healthy")):
        raise GateFailed("Observation not completed healthily")
    sess = remediation_session(ctx["account_id"], s, "rotation")
    iam = client(sess, "iam")
    keys = {k["AccessKeyId"]: k for k in iam.list_access_keys(UserName=ctx["user_name"])["AccessKeyMetadata"]}
    if keys.get(ctx["old_key_id"], {}).get("Status") != "Inactive":
        raise GateFailed("Old key is not Inactive; refusing to delete")
    iam.delete_access_key(UserName=ctx["user_name"], AccessKeyId=ctx["old_key_id"])
    ctx["deleted_at"] = iso(utcnow())
    audit.record(s.audit_table_name, _subject(ctx), "ROTATION_OLD_KEY_DELETED", "system", {"old_key_id": ctx["old_key_id"]})
    notify(s.approvals_topic_arn, "Access Key Migration Assistant: rotation finished",
           f"{_subject(ctx)}: the old key {mask_key_id(ctx['old_key_id'])} was deleted after a healthy observation. "
           f"The new key {mask_key_id(ctx.get('new_key_id'))} stays in Secrets Manager.")
    return ctx


def _revert_secret(ctx, s, sess):
    if ctx.get("new_secret_version") and ctx.get("previous_secret_version"):
        client(sess, "secretsmanager", ctx["secret_region"]).update_secret_version_stage(
            SecretId=ctx["secret_arn"], VersionStage="AWSCURRENT",
            MoveToVersionId=ctx["previous_secret_version"], RemoveFromVersionId=ctx["new_secret_version"])


def rollback(ctx, s):
    """Restore the previous credential everywhere. Never deletes the old key."""
    sess = remediation_session(ctx["account_id"], s, "rotation-rollback")
    iam = client(sess, "iam")
    steps = []
    if ctx.get("deactivated_at") and ctx.get("old_key_id"):
        iam.update_access_key(UserName=ctx["user_name"], AccessKeyId=ctx["old_key_id"], Status="Active")
        steps.append("old key reactivated")
    if ctx.get("new_secret_version"):
        _revert_secret(ctx, s, sess)
        steps.append("secret reverted to previous version")
        refresh_consumers(ctx, s, reason="rollback")
        steps.append("consumers refreshed")
    if ctx.get("new_key_id"):
        iam.update_access_key(UserName=ctx["user_name"], AccessKeyId=ctx["new_key_id"], Status="Inactive")
        steps.append("new key deactivated (kept for review)")
    audit.record(s.audit_table_name, _subject(ctx), "ROTATION_ROLLED_BACK", "system", {"steps": steps, "error": ctx.get("error")}, "FAILED")
    notify(s.approvals_topic_arn, "Access Key Migration Assistant: rotation rolled back", f"{_subject(ctx)}: {ctx.get('error')}. Steps: {steps}")
    # A rolled-back run turns the approval before each run back on until enough approved runs succeed again.
    _update_policy(s, ctx, "FAILED", extra={"approved_successful_runs": 0})
    return ctx


def _error_text(err):
    """The readable part of a Step Functions error ({'Error', 'Cause'}), not the whole Lambda stack trace."""
    if not err:
        return None
    if isinstance(err, dict):
        cause = err.get("Cause")
        try:
            msg = json.loads(cause).get("errorMessage") if cause else None
        except (TypeError, ValueError, AttributeError):
            msg = cause
        return f"{err.get('Error')}: {msg or ''}".strip(": ")[:500]
    return str(err)[:500]


def _update_policy(s, ctx, outcome, extra=None):
    """Record this run's result and release the user. Only the run that holds the user writes last_run, so a
    second run that was turned away cannot overwrite the result of the one in progress. `extra` attributes
    (the approved-run count) are written only by the run that holds the user, with last_run."""
    pk = policy_pk(ctx["account_id"], ctx["user_name"])
    last = {"at": iso(utcnow()), "outcome": outcome, "old_key_id": ctx.get("old_key_id"), "new_key_id": ctx.get("new_key_id"),
            "trigger": ctx.get("trigger"), "execution": _execution(ctx).split(":")[-1] or None,
            "error": _error_text(ctx.get("error"))}
    attrs = {"last_run": last, **(extra or {})}
    if _execution(ctx) and store.release_run(s.table_name, pk, "POLICY", RUN_FIELD, _execution(ctx), attrs):
        return True
    pol = store.get(s.table_name, pk, "POLICY") or {}
    if pol.get(RUN_FIELD):  # another run holds the user: this one was refused, keep its result separate
        store.update_attrs(s.table_name, pk, "POLICY", {"last_refused": last})
        return False
    store.update_attrs(s.table_name, pk, "POLICY", attrs)
    return True


def finalize(ctx, s):
    # Count runs that an approver approved and that succeeded; the opt-out applies only after enough of them.
    extra = {}
    if ((ctx.get("approvals") or {}).get("run") or {}).get("decision") == "APPROVED":
        pol = store.get(s.table_name, policy_pk(ctx["account_id"], ctx["user_name"]), "POLICY") or {}
        extra["approved_successful_runs"] = int(pol.get("approved_successful_runs") or 0) + 1
    _update_policy(s, ctx, "SUCCEEDED", extra=extra)
    audit.record(s.audit_table_name, _subject(ctx), "ROTATION_COMPLETED", "system",
                 {"new_key_id": ctx.get("new_key_id"), "old_key_id": ctx.get("old_key_id"),
                  "approved": bool(extra), **extra})
    return ctx


def record_blocked(ctx, s):
    """Preflight, or the key re-count before CreateAccessKey, stopped the run before anything changed."""
    err = ctx.get("error") or {}
    refused = isinstance(err, dict) and err.get("Error") == "RunRefused"
    if refused:  # not due, or another run holds the user: this run never held it
        store.update_attrs(s.table_name, policy_pk(ctx["account_id"], ctx["user_name"]), "POLICY",
                           {"last_refused": {"at": iso(utcnow()), "trigger": ctx.get("trigger") or "schedule",
                                             "execution": _execution(ctx).split(":")[-1] or None,
                                             "reason": _error_text(err)}})
        audit.record(s.audit_table_name, _subject(ctx), "ROTATION_RUN_REFUSED", "system", {"reason": _error_text(err)}, "BLOCKED")
        return ctx
    _update_policy(s, ctx, "BLOCKED")
    return ctx


ACTIONS = {f.__name__: f for f in (preflight, verify_trigger, create_and_store, refresh_consumers, check_consumers,
                                   validate_new_key, deactivate_old, health_check, delete_old, rollback, finalize,
                                   record_blocked)}


def handler(event, context):
    ctx = event["ctx"]
    if event.get("execution_arn"):
        # $$.Execution.Id, passed by the state machine. Threat model T7: always this one, never an
        # execution_arn written into the run's input, which the trigger check relies on.
        ctx["execution_arn"] = event["execution_arn"]
    return ACTIONS[event["action"]](ctx, Settings.load())
