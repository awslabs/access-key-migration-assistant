# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Access Key Migration Assistant REST API (API Gateway proxy + Cognito authorizer).

Roles (Cognito groups): access-key-migration-viewers (read), access-key-migration-operators (scan, plans, consumers,
execute), access-key-migration-approvers (approve production steps). Approver != requester is enforced.
"""
import hashlib
import json
from datetime import timedelta
import os
import re
import uuid

import boto3
from botocore.exceptions import ClientError

from akm_common import audit, store
from akm_common.config import Settings
from akm_common.jsonutil import dumps
from akm_common.labels import ACTIVE_PLAN_STATUSES
from akm_common.log import error, warn
from akm_common.timeutil import utcnow, iso
from akm_common.token_verify import TokenError, TokenExpiredError, bearer_token, verify_id_token
from akm_common.validate import (ValidationError, access_key_id, account_id as v_account, iam_name, region as v_region,
                                 secret_arn_parts)
from remediation import gates as G
from remediation import stop
from remediation.plan_model import content_sha256

VIEW, OPERATE, APPROVE = "access-key-migration-viewers", "access-key-migration-operators", "access-key-migration-approvers"
GROUP_RANK = {VIEW: 1, OPERATE: 2, APPROVE: 2}
CONSUMER_TYPES = ("ECS_SERVICE", "LAMBDA_FUNCTION", "MANUAL", "MIGRATION_TARGET", "OTHER")
_SCHEDULE_SAFE = re.compile(r"[^0-9a-zA-Z_.-]")
_ROUTES = []
_clients = {}


def aws(name):
    if name not in _clients:
        _clients[name] = boto3.client(name)
    return _clients[name]


class ApiError(Exception):
    def __init__(self, status, message, **extra):
        super().__init__(message)
        self.status, self.message, self.extra = status, message, extra


def route(method, pattern, groups=(VIEW, OPERATE, APPROVE)):
    def deco(fn):
        _ROUTES.append((method, re.compile("^" + pattern + "$"), fn, groups))
        return fn
    return deco


def verified_claims(event, verify=None):
    """Claims of the caller's Cognito ID token, checked in this function .

    API Gateway's authorizer has already checked the token, but the function used to trust the claims the authorizer
    puts in the event, so anyone allowed to invoke the function directly could put any user and groups there. Now
    the token in the Authorization header is verified here (signature, issuer, app client, ID token, expiry) and
    only its claims are used. If the authorizer's claims are present they must name the same user."""
    if verify is None:
        def verify(token):
            return verify_id_token(token, os.environ.get("AKM_USER_POOL_ID"), os.environ.get("AKM_USER_POOL_CLIENT_ID"))
    headers = event.get("headers") or {}
    if not headers and event.get("multiValueHeaders"):
        headers = {k: (v or [""])[0] for k, v in event["multiValueHeaders"].items()}
    try:
        claims = verify(bearer_token(headers))
    except TokenError as e:
        # API Gateway's Cognito authorizer rejects these tokens before the function runs, so a refusal here
        # usually means the function was invoked directly. A metric filter counts "api sign-in refused" and an
        # alarm notifies the approvals topic. An expired token is logged apart: one can reach the function when
        # the authorizer's cached result outlives the token, which is not a sign of a direct invocation.
        _log_refusal("expired" if isinstance(e, TokenExpiredError) else "refused", str(e), event)
        raise ApiError(401, f"Sign-in is not valid: {e}. Sign in again.")
    gateway = ((event.get("requestContext") or {}).get("authorizer") or {}).get("claims") or {}
    if gateway.get("sub") and gateway.get("sub") != claims.get("sub"):
        _log_refusal("refused", "the request's user does not match its token", event)
        raise ApiError(401, "Sign-in is not valid: the request's user does not match its token. Sign in again.")
    return claims


def _log_refusal(kind, reason, event):
    ctx = (event or {}).get("requestContext") or {}
    warn("api sign-in " + kind, reason=reason[:200], api_id=ctx.get("apiId"), request_id=ctx.get("requestId"),
         source_ip=(ctx.get("identity") or {}).get("sourceIp"))


class Request:
    def __init__(self, event, verify=None):
        self.method = event.get("httpMethod")
        self.path = event.get("path") or "/"
        self.query = event.get("queryStringParameters") or {}
        try:
            self.body = json.loads(event.get("body") or "{}")
        except ValueError:
            raise ApiError(400, "Body must be JSON")
        claims = verified_claims(event, verify)  # Never the event's claims alone (F-12)
        self.user = claims.get("email") or claims.get("cognito:username") or "unknown"
        # The Cognito user ID never changes, unlike the email address; separation of duties compares it.
        self.sub = claims.get("sub") or None
        raw = claims.get("cognito:groups") or ""
        self.groups = {g for g in re.split(r"[\s,\[\]]+", raw if isinstance(raw, str) else " ".join(raw)) if g}

    def require(self, *groups):
        if not self.groups & set(groups):
            raise ApiError(403, f"Requires one of: {', '.join(groups)}")


def pick_origin(event):
    """Return the request Origin if it is allowed, otherwise the dashboard origin.

    No "*" fallback. With no dashboard origin configured, the response carries no
    Access-Control-Allow-Origin header, so browsers refuse cross-origin reads instead of allowing every site."""
    allowed = [o.strip().rstrip("/") for o in os.environ.get("AKM_ALLOWED_ORIGINS", "").split(",") if o.strip()]
    default = os.environ.get("AKM_WEB_ORIGIN") or (allowed[0] if allowed else None)
    headers = {k.lower(): v for k, v in ((event or {}).get("headers") or {}).items()}
    req = (headers.get("origin") or "").rstrip("/")
    return req if req and req in allowed else default


def respond(status, body, origin, extra_headers=None):
    headers = {"Content-Type": "application/json", "Vary": "Origin",
               "Access-Control-Allow-Headers": "Authorization,Content-Type", "Access-Control-Allow-Methods": "GET,POST,PUT,DELETE,OPTIONS",
               "Cache-Control": "no-store"}
    if origin:
        headers["Access-Control-Allow-Origin"] = origin
    headers.update(extra_headers or {})
    return {"statusCode": status, "headers": headers, "body": dumps(body)}


def _strip(item):
    return {k: v for k, v in (item or {}).items() if k not in ("PK", "SK", "GSI1PK", "GSI1SK", "task_token")}


def _plan_view(plan):
    """A plan as the API returns it. ECS environment variable values are dropped (names kept): plans made before
    they stopped being stored still hold them, and every dashboard user can read a plan."""
    from remediation.templates import without_environment_values
    out = _strip(plan)
    wc = out.get("workload_change")
    if isinstance(wc, dict) and isinstance(wc.get("task_definition_input"), dict):
        out["workload_change"] = {**wc, "task_definition_input": without_environment_values(wc["task_definition_input"])}
    return out


def _plan(s, plan_id):
    p = store.get(s.table_name, f"PLAN#{plan_id}", "META")
    if not p:
        raise ApiError(404, "Plan not found")
    return p


# ---------------------------------------------------------------- read
@route("GET", r"/config")
def get_config(req, s):
    return {"enable_writes": s.enable_writes, "enable_config_scan": s.enable_config_scan, "windows": s.windows,
            "allowed_patterns": list(s.allowed_patterns), "observation_window_days": s.observation_window_days,
            "mode": s.mode, "bedrock_configured": bool(s.bedrock_model_id), "user": req.user, "groups": sorted(req.groups),
            "observation_window_days": s.observation_window_days}


@route("GET", r"/keys")
def list_keys(req, s):
    acct = req.query.get("account")
    items = store.list_profiles(s.table_name, v_account(acct) if acct else None)
    label = req.query.get("label")
    keep = ("key_id", "key_id_masked", "account_id", "user_name", "status", "age_days", "last_used", "never_used",
            "label", "recommended_path", "evidence_completeness", "workload_class", "owner", "flags", "present", "removed_at",
            "collected_at", "analysed_at")
    out = [{k: i.get(k) for k in keep} for i in items if not label or i.get("label") == label]
    return {"keys": out, "count": len(out)}


@route("GET", r"/keys/(?P<key_id>[A-Z0-9-]+)")
def get_key(req, s, key_id):
    bundle = store.key_bundle(s.table_name, key_id)
    if not bundle.get("profile"):
        raise ApiError(404, "Key not found")
    prof = bundle["profile"]
    coverage = store.get(s.table_name, f"ACCOUNT#{prof['account_id']}", "COVERAGE")
    plans = [_plan_view(p) for p in store.query_gsi(s.table_name, "PLANS", newest_first=True, limit=200) if p.get("key_id") == key_id]
    rotation = store.get(s.table_name, f"ROTATION#{prof['account_id']}#{prof.get('user_name')}", "POLICY")
    return {**{k: _strip(v) if isinstance(v, dict) else [_strip(x) for x in v] for k, v in bundle.items()},
            "coverage": _strip(coverage) if coverage else None, "plans": plans[:20],
            "rotation_policy": _strip(rotation) if rotation else None}


@route("GET", r"/coverage")
def coverage(req, s):
    return {"accounts": [_strip(c) for c in store.query_gsi(s.table_name, "COVERAGE")]}


@route("POST", r"/keys/(?P<key_id>[A-Z0-9]+)/ask")
def ask(req, s, key_id):
    access_key_id(key_id)
    q = str(req.body.get("question") or "")[:1000]
    if not q.strip():
        raise ApiError(400, "question is required")
    payload = {"mode": "ask", "key_id": key_id, "question": q, "history": clean_history(req.body.get("history"))}
    r = aws("lambda").invoke(FunctionName=s.explainer_function_name, Payload=json.dumps(payload).encode())
    return explainer_result(r)


def clean_history(history, keep=4):
    """Earlier turns to send with a question. Drops turns without both a question and a non-empty
    answer: Bedrock rejects empty text blocks, and one empty turn used to make every later answer fail."""
    out = []
    for h in history if isinstance(history, list) else []:
        if not isinstance(h, dict):
            continue
        q, ans = h.get("q"), h.get("a")
        if isinstance(q, str) and q.strip() and isinstance(ans, str) and ans.strip():
            out.append({"q": q[:1000], "a": ans[:4000]})
    return out[-keep:]


def explainer_result(resp):
    """The explainer's answer, or a 502 if the Lambda failed (errors used to come back as a 200
    and the dashboard showed an empty answer marked grounded)."""
    raw = resp["Payload"].read() or b"{}"
    try:
        body = json.loads(raw)
    except ValueError:
        body = None
    if resp.get("FunctionError"):
        detail = body.get("errorMessage") if isinstance(body, dict) else None
        raise ApiError(502, f"The explainer failed{': ' + str(detail)[:300] if detail else ''}. Try again; "
                            "the deterministic summary on the key page is unaffected.")
    if isinstance(body, dict) and body.get("error") == "Unknown key":
        raise ApiError(404, "Key not found")
    if not isinstance(body, dict) or not isinstance(body.get("answer"), str) or not body["answer"].strip():
        raise ApiError(502, "The explainer returned no answer. Try again; the deterministic summary on the key page is unaffected.")
    return body


@route("GET", r"/plans")
def list_plans(req, s):
    items = [_strip(p) for p in store.query_gsi(s.table_name, "PLANS", newest_first=True, limit=200)]
    if req.query.get("key_id"):
        items = [p for p in items if p.get("key_id") == req.query["key_id"]]
    keep = ("plan_id", "key_id", "key_id_masked", "account_id", "pattern", "status", "created_at", "requested_by", "target")
    return {"plans": [{k: p.get(k) for k in keep} for p in items]}


@route("GET", r"/plans/(?P<plan_id>[a-f0-9]{6,32})")
def get_plan(req, s, plan_id):
    p = _plan(s, plan_id)
    return {"plan": _plan_view(p), "audit": [_strip(a) for a in audit.list_for(s.audit_table_name, plan_id)]}


@route("GET", r"/approvals")
def list_approvals(req, s):
    return {"approvals": [_strip(a) for a in store.query_gsi(s.table_name, "APPROVALS#PENDING", newest_first=True)]}


@route("GET", r"/audit/(?P<subject>[A-Za-z0-9:#@+=,._-]{1,200})")
def get_audit(req, s, subject):
    return {"events": [_strip(a) for a in audit.list_for(s.audit_table_name, subject)]}


# ---------------------------------------------------------------- operator
@route("GET", r"/scan")
def scan_status(req, s):
    """The latest scan, so the dashboard can say how old the inventory is and refresh when a scan ends.

    `result` is the outcome the scan's last step recorded (status OK / PARTIAL / FAILED, a reason per
    account, keys not analysed). A run that stopped before recording one gets a FAILED result with the reason."""
    ex = (aws("stepfunctions").list_executions(stateMachineArn=s.collection_state_machine_arn, maxResults=1)
          .get("executions") or [])
    if not ex:
        return {"status": None, "running": False}
    e = ex[0]
    out = {"status": e.get("status"), "running": e.get("status") == "RUNNING",
           "started_at": iso(e.get("startDate")), "stopped_at": iso(e.get("stopDate"))}
    if out["running"]:
        return out
    latest = store.get(s.table_name, "SCAN", "LATEST")
    if latest and latest.get("execution_id") == e.get("executionArn"):
        out["result"] = _strip(latest)
    elif e.get("status") in ("FAILED", "TIMED_OUT", "ABORTED"):
        out["result"] = {"status": "FAILED", "execution_id": e.get("executionArn"), "accounts": [],
                         "keys_not_analysed": None,
                         "summary": f"The scan ended {str(e.get('status')).lower().replace('_', ' ')} before it could "
                                    "record its result. The keys keep the evidence of the last good scan."}
    return out


@route("POST", r"/scan", (OPERATE,))
def scan(req, s):
    sfn = aws("stepfunctions")
    # One scan at a time: each run queries the whole CloudTrail window, so a second one only adds Athena cost.
    running = sfn.list_executions(stateMachineArn=s.collection_state_machine_arn, statusFilter="RUNNING",
                                  maxResults=1).get("executions") or []
    if running:
        started = iso(running[0]["startDate"])
        raise ApiError(409, f"A scan is already running (started {started.replace('T', ' ').replace('Z', ' UTC')}). "
                            "Click Refresh in a few minutes to see the results.", started_at=started)
    r = sfn.start_execution(stateMachineArn=s.collection_state_machine_arn,
                            input=json.dumps({"run_id": iso(utcnow()), "requested_by": req.user}))
    audit.record(s.audit_table_name, "collection", "SCAN_STARTED", req.user, {"execution": r["executionArn"]})
    return {"execution_arn": r["executionArn"], "started_at": iso(r.get("startDate")) or iso(utcnow())}


@route("POST", r"/keys/(?P<key_id>[A-Z0-9]+)/owner", (OPERATE,))
def confirm_owner(req, s, key_id):
    access_key_id(key_id)
    b = req.body
    item = {"owner": str(b.get("owner") or "")[:200] or None, "workload_arn": b.get("workload_arn"),
            "workload_class": b.get("workload_class"), "confirmed_by": req.user, "confirmed_at": iso(utcnow()),
            "note": str(b.get("note") or "")[:500]}
    store.put(s.table_name, store.key_pk(key_id), "OWNER", item)
    audit.record(s.audit_table_name, key_id, "OWNER_CONFIRMED", req.user, item)
    return {"owner": item, "note": "Applied on the next analysis run."}


def _validate_consumer(b):
    if b.get("type") not in CONSUMER_TYPES:
        raise ApiError(400, f"type must be one of {CONSUMER_TYPES}")
    if b.get("region"):
        v_region(b["region"])
    rules = b.get("match_rules") or []
    if not isinstance(rules, list) or not rules:
        raise ApiError(400, "match_rules must be a non-empty list")
    allowed = {"source_ips", "source_cidrs", "user_agent_contains", "exec_env_prefix"}
    for r in rules:
        if not isinstance(r, dict) or not r or set(r) - allowed:
            raise ApiError(400, f"Each rule may only use {sorted(allowed)}")
    if b["type"] == "ECS_SERVICE" and not (b.get("cluster") and b.get("service") and b.get("region")):
        raise ApiError(400, "ECS_SERVICE needs cluster, service and region")
    if b["type"] == "LAMBDA_FUNCTION" and not (b.get("resource_arn") and b.get("region")):
        raise ApiError(400, "LAMBDA_FUNCTION needs resource_arn and region")
    return {k: b.get(k) for k in ("type", "resource_arn", "region", "cluster", "service", "match_rules", "description")}


@route("POST", r"/keys/(?P<key_id>[A-Z0-9]+)/consumers", (OPERATE,))
def add_consumer(req, s, key_id):
    access_key_id(key_id)
    c = _validate_consumer(req.body)
    c["consumer_id"] = req.body.get("consumer_id") or uuid.uuid4().hex[:8]
    c["registered_by"] = req.user
    store.put(s.table_name, store.key_pk(key_id), f"CONSUMER#{c['consumer_id']}", c)
    audit.record(s.audit_table_name, key_id, "CONSUMER_REGISTERED", req.user, c)
    return {"consumer": c}


@route("DELETE", r"/keys/(?P<key_id>[A-Z0-9]+)/consumers/(?P<cid>[A-Za-z0-9_-]{1,40})", (OPERATE,))
def delete_consumer(req, s, key_id, cid):
    store.table(s.table_name).delete_item(Key={"PK": store.key_pk(key_id), "SK": f"CONSUMER#{cid}"})
    audit.record(s.audit_table_name, key_id, "CONSUMER_REMOVED", req.user, {"consumer_id": cid})
    return {"deleted": cid}


def _require_present(prof):
    """Deleted keys keep their evidence for reference, but there is nothing left to migrate or rotate."""
    if prof.get("present") is False:
        since = prof.get("removed_at")
        raise ApiError(409, "This key no longer exists in IAM (" + (f"not found since {since[:10]}" if since else
                       "not found by a later scan") + "), so there is nothing to remediate.")


@route("POST", r"/plans", (OPERATE,))
def create_plan(req, s):
    key_id = access_key_id(req.body.get("key_id"))
    bundle = store.key_bundle(s.table_name, key_id)
    if not bundle.get("profile"):
        raise ApiError(404, "Key not found")
    _require_present(bundle["profile"])
    plan_id = uuid.uuid4().hex[:12]
    target = req.body.get("target") or {}
    hc = target.get("health_check_lambda_arn")
    if hc:
        # The Region is checked against the plan's target when the plan is built (gate HEALTH_CHECK_LAMBDA).
        hc_region = target.get("region") or (str(hc).split(":") + [""] * 4)[3]
        hc_gate = G.health_check_lambda(hc, bundle["profile"].get("account_id"), hc_region,
                                        getattr(s, "prefix", "access-key-migration"))
        if not hc_gate["passed"]:
            raise ApiError(400, "health_check_lambda_arn: " + hc_gate["detail"])
    ctx = {"plan_id": plan_id, "key_id": key_id, "target": target, "requested_by": req.user, "requested_by_sub": getattr(req, "sub", None)}
    r = aws("stepfunctions").start_execution(stateMachineArn=s.plan_state_machine_arn, name=f"plan-{plan_id}",
                                             input=json.dumps(ctx))
    audit.record(s.audit_table_name, plan_id, "PLAN_REQUESTED", req.user, {"key_id": key_id, "target": target})
    return {"plan_id": plan_id, "execution_arn": r["executionArn"]}


@route("PUT", r"/plans/(?P<plan_id>[a-f0-9]{6,32})/policy", (OPERATE,))
def revise_policy(req, s, plan_id):
    from remediation.planner import revise_policy as _revise
    plan = _plan(s, plan_id)
    if plan["status"] not in ("READY_FOR_REVIEW", "BLOCKED"):
        raise ApiError(409, f"Plan is {plan['status']}")
    doc = req.body.get("policy_document")
    if not isinstance(doc, dict) or not doc.get("Statement"):
        raise ApiError(400, "policy_document must be an IAM policy object")
    no_passrole = req.body.get("passrole_not_needed")
    if no_passrole is not None and not isinstance(no_passrole, bool):
        raise ApiError(400, "passrole_not_needed must be true or false")
    plan = _revise(plan, doc, req.user, s, passrole_not_needed=no_passrole, reviewer_sub=getattr(req, "sub", None))
    try:  # an Execute may have started while the review ran: never overwrite its status
        store.put(s.table_name, f"PLAN#{plan_id}", "META", _strip(plan), gsi=("PLANS", f"{plan['created_at']}#{plan['key_id']}"),
                  require_status=("READY_FOR_REVIEW", "BLOCKED"))
    except store.ConditionFailed:
        raise ApiError(409, "The plan changed while it was being reviewed (for example, execution started). Refresh and review again.")
    audit.record(s.audit_table_name, plan_id, "POLICY_REVISED", req.user,
                 {"summary": plan["policy_summary"], "no_new_access": plan.get("no_new_access"), "status": plan["status"],
                  "passrole_not_needed": (plan.get("passrole") or {}).get("ack")})
    return {"plan": _plan_view(plan)}


@route("POST", r"/plans/(?P<plan_id>[a-f0-9]{6,32})/execute", (OPERATE,))
def execute_plan(req, s, plan_id):
    if not s.enable_writes:
        raise ApiError(409, "Write actions are disabled in this deployment (enableWrites=false).")
    plan = _plan(s, plan_id)
    if plan["status"] not in ("READY_FOR_REVIEW", "BLOCKED"):  # preflight re-checks every gate on each run
        raise ApiError(409, f"Plan is {plan['status']}")
    failed = G.failures(plan.get("gates", []) + [G.pattern_enabled(plan.get("pattern"), s.allowed_patterns)])
    if failed:
        raise ApiError(409, "Blocking gates: " + "; ".join(f"{g['name']}: {g['detail']}" for g in failed))
    # The run carries the hash of the template and policy it was started for; its steps refuse anything else.
    content = content_sha256(plan)
    content_gate = G.content_unchanged(plan.get("approved_content_sha256"), content)
    if not content_gate["passed"]:
        raise ApiError(409, content_gate["detail"])
    others = [p.get("plan_id") for p in store.query_gsi(s.table_name, "PLANS", newest_first=True, limit=500)
              if p.get("key_id") == plan.get("key_id") and p.get("plan_id") != plan_id and p.get("status") in ACTIVE_PLAN_STATUSES]
    if others:
        raise ApiError(409, f"Plan {', '.join(others)} for this key is already running or observing. Let it finish first.")
    # Claim the plan with a conditional write before starting a run, so two Execute requests cannot start two
    # migrations of the same plan (execution names are no longer fixed per plan, so they do not stop this).
    pk = f"PLAN#{plan_id}"
    # The executor's Cognito user ID too - whoever starts a run may not approve its steps (separation of duties).
    if not store.update_if_status(s.table_name, pk, "META", {"status": "EXECUTION_STARTING", "execution_requested_by": req.user,
                                                            "execution_requested_by_sub": getattr(req, "sub", None),
                                                            "execution_requested_at": iso(utcnow())},
                                  ("READY_FOR_REVIEW", "BLOCKED")):
        raise ApiError(409, "This plan is already being executed, or it changed since it was loaded. Refresh the page.")
    # Execution names must be unique per state machine (for 90 days), so a retried plan needs a new one.
    run_name = f"migrate-{plan_id}-{utcnow().strftime('%Y%m%dT%H%M%S')}"
    try:
        r = aws("stepfunctions").start_execution(stateMachineArn=s.migration_state_machine_arn, name=run_name,
                                                 input=json.dumps({"plan_id": plan_id, "requested_by": plan.get("requested_by"),
                                                                   "requested_by_sub": plan.get("requested_by_sub"),
                                                                   "executed_by": req.user, "executed_by_sub": getattr(req, "sub", None),
                                                                   "approved_content_sha256": content,
                                                                   "approvals": {}}))
    except Exception:
        store.update_attrs(s.table_name, pk, "META", {"status": plan["status"]})  # release the claim
        raise
    store.update_attrs(s.table_name, f"PLAN#{plan_id}", "META", {"status": "EXECUTION_STARTED", "execution_arn": r["executionArn"]})
    audit.record(s.audit_table_name, plan_id, "EXECUTION_STARTED", req.user, {"execution": r["executionArn"]})
    return {"execution_arn": r["executionArn"]}


# ---------------------------------------------------------------- approver
@route("POST", r"/plans/(?P<plan_id>[a-f0-9]{6,32})/stop", (OPERATE, APPROVE))
def stop_plan(req, s, plan_id):
    """Emergency stop of a running migration. Stops the Step Functions run, then closes the plan: it moves
    out of its active status, its open approval cards are cancelled, and the audit trail lists what the run had
    already changed and how to undo each change. Nothing in the customer account is changed or undone here."""
    reason = str(req.body.get("reason") or "").strip()[:500]
    if not reason:
        raise ApiError(400, "Give a reason for stopping the run (it is recorded in the audit trail).")
    plan = _plan(s, plan_id)
    if plan.get("status") not in ACTIVE_PLAN_STATUSES:
        raise ApiError(409, f"Plan is {plan.get('status')}: there is no running migration to stop.")
    arn = plan.get("execution_arn")
    stopped_execution = False
    if arn:
        try:
            aws("stepfunctions").stop_execution(executionArn=arn, error="StoppedFromDashboard",
                                                cause=f"{req.user}: {reason}"[:32000])
            stopped_execution = True
        except ClientError as e:
            if e.response["Error"]["Code"] != "ExecutionDoesNotExist":
                raise ApiError(502, f"Could not stop the run: {e.response['Error']['Code']}. Stop it in the Step Functions "
                               f"console ({arn}), then use Stop again to close the plan.")
    res = stop.close_run(s.table_name, s.audit_table_name, plan_id, req.user, reason, "ABORTED")
    return {"stopped_execution": stopped_execution, **res,
            "note": "A step that was already running when you pressed Stop can still finish in the next minute or two. "
                    "Check the audit trail before undoing anything."}


def _shaped_by(s, item):
    """Everyone besides the requester who shaped what an approval decides , read
    from the stored plan or rotation policy rather than from workflow state. None of them may approve it."""
    subject = str(item.get("subject") or "")
    if subject.startswith("rotation:"):
        _, account, user = (subject.split(":", 2) + ["", ""])[:3]
        pol = store.get(s.table_name, f"ROTATION#{account}#{user}", "POLICY") or {}
        return ([{"user": pol.get("created_by"), "sub": pol.get("created_by_sub"), "role": "created this rotation policy"}]
                if pol.get("created_by") else [])
    plan_id = item.get("plan_id") or subject
    plan = (store.get(s.table_name, f"PLAN#{plan_id}", "META") or {}) if plan_id else {}
    out = []
    revisers = plan.get("policy_revisers") or (
        [{"user": plan.get("policy_reviewed_by"), "sub": plan.get("policy_reviewed_by_sub")}] if plan.get("policy_reviewed_by") else [])
    for r in revisers:
        if isinstance(r, dict) and (r.get("user") or r.get("sub")):
            out.append({"user": r.get("user"), "sub": r.get("sub"), "role": "reviewed or changed this plan's policy"})
    if plan.get("execution_requested_by") or plan.get("execution_requested_by_sub"):
        out.append({"user": plan.get("execution_requested_by"), "sub": plan.get("execution_requested_by_sub"),
                    "role": "started this run"})
    return out


@route("POST", r"/approvals/(?P<approval_id>[a-f0-9]{32})", (APPROVE,))
def decide(req, s, approval_id):
    item = store.get(s.table_name, f"APPROVAL#{approval_id}", "META")
    if not item or item.get("status") != "PENDING":
        raise ApiError(404, "No pending approval")
    decision = req.body.get("decision")
    if decision not in ("APPROVE", "REJECT"):
        raise ApiError(400, "decision must be APPROVE or REJECT")
    sod = G.separation_of_duties(item.get("requested_by"), req.user, item.get("requested_by_sub"), getattr(req, "sub", None),
                                 others=_shaped_by(s, item))
    if not sod["passed"]:
        raise ApiError(403, sod["detail"])
    comment = str(req.body.get("comment") or "")[:1000]
    sfn = aws("stepfunctions")
    out = {"decision": "APPROVED" if decision == "APPROVE" else "REJECTED", "approver": req.user, "approver_sub": getattr(req, "sub", None),
           "comment": comment, "at": iso(utcnow())}
    try:
        if decision == "APPROVE":
            sfn.send_task_success(taskToken=item["task_token"], output=json.dumps(out))
        else:
            sfn.send_task_failure(taskToken=item["task_token"], error="Rejected", cause=comment or "Rejected by approver")
    except ClientError as e:
        raise ApiError(409, f"Workflow no longer waiting: {e.response['Error']['Code']}")
    store.update_attrs(s.table_name, f"APPROVAL#{approval_id}", "META",
                       {"status": out["decision"], "decided_by": req.user, "decided_by_sub": getattr(req, "sub", None), "decided_at": out["at"],
                        "comment": comment,
                        "GSI1PK": "APPROVALS#DONE", "task_token": "-"})
    audit.record(s.audit_table_name, item["subject"], f"APPROVAL_{out['decision']}", req.user,
                 {"approval_id": approval_id, "step": item["step"], "comment": comment})
    return {"approval": out}


# ---------------------------------------------------------------- rotation policies
def _schedule_name(account, user):
    """EventBridge Scheduler name for one user's rotation policy: at most 64 characters of [0-9A-Za-z_.-].

    A readable part (account and user name, unsafe characters replaced, shortened to fit) plus a hash of the exact
    account and user name. Without the hash, two users whose names shared their first 30 characters, or differed
    only in characters the name can't hold (a+b and a=b), would get the same schedule.
    """
    digest = hashlib.sha256(f"{account}/{user}".encode()).hexdigest()[:10]
    readable = _SCHEDULE_SAFE.sub("-", f"access-key-migration-{account}-{user}")[:53]
    return f"{readable}-{digest}"


@route("POST", r"/rotation-policies", (OPERATE,))
def create_rotation_policy(req, s):
    if not s.enable_writes:
        raise ApiError(409, "Write actions are disabled in this deployment.")
    if "MANAGED_ROTATION" not in s.allowed_patterns:
        raise ApiError(409, "Managed rotation is not enabled in this deployment (allowedMigrationPatterns). It has not "
                       "been tested end to end yet.")
    b = req.body
    key_id = access_key_id(b.get("key_id"))
    prof = (store.key_bundle(s.table_name, key_id).get("profile") or {})
    if not prof:
        raise ApiError(404, "Key not found")
    _require_present(prof)
    # The policy belongs to this IAM user, not to whoever later has the same name: runs check the user ID.
    if not prof.get("user_id"):
        raise ApiError(409, "The key's last scan did not record the IAM user's ID (scans before this version did not). "
                            "Run a scan, then create the policy.")
    days = int(b.get("interval_days", 90))
    if not 1 <= days <= 365:
        raise ApiError(400, "interval_days must be 1-365")
    secret_arn = str(b.get("secret_arn") or "")
    parts = secret_arn_parts(secret_arn)
    if not parts:
        raise ApiError(400, "secret_arn must be a Secrets Manager ARN")
    # The new key is written to this secret with the customer's remediation role, so it must be the key's own account.
    if parts[1] != prof["account_id"]:
        raise ApiError(400, f"secret_arn must be a secret in the key's account ({prof['account_id']}); it is in "
                            f"{parts[1]}.")
    consumers = []
    for c in b.get("consumers") or []:
        cc = _validate_consumer(c)
        cc["consumer_id"] = c.get("consumer_id") or uuid.uuid4().hex[:8]
        consumers.append(cc)
    obs_days = _observation_days(b.get("observation_days"), s)
    existing = store.get(s.table_name, f"ROTATION#{prof['account_id']}#{iam_name(prof['user_name'])}", "POLICY") or {}
    if existing.get("current_run"):  # replacing the policy would drop the record of the run in progress
        raise ApiError(409, "A rotation run is in progress for this user; wait for it to finish or stop it before "
                            "creating a new policy.", current_run=existing["current_run"])
    each_run = bool(b.get("require_approval_each_run", True))
    # Opting out of the approval before each run needs two approvers, applies to
    # scheduled runs only, and only after the first approved runs succeed (gates.rotation_run_needs_approval).
    approvals_required = 1 if each_run else G.ROTATION_OPT_OUT_APPROVERS
    pol = {"account_id": prof["account_id"], "user_name": iam_name(prof["user_name"]), "key_id_at_creation": key_id,
           "user_id": prof["user_id"], "user_created_at": prof.get("user_created_at"),
           "secret_arn": secret_arn, "secret_region": parts[0],
           "secret_fields": b.get("secret_fields") or {"access_key_id": "AccessKeyId", "secret_access_key": "SecretAccessKey"},
           "interval_days": days, "consumers": consumers, "health_alarms": b.get("health_alarms") or [],
           # Each run waits for an approver unless the approver of the policy opted out (default on).
           "require_approval_each_run": each_run, "approvals_required": approvals_required, "policy_approvals": [],
           "approved_successful_runs": 0,
           "require_new_key_observed": bool(b.get("require_new_key_observed", True)),
           "observation_days": obs_days,
           "status": "PENDING_APPROVAL", "created_by": req.user, "created_by_sub": getattr(req, "sub", None), "created_at": iso(utcnow())}
    # Written only if nothing changed since the read above: a run that claimed the user in between (its claim is
    # current_run, the only lock rotation runs have) or another create would otherwise be overwritten.
    if existing and existing.get("updated_at"):
        cond, values = "attribute_not_exists(current_run) AND updated_at = :seen", {":seen": existing.get("updated_at")}
    elif existing:
        cond, values = "attribute_not_exists(current_run) AND attribute_not_exists(updated_at)", None
    else:
        cond, values = "attribute_not_exists(PK)", None
    try:
        store.put(s.table_name, f"ROTATION#{pol['account_id']}#{pol['user_name']}", "POLICY", pol,
                  gsi=("ROTATIONS", pol["created_at"]), condition=cond, values=values)
    except store.ConditionFailed:
        raise ApiError(409, "The rotation policy for this user changed while this one was being created (a run started, "
                            "or someone else created a policy). Refresh and try again.")
    audit.record(s.audit_table_name, f"rotation:{pol['account_id']}:{pol['user_name']}", "ROTATION_POLICY_CREATED", req.user,
                 {k: v for k, v in pol.items() if k != "consumers"})
    if each_run:
        return {"policy": pol, "next": "An approver must approve the policy before the schedule is created."}
    return {"policy": pol, "next": (
        f"Two approvers (neither of them you) must approve the policy before the schedule is created. The first "
        f"{G.ROTATION_APPROVED_RUNS_BEFORE_OPT_OUT} scheduled runs still wait for an approval, and so does every run "
        "started by hand.")}


def _observation_days(value, s):
    """Observation window for a rotation policy, in days (fractional, like migrations).

    Below one day only when the deployment itself uses a window below one day (allowShortObservation, sandbox
    testing). A float, not int(), so a fractional deployment setting does not become 0 days."""
    try:
        days = float(value) if value not in (None, "") else float(s.observation_window_days)
    except (TypeError, ValueError):
        raise ApiError(400, "observation_days must be a number")
    floor = min(1.0, float(s.observation_window_days))
    if not floor <= days <= 90:
        raise ApiError(400, f"observation_days must be between {floor:g} and 90")
    return days


@route("GET", r"/rotation-policies")
def list_rotation_policies(req, s):
    """Rotation policies, newest first, so approvers can find the ones waiting for them."""
    status = req.query.get("status")
    items = [_strip(p) for p in store.query_gsi(s.table_name, "ROTATIONS", newest_first=True, limit=200)]
    return {"policies": [p for p in items if not status or p.get("status") == status]}


@route("POST", r"/rotation-policies/(?P<account>\d{12})/(?P<user>[\w+=,.@-]{1,64})/approve", (APPROVE,))
def approve_rotation_policy(req, s, account, user):
    pk = f"ROTATION#{account}#{user}"
    pol = store.get(s.table_name, pk, "POLICY")
    if not pol or pol.get("status") != "PENDING_APPROVAL":
        raise ApiError(404, "No policy pending approval")
    # A policy that skips the approval before each run needs two approvers, each different from its creator
    # and from each other. Policies with no approvals_required need one.
    required = int(pol.get("approvals_required") or 1)
    prior = [a for a in pol.get("policy_approvals") or [] if isinstance(a, dict) and a.get("by")]
    sod = G.separation_of_duties(pol.get("created_by"), req.user, pol.get("created_by_sub"), getattr(req, "sub", None),
                                 others=[{"user": a.get("by"), "sub": a.get("sub"), "role": "already approved this policy"}
                                         for a in prior])
    if not sod["passed"]:
        raise ApiError(403, sod["detail"])
    now = utcnow()
    approvals = prior + [{"by": req.user, "sub": getattr(req, "sub", None), "at": iso(now)}]
    if len(approvals) < required:
        store.update_attrs(s.table_name, pk, "POLICY", {"policy_approvals": approvals})
        audit.record(s.audit_table_name, f"rotation:{account}:{user}", "ROTATION_POLICY_APPROVAL_RECORDED", req.user,
                     {"approvals": len(approvals), "approvals_required": required})
        return {"status": "PENDING_APPROVAL", "approvals": len(approvals), "approvals_required": required,
                "next": (f"Approval {len(approvals)} of {required} recorded. This policy skips the approval before each "
                         "scheduled run, so another approver (not its creator and not you) must also approve it. "
                         "Nothing is scheduled yet.")}
    name = _schedule_name(account, user)
    # A rate() schedule fires as soon as it starts, so without a start date approving a policy started a run at
    # once - alongside any run started by hand. The first scheduled run is one interval later.
    first_run = now + timedelta(days=int(pol["interval_days"]))
    aws("scheduler").create_schedule(
        Name=name, GroupName=s.scheduler_group, ScheduleExpression=f"rate({pol['interval_days']} days)",
        StartDate=first_run, FlexibleTimeWindow={"Mode": "OFF"}, State="ENABLED",
        Description=f"Access Key Migration Assistant managed rotation for {user} in {account}",
        Target={"Arn": s.rotation_state_machine_arn, "RoleArn": s.scheduler_role_arn,
                "Input": json.dumps({"account_id": account, "user_name": user, "trigger": "schedule"})})
    store.update_attrs(s.table_name, pk, "POLICY", {"status": "ACTIVE", "approved_by": ", ".join(a["by"] for a in approvals),
                                                     "approved_at": iso(now), "policy_approvals": approvals,
                                                     "schedule_name": name, "next_scheduled_run": iso(first_run)})
    audit.record(s.audit_table_name, f"rotation:{account}:{user}", "ROTATION_POLICY_APPROVED", req.user,
                 {"schedule": name, "first_scheduled_run": iso(first_run), "approvers": [a["by"] for a in approvals]})
    return {"status": "ACTIVE", "schedule": name, "first_scheduled_run": iso(first_run),
            "next": "Nothing runs now. Use Run rotation now to rotate before the first scheduled run."}


@route("POST", r"/rotation-policies/(?P<account>\d{12})/(?P<user>[\w+=,.@-]{1,64})/run", (OPERATE,))
def run_rotation(req, s, account, user):
    if not s.enable_writes:  # Say so up front instead of starting a run that preflight refuses
        raise ApiError(409, "Write actions are disabled in this deployment (enableWrites=false). "
                            "Turn write mode on before running a rotation.")
    pol = store.get(s.table_name, f"ROTATION#{account}#{user}", "POLICY")
    if not pol or pol.get("status") != "ACTIVE":
        raise ApiError(409, "Policy must be ACTIVE")
    cur = pol.get("current_run")
    if cur:  # the state machine refuses a second run too; this gives the reason straight away
        raise ApiError(409, f"A rotation run is already in progress: started {cur.get('started_at')} "
                            f"({cur.get('trigger') or 'unknown'}{' by ' + cur['requested_by'] if cur.get('requested_by') else ''}), "
                            f"now at {cur.get('step')}. Wait for it to finish or stop it first.", current_run=cur)
    r = aws("stepfunctions").start_execution(
        stateMachineArn=s.rotation_state_machine_arn,
        input=json.dumps({"account_id": account, "user_name": user, "trigger": "manual", "requested_by": req.user,
                          "requested_by_sub": getattr(req, "sub", None), "requested_at": iso(utcnow())}))
    audit.record(s.audit_table_name, f"rotation:{account}:{user}", "ROTATION_RUN_REQUESTED", req.user, {"execution": r["executionArn"]})
    return {"execution_arn": r["executionArn"], "started_at": iso(utcnow())}


@route("DELETE", r"/rotation-policies/(?P<account>\d{12})/(?P<user>[\w+=,.@-]{1,64})", (OPERATE, APPROVE))
def disable_rotation(req, s, account, user):
    pk = f"ROTATION#{account}#{user}"
    pol = store.get(s.table_name, pk, "POLICY")
    if not pol:
        raise ApiError(404, "Policy not found")
    if pol.get("schedule_name"):
        try:
            aws("scheduler").delete_schedule(Name=pol["schedule_name"], GroupName=s.scheduler_group)
        except ClientError as e:
            if e.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    store.update_attrs(s.table_name, pk, "POLICY", {"status": "DISABLED", "disabled_by": req.user, "disabled_at": iso(utcnow())})
    audit.record(s.audit_table_name, f"rotation:{account}:{user}", "ROTATION_POLICY_DISABLED", req.user, {})
    return {"status": "DISABLED"}


def handler(event, context):
    s = Settings.load()
    origin = pick_origin(event)
    if event.get("httpMethod") == "OPTIONS":
        return respond(204, {}, origin)
    try:
        req = Request(event)
        for method, rx, fn, groups in _ROUTES:
            m = rx.match(req.path)
            if m and method == req.method:
                req.require(*groups)
                return respond(200, fn(req, s, **m.groupdict()), origin)
        # A known path with the wrong method is 405 with an Allow header (RFC 9110, section 15.5.6), not 404.
        allowed = sorted({method for method, rx, _, _ in _ROUTES if rx.match(req.path)})
        if allowed:
            raise ApiError(405, "Method not allowed", allow=allowed)
        raise ApiError(404, "Not found")
    except ApiError as e:
        extra = {"Allow": ", ".join(e.extra["allow"])} if e.status == 405 else None
        return respond(e.status, {**e.extra, "error": e.message}, origin, extra)
    except ValidationError as e:
        return respond(400, {"error": str(e)}, origin)
    except Exception as e:  # noqa: BLE001
        error("api error", error=str(e)[:500], path=event.get("path"))
        return respond(500, {"error": "Internal error"}, origin)
