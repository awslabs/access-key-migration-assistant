# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Read-side checks used by remediation workflows (run with the discovery role)."""
import json
from datetime import timedelta

from botocore.exceptions import ClientError

from akm_common.aws import client, local_client
from akm_common.timeutil import iso, to_dt, utcnow
from remediation.policy_tools import trust_allows


def key_events_since(session, key_id, since, regions, limit=200):
    """Recent management events signed by a key (CloudTrail LookupEvents, ~minutes delay)."""
    since = to_dt(since)
    out = []
    for r in regions:
        ct = client(session, "cloudtrail", r)
        token = None
        while len(out) < limit:
            kw = {"LookupAttributes": [{"AttributeKey": "AccessKeyId", "AttributeValue": key_id}],
                  "StartTime": since, "MaxResults": 50}
            if token:
                kw["NextToken"] = token
            resp = ct.lookup_events(**kw)
            for e in resp.get("Events", []):
                d = json.loads(e.get("CloudTrailEvent") or "{}")
                out.append({"event_time": iso(e.get("EventTime")), "event_name": e.get("EventName"),
                            "source_ip": d.get("sourceIPAddress"), "user_agent": (d.get("userAgent") or "")[:200],
                            "error_code": d.get("errorCode"), "region": r, "source": "cloudtrail:LookupEvents"})
            token = resp.get("NextToken")
            if not token:
                break
    return out


def iam_last_used_after(session, key_id, since):
    """IAM last-used covers data-plane calls too, but can lag by hours."""
    lu = client(session, "iam").get_access_key_last_used(AccessKeyId=key_id).get("AccessKeyLastUsed", {})
    d = to_dt(lu.get("LastUsedDate"))
    if d and d > to_dt(since):
        return [{"event_time": iso(d), "event_name": "(last used)", "service": lu.get("ServiceName"),
                 "region": lu.get("Region"), "source": "iam:GetAccessKeyLastUsed"}]
    return []


def key_used_since(session, key_id, since, regions):
    return key_events_since(session, key_id, since, regions) + iam_last_used_after(session, key_id, since)


def alarm_states(session, region, names):
    if not names:
        return []
    cw = client(session, "cloudwatch", region)
    resp = cw.describe_alarms(AlarmNames=list(names)[:100], AlarmTypes=["MetricAlarm", "CompositeAlarm"])
    out = [{"name": a["AlarmName"], "state": a["StateValue"]} for a in resp.get("MetricAlarms", []) + resp.get("CompositeAlarms", [])]
    found = {a["name"] for a in out}
    out += [{"name": n, "state": "MISSING"} for n in names if n not in found]
    return out


def invoke_health_lambda(arn, payload):
    if not arn:
        return None
    # Call the function's own Region (Lambda refuses a function ARN from another Region); the IAM statement allows
    # only the configured Regions (aws:RequestedRegion).
    resp = local_client("lambda", region=arn.split(":")[3]).invoke(FunctionName=arn, Payload=json.dumps(payload).encode())
    try:
        return json.loads(resp["Payload"].read() or b"{}")
    except ValueError:
        return {"healthy": False, "error": "invalid response"}


def lambda_metrics(session, region, function_arn, since, require_invocations=False, now=None):
    """Sum of the function's own AWS/Lambda Errors and Invocations since `since` (1-minute data).

    Every Lambda function has these without any setup, so a migrated function that starts failing (for example
    because a role it assumes does not trust its execution role yet) is noticed even with no alarm configured."""
    name = function_arn.split(":function:", 1)[-1].split(":", 1)[0]
    start, end = to_dt(since), now or utcnow()
    out = {"function": name, "since": iso(start), "require_invocations": require_invocations}
    if end <= start:
        return out | {"errors": 0, "invocations": 0}
    period = 60 if end - start <= timedelta(days=7) else 300
    cw = client(session, "cloudwatch", region)
    queries = [{"Id": m.lower(), "ReturnData": True, "MetricStat": {"Period": period, "Stat": "Sum", "Metric": {
        "Namespace": "AWS/Lambda", "MetricName": m, "Dimensions": [{"Name": "FunctionName", "Value": name}]}}}
        for m in ("Errors", "Invocations")]
    sums = {"errors": 0.0, "invocations": 0.0}
    try:
        token = None
        while True:
            kw = {"MetricDataQueries": queries, "StartTime": start, "EndTime": end, "ScanBy": "TimestampAscending"}
            if token:
                kw["NextToken"] = token
            r = cw.get_metric_data(**kw)
            for res in r.get("MetricDataResults", []):
                sums[res["Id"]] += sum(res.get("Values") or [])
            token = r.get("NextToken")
            if not token:
                break
    except ClientError as e:
        return out | {"error": e.response["Error"]["Code"]}
    return out | sums


BOUNDARY_TAG = "access-key-migration:workload-boundary"


def workload_boundary(session, remediation_role_name):
    """The permissions boundary roles Access Key Migration Assistant creates must carry: the access-key-migration:workload-boundary tag on the
    customer's remediation role, read with the discovery role (iam:GetRole). None if the role or the tag is missing."""
    try:
        role = client(session, "iam").get_role(RoleName=remediation_role_name)["Role"]
    except Exception:  # missing role, no permission, no session: unknown, which blocks a run that creates a role
        return None
    tags = {t["Key"]: t["Value"] for t in role.get("Tags", []) or []}
    return tags.get(BOUNDARY_TAG) or None


def role_boundary(iam, role_name):
    """An existing role's permissions boundary ARN (gate EXISTING_ROLE_BOUNDED): "" when it has none, None when
    the role cannot be read (iam:GetRole with the discovery role)."""
    if not role_name:
        return ""
    try:
        role = iam.get_role(RoleName=role_name)["Role"]
    except Exception:  # missing role, no permission: unknown, which blocks the plan
        return None
    return (role.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn") or ""


def can_pass_roles(remediation_session, remediation_role_arn, roles):
    """{role_arn: bool}: may the remediation role pass each role to its service (iam:SimulatePrincipalPolicy on
    itself). A role the simulation cannot answer for counts as not allowed."""
    iam = client(remediation_session, "iam")
    out = {}
    for r in roles or []:
        try:
            res = iam.simulate_principal_policy(
                PolicySourceArn=remediation_role_arn, ActionNames=["iam:PassRole"], ResourceArns=[r["role_arn"]],
                ContextEntries=[{"ContextKeyName": "iam:PassedToService", "ContextKeyValues": [r["service"]],
                                 "ContextKeyType": "string"}])
            out[r["role_arn"]] = all(e.get("EvalDecision") == "allowed" for e in res.get("EvaluationResults") or [{}])
        except ClientError:
            out[r["role_arn"]] = False
    return out


def role_trust_check(session, role_arn, principal_arn, partition="aws"):
    """Read one assumed role's trust policy with the discovery role (iam:GetRole)."""
    role_name = role_arn.rsplit("/", 1)[-1]
    role_account = role_arn.split(":")[4]
    try:
        doc = client(session, "iam").get_role(RoleName=role_name)["Role"]["AssumeRolePolicyDocument"]
    except ClientError as e:
        return {"role_arn": role_arn, "checked": False, "reason": e.response["Error"]["Code"]}
    trusted, reason = trust_allows(doc, principal_arn, role_account, partition)
    return {"role_arn": role_arn, "checked": True, "trusted": trusted, "reason": reason}


def _ecs_ids(resource_arn):
    """(cluster, service) from arn:...:ecs:<region>:<acct>:service/<cluster>/<service>, else (None, None)."""
    tail = (resource_arn or "").split(":service/", 1)
    parts = tail[1].split("/") if len(tail) == 2 else []
    return (parts[0], parts[1]) if len(parts) == 2 else (None, None)


def workload_running(session, plan):
    """Whether the plan's workload is running at all, for EC2 instances and ECS services.

    A health check cannot tell "stopped" from "broken": a scheduler that stops an instance, or a service scaled to
    zero, fails it the same way a missing permission does. This reads the workload's own state (ec2:DescribeInstances,
    ecs:DescribeServices, both already in the discovery role) so the reason says which it is.
    Returns None when there is nothing to check (Lambda), else {"checked", "running", "detail"}."""
    target = plan.get("target") or {}
    region, arn = target.get("region"), target.get("resource_arn") or ""
    pattern = plan.get("pattern")
    try:
        if pattern == "EC2_INSTANCE_PROFILE" and ":instance/" in arn:
            iid = arn.rsplit("/", 1)[-1]
            res = client(session, "ec2", region).describe_instances(InstanceIds=[iid]).get("Reservations") or []
            inst = ((res[0].get("Instances") or [{}])[0]) if res else {}
            state = (inst.get("State") or {}).get("Name") or "not found"
            why = inst.get("StateTransitionReason") or (inst.get("StateReason") or {}).get("Message") or ""
            return {"checked": True, "running": state == "running", "state": state, "reason": why,
                    "detail": f"Instance {iid} is {state}" + (f" ({why})" if why and state != "running" else "") + "."}
        if pattern == "ECS_TASK_ROLE":
            cluster, service = _ecs_ids(arn)
            if not cluster:
                return None
            svcs = client(session, "ecs", region).describe_services(cluster=cluster, services=[service]).get("services") or []
            svc = svcs[0] if svcs else {}
            desired, running, status = svc.get("desiredCount", 0), svc.get("runningCount", 0), svc.get("status", "MISSING")
            ok = status == "ACTIVE" and desired > 0 and running > 0
            return {"checked": True, "running": ok, "state": status, "desired": desired, "running_count": running,
                    "detail": f"Service {service} is {status} with {running} of {desired} task(s) running."}
    except ClientError as e:
        return {"checked": False, "reason": e.response["Error"]["Code"]}
    return None
