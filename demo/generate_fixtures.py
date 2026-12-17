# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Generate the dashboard demo dataset by running the REAL Access Key Migration Assistant models on synthetic
CloudTrail aggregates. Keeps the demo honest: every label, score and plan in the demo is
produced by the same code that runs in Lambda.

    python demo/generate_fixtures.py        # writes web/src/demo/data.json
"""
import json
import os
import random
import sys
from datetime import datetime, timedelta, timezone

try:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
except Exception:  # restricted interpreters
    pass

from collectors.inventory_model import build_key_profile
from collectors.coverage_model import assess_coverage
from analysis.usage_model import build_usage
from analysis.sts_model import select_sessions, build_sts_evidence
from analysis.evidence_model import classify
from correlation.network_model import build_ip_index, classify_ip
from correlation.workload_model import correlate
from explainer.prompt import evidence_packet
from explainer.grounding import validate, deterministic_answer
from remediation.gates import passed_roles_allowed
from remediation.plan_model import apply_reviewed_policy, assemble_plan, normalize_target
from remediation.policy_tools import add_observed_actions, describe_policy_source, observed_actions
from akm_common.timeutil import window_start

NOW = datetime(2026, 11, 17, 6, 0, 0, tzinfo=timezone.utc)
WINDOWS = [30, 90, 180]
A, B = "111122223333", "444455556666"
QUERY_BUCKET = "org-cloudtrail-logs-111122223333"
rng = random.Random(42)

JAVA_FARGATE = "aws-sdk-java/2.25.60 Linux/5.10.219-208.866.amzn2.x86_64 OpenJDK_64-Bit_Server_VM/17.0.11+9-LTS Java/17.0.11 vendor/Amazon.com_Inc. exec-env/AWS_ECS_FARGATE io/sync http/Apache cfg/retry-mode/legacy"
CLI_MAC = "aws-cli/2.15.30 md/awscrt#0.19.19 ua/2.0 os/macos#23.4.0 md/arch#arm64 lang/python#3.11.8 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#s3.ls"
CLI_EC2 = "aws-cli/2.13.25 Python/3.11.6 Linux/6.1.61-85.141.amzn2023.x86_64 exe/x86_64.amzn.2023 prompt/off command/s3.cp"
GO_VENDOR = "aws-sdk-go/1.50.10 (go1.21.5; linux; amd64)"

PAY_SVC = f"arn:aws:ecs:us-east-1:{A}:service/payments-prod/payments-api"
REPORT_EC2 = f"arn:aws:ec2:us-east-1:{A}:instance/i-0f1e2d3c4b5a69788"


def d(n):
    return NOW - timedelta(days=n)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


class Events:
    """Accumulates synthetic per-day event buckets and emits Athena-shaped rows."""

    def __init__(self):
        self.buckets = []  # (dt, key, service, action, region, ip, ua, vpce, count, errors)

    def add(self, dt, key, service, action, region, ip, ua, count, errors=0, vpce=""):
        if count > 0:
            self.buckets.append((dt, key, service, action, region, ip, ua, vpce, count, errors))

    def rows(self):
        starts = {w: iso(window_start(NOW, w)) for w in WINDOWS}  # same windows as analysis/queries.py
        daily, br, ca, how = {}, {}, {}, {}
        for dt, key, svc, act, reg, ip, ua, vpce, n, err in self.buckets:
            t = iso(dt)
            dk = (key, t[:10])
            daily[dk] = (daily.get(dk, (0, 0))[0] + n, daily.get(dk, (0, 0))[1] + err)
            for store, k in ((br, (key, svc, act, reg)), (ca, (key, ip, ua, vpce))):
                row = store.setdefault(k, {"first_seen": t, "last_seen": t, "errors": 0, "regions": set(), **{f"c_{w}": 0 for w in WINDOWS}})
                row["first_seen"], row["last_seen"] = min(row["first_seen"], t), max(row["last_seen"], t)
                row["errors"] += err
                row["regions"].add(reg)
                for w in WINDOWS:
                    if t >= starts[w]:
                        row[f"c_{w}"] += n
            hk = (key, dt.isoweekday(), dt.hour)  # Athena day_of_week: 1=Mon..7=Sun
            how[hk] = how.get(hk, 0) + n
        daily_rows = [{"key_id": k, "day": day, "events": str(v[0]), "errors": str(v[1])} for (k, day), v in daily.items()]
        br_rows = [{"key_id": k, "eventsource": s, "eventname": a, "awsregion": r, "errors": str(v["errors"]),
                    "first_seen": v["first_seen"], "last_seen": v["last_seen"], **{f"c_{w}": str(v[f"c_{w}"]) for w in WINDOWS}}
                   for (k, s, a, r), v in br.items()]
        ca_rows = [{"key_id": k, "source_ip": ip, "user_agent": ua, "vpc_endpoint_id": vpce, "regions": ",".join(sorted(v["regions"])),
                    "first_seen": v["first_seen"], "last_seen": v["last_seen"], **{f"c_{w}": str(v[f"c_{w}"]) for w in WINDOWS}}
                   for (k, ip, ua, vpce), v in ca.items()]
        how_rows = [{"key_id": k, "dow": str(dow), "hr": str(hr), "events": str(n)} for (k, dow, hr), n in how.items()]
        return daily_rows, br_rows, ca_rows, how_rows


def main(out_path=None):
    ev = Events()
    KP, KR, KO, KV, KL = ("AKIA4KSDEMOPAYMNT001", "AKIA4KSDEMOREPORT002", "AKIA4KSDEMOORPHAN003",
                          "AKIA4KSDEMOVENDOR004", "AKIA4KSDEMOLEGACY005")

    # 1) payments-service-user: weekday business-hours S3 use from two Fargate tasks + one unexplained laptop caller
    for n in range(180, 0, -1):
        day = d(n).replace(hour=0, minute=0)
        if day.weekday() < 5:
            total = rng.randint(76, 84)
            for hour in range(4, 14):
                share = total // 10
                for ip, frac in (("10.0.1.15", 0.55), ("10.0.1.27", 0.45)):
                    c = max(1, round(share * frac))
                    ev.add(day + timedelta(hours=hour), KP, "s3.amazonaws.com", "GetObject", "us-east-1", ip, JAVA_FARGATE, round(c * 0.7))
                    ev.add(day + timedelta(hours=hour), KP, "s3.amazonaws.com", "PutObject", "us-east-1", ip, JAVA_FARGATE, round(c * 0.15))
                    ev.add(day + timedelta(hours=hour), KP, "s3.amazonaws.com", "GetObject", "us-west-2", ip, JAVA_FARGATE, round(c * 0.1))
                    ev.add(day + timedelta(hours=hour), KP, "s3.amazonaws.com", "ListObjects", "us-east-1", ip, JAVA_FARGATE, max(0, round(c * 0.05)))
        if n in (9, 23, 37, 64, 101, 150):
            ev.add(day + timedelta(hours=16), KP, "s3.amazonaws.com", "ListBuckets", "us-east-1", "198.51.100.24", CLI_MAC, 3)
            ev.add(day + timedelta(hours=16), KP, "s3.amazonaws.com", "GetObject", "us-east-1", "198.51.100.24", CLI_MAC, 2, errors=1)

    # 2) legacy-reporting: quarter-end batch on an EC2 instance; assumes a finance role
    sessions, downstream = [], []
    for n, day in ((140, d(140)), (48, d(48))):
        t = day.replace(hour=22, minute=5)
        ev.add(t, KR, "sts.amazonaws.com", "AssumeRole", "us-east-1", "54.210.10.5", CLI_EC2, 4)
        ev.add(t, KR, "s3.amazonaws.com", "ListObjects", "us-east-1", "54.210.10.5", CLI_EC2, 6)
        for i in range(4):
            sid = f"ASIA4KSDEMO{n:03d}SESS{i:02d}"
            sessions.append({"key_id": KR, "issuing_api": "AssumeRole", "role_arn": f"arn:aws:iam::{A}:role/finance-export-role",
                             "session_key_id": sid, "eventtime": iso(t)})
            downstream += [
                {"session_key_id": sid, "eventsource": "s3.amazonaws.com", "eventname": "GetObject", "event_account": A, "events": "30"},
                {"session_key_id": sid, "eventsource": "athena.amazonaws.com", "eventname": "StartQueryExecution", "event_account": A, "events": "4"},
                {"session_key_id": sid, "eventsource": "glue.amazonaws.com", "eventname": "GetTable", "event_account": A, "events": "4"}]
    sessions.sort(key=lambda r: r["eventtime"], reverse=True)

    # 4) vendor-sync-integration: daily calls from a SaaS provider's public IPs
    for n in range(180, 0, -1):
        day = d(n)
        for ip in ("192.0.2.10", "192.0.2.11"):
            ev.add(day.replace(hour=rng.randint(0, 23)), KV, "s3.amazonaws.com", "PutObject", "eu-west-1", ip, GO_VENDOR, rng.randint(8, 14))
            ev.add(day.replace(hour=rng.randint(0, 23)), KV, "kms.amazonaws.com", "GenerateDataKey", "eu-west-1", ip, GO_VENDOR, rng.randint(2, 4))

    daily, br, ca, how = ev.rows()
    usage = build_usage([KP, KR, KO, KV], daily, br, ca, how, WINDOWS, NOW)
    usage[KL] = build_usage([KL], [], [], [], [], WINDOWS, NOW)[KL]
    selected, trunc = select_sessions(sessions)
    sts = build_sts_evidence(selected, downstream, A, [A, B], trunc)
    for k in (KP, KO, KV, KL):
        sts.setdefault(k, {"chains": [], "truncated": False})

    # Coverage: account A is well instrumented; account B's old trail delivers somewhere Access Key Migration Assistant cannot query
    trail_a = {"TrailARN": f"arn:aws:cloudtrail:us-east-1:{A}:trail/org-trail", "Name": "org-trail", "HomeRegion": "us-east-1",
               "IsMultiRegionTrail": True, "IsOrganizationTrail": True, "S3BucketName": QUERY_BUCKET, "LogFileValidationEnabled": True}
    sel_a = {"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True,
                                 "DataResources": [{"Type": "AWS::S3::Object", "Values": ["arn:aws:s3"]}]}]}
    trail_b = {"TrailARN": f"arn:aws:cloudtrail:us-east-1:{B}:trail/legacy", "Name": "legacy", "HomeRegion": "us-east-1",
               "IsMultiRegionTrail": False, "S3BucketName": "legacy-trail-bucket"}
    sel_b = {"EventSelectors": [{"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True}]}
    regions = ["us-east-1", "us-west-2", "eu-west-1", "ap-south-1"]
    cov = {A: assess_coverage(A, [trail_a], {trail_a["TrailARN"]: {"IsLogging": True}}, {trail_a["TrailARN"]: sel_a},
                              d(412), 400, QUERY_BUCKET, regions, WINDOWS, NOW),
           B: assess_coverage(B, [trail_b], {trail_b["TrailARN"]: {"IsLogging": True}}, {trail_b["TrailARN"]: sel_b},
                              d(45), 90, QUERY_BUCKET, regions, WINDOWS, NOW)}

    def user(name, acct, tags):
        return {"UserName": name, "Arn": f"arn:aws:iam::{acct}:user/{name}", "Path": "/", "CreateDate": "2023-01-10T00:00:00Z",
                "Tags": [{"Key": k, "Value": v} for k, v in tags.items()]}

    aa = {"available": True, "analyzer_arn": f"arn:aws:access-analyzer:us-east-1:{A}:analyzer/unused-access",
          "findings": {KO: {"finding_id": "f-0rph4n", "status": "ACTIVE", "last_accessed": None, "analyzer_arn": "arn:aa"}}}
    profiles = {
        KP: build_key_profile(A, user("payment-service-user", A, {"Application": "payments", "Environment": "prod"}),
                              {"AccessKeyId": KP, "Status": "Active", "CreateDate": iso(d(420))},
                              {"LastUsedDate": iso(d(1)), "ServiceName": "s3", "Region": "us-east-1"}, None, aa,
                              [], ["payments-s3-access"], [], NOW),
        KR: build_key_profile(A, user("legacy-reporting", A, {"CostCenter": "FIN-204"}),
                              {"AccessKeyId": KR, "Status": "Active", "CreateDate": iso(d(980))},
                              {"LastUsedDate": iso(d(48)), "ServiceName": "s3", "Region": "us-east-1"}, None, aa,
                              ["arn:aws:iam::111122223333:policy/finance-export-assume"], [], ["finance-batch"], NOW),
        KO: build_key_profile(A, user("old-migration-tool", A, {}),
                              {"AccessKeyId": KO, "Status": "Active", "CreateDate": iso(d(610))},
                              {"ServiceName": "N/A", "Region": "N/A"}, None, aa,
                              ["arn:aws:iam::aws:policy/AmazonS3FullAccess"], [], [], NOW),
        KV: build_key_profile(A, user("vendor-sync-integration", A, {"Owner": "integrations-team", "Vendor": "AcmeSync"}),
                              {"AccessKeyId": KV, "Status": "Active", "CreateDate": iso(d(300))},
                              {"LastUsedDate": iso(d(0)), "ServiceName": "s3", "Region": "eu-west-1"}, None, aa,
                              [], ["vendor-bucket-write"], [], NOW),
        KL: build_key_profile(B, user("ci-deployer", B, {}),
                              {"AccessKeyId": KL, "Status": "Active", "CreateDate": iso(d(1200))},
                              {"LastUsedDate": iso(d(200)), "ServiceName": "cloudformation", "Region": "us-east-1"}, None,
                              {"available": False, "findings": {}}, ["arn:aws:iam::aws:policy/AdministratorAccess"], [], [], NOW),
    }

    enis = [{"NetworkInterfaceId": "eni-0c0ffee", "VpcId": "vpc-0fin", "InterfaceType": "interface", "Description": "",
             "Attachment": {"InstanceId": "i-0f1e2d3c4b5a69788"},
             "PrivateIpAddresses": [{"PrivateIpAddress": "10.20.4.11", "Association": {"PublicIp": "54.210.10.5"}}]}]
    ip_index = build_ip_index(enis, [{"NatGatewayId": "nat-0pay", "VpcId": "vpc-0pay", "NatGatewayAddresses": [{"PublicIp": "3.210.44.9"}]}], A, "us-east-1")
    for ip in ("10.0.1.15", "10.0.1.27"):
        ip_index[ip] = {"resource_type": "ECS_SERVICE_TASK", "resource_arn": PAY_SVC, "workload_class": "ECS_FARGATE",
                        "region": "us-east-1", "scope": "PRIVATE", "vpc_id": "vpc-0pay"}
    config_refs = [{"key_id": KP, "resource_type": "ECS service", "resource_arn": PAY_SVC, "workload_class": "ECS_FARGATE",
                    "region": "us-east-1", "location": "container payments-api environment:AWS_ACCESS_KEY_ID"}]
    tags = {PAY_SVC: {"Application": "payments", "Owner": "payments-platform"}, REPORT_EC2: {"Name": "finance-batch-01", "Owner": "finance-data"}}

    bundles, keys = {}, []
    for k, p in profiles.items():
        acct_cov = cov[p["account_id"]]
        callers = usage[k]["windows"]["180"]["callers"]
        ip_matches = {c["source_ip"]: classify_ip(c["source_ip"], ip_index, c.get("vpc_endpoint_id")) for c in callers}
        corr = correlate(p, usage[k], config_refs, ip_matches, tags, None)
        corr["ip_matches"] = ip_matches
        corr["plaintext_findings"] = []
        rec = classify(p, usage[k], acct_cov, corr, sts[k])
        p.update({"label": rec["label"], "recommended_path": rec["recommended_path"], "evidence_completeness": rec["evidence_completeness"],
                  "workload_class": rec["workload"]["class"], "owner": corr["owner"].get("value")})
        bundles[k] = {"profile": p, "usage": usage[k], "sts": sts[k], "correlation": corr, "recommendation": rec,
                      "coverage": acct_cov, "plans": [], "rotation_policy": None}
        keys.append({x: p.get(x) for x in ("key_id", "key_id_masked", "account_id", "user_name", "status", "age_days", "last_used",
                                           "never_used", "label", "recommended_path", "evidence_completeness", "workload_class",
                                           "owner", "flags", "present", "collected_at")})

    # Migration plan for the payments key (Access Analyzer-style generated policy)
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "arn:aws:s3:::payments-ledger-prod/*"},
        {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": "arn:aws:s3:::payments-ledger-prod"},
        {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::payments-ledger-dr-usw2/*"}]}
    # Same step as remediation/planner.py: add observed actions the generated policy does not cover.
    observed, truncated = observed_actions(bundles[KP]["usage"])
    policy, added = add_observed_actions(policy, observed)
    source = describe_policy_source("IAM Access Analyzer policy generation", added, truncated)
    # The payments user's own inline policy (payments-s3-access): S3 on the ledger buckets, no iam:PassRole.
    user_policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:ListAllMyBuckets"],
         "Resource": ["arn:aws:s3:::payments-ledger-prod", "arn:aws:s3:::payments-ledger-prod/*",
                      "arn:aws:s3:::payments-ledger-dr-usw2/*", "*"]}]}
    td = {"taskDefinitionArn": f"arn:aws:ecs:us-east-1:{A}:task-definition/payments-api:41", "family": "payments-api",
          "executionRoleArn": f"arn:aws:iam::{A}:role/payments-api-execution", "networkMode": "awsvpc",
          "requiresCompatibilities": ["FARGATE"], "cpu": "1024", "memory": "2048",
          "containerDefinitions": [{"name": "payments-api", "image": f"{A}.dkr.ecr.us-east-1.amazonaws.com/payments-api:2026.11.3",
                                    "environment": [{"name": "AWS_ACCESS_KEY_ID", "value": KP}, {"name": "LEDGER_BUCKET", "value": "payments-ledger-prod"}],
                                    "secrets": [{"name": "AWS_SECRET_ACCESS_KEY", "valueFrom": f"arn:aws:secretsmanager:us-east-1:{A}:secret:payments/aws-key-AbCdEf"}]}]}
    target = normalize_target({"resource_arn": PAY_SVC, "workload_class": "ECS_FARGATE", "health_alarms": ["payments-api-5xx", "payments-api-latency-p99"]})
    plan = assemble_plan("a1b2c3d4e5f6", "priya@example.com", bundles[KP], target, policy, source,
                         [{"findingType": "SUGGESTION", "issueCode": "EMPTY_ARRAY_CONDITION", "details": "Example suggestion only."}][:0],
                         "PASS", {"partition": "aws", "observation_window_days": 7,
                                  "permissions_boundary_arn": f"arn:aws:iam::{A}:policy/AccessKeyMigrationWorkloadBoundary"},
                         {"task_definition": td}, NOW, existing_policy=user_policy)
    plan["status"] = "EXECUTION_STARTED"
    # Storyline: the payments account lists payments-api-execution in the remediation role's PassableRoleArns,
    # so the check at the start of the run passed.
    plan["gates"] = [passed_roles_allowed(plan["passed_roles"], {r["role_arn"]: True for r in plan["passed_roles"]})
                     if g["name"] == "PASSED_ROLES_ALLOWED" else g for g in plan["gates"]]
    plan["generation"] = {"status": "SUCCEEDED", "days": 90}
    plan["policy_additions"] = added
    plan["observed_actions_truncated"] = truncated
    review_audit = []
    if added:
        # Storyline: before execution the owner reviewed the plan and removed the added actions. They came from the
        # unexplained laptop caller (ListBuckets), not payments-api. Same step as planner.revise_policy, minus the
        # AWS ValidatePolicy call.
        reviewed = {"Version": "2012-10-17", "Statement": [st for st in policy["Statement"]
                                                           if not str(st.get("Sid", "")).startswith("ObservedNotGenerated")]}
        apply_reviewed_policy(plan, reviewed, [], "priya@example.com", iso(NOW - timedelta(minutes=60)),
                              no_new_access_result="PASS")
        review_audit = [(60, "POLICY_REVISED", "priya@example.com", "OK")]
    removed = ", ".join(a["action"] for a in added)
    plan["narrative"] = {"answer": "Creates an ECS task role for payments-api with S3 access limited to the two ledger buckets observed in "
                                   "the last 90 days, registers a new task definition revision without the static AWS credential variables, "
                                   "and rolls the service. The old key stays active until validation passes and an approver confirms "
                                   "deactivation; it can be reactivated during the observation window."
                                   + (f" Plan generation also added {removed}, which the generated policy did not cover; the owner "
                                      "removed it during review because it came from the unexplained AWS CLI caller, not payments-api."
                                      if added else ""),
                         "fallback": False}
    summary = {x: plan.get(x) for x in ("plan_id", "key_id", "key_id_masked", "account_id", "pattern", "status", "created_at", "requested_by", "target")}
    bundles[KP]["plans"] = [summary]
    audit = [{"at": iso(NOW - timedelta(minutes=m)), "event_type": e, "actor": a, "outcome": o} for m, e, a, o in (
        (95, "PLAN_REQUESTED", "priya@example.com", "OK"), (91, "PLAN_CREATED", "priya@example.com", "OK"), *review_audit,
        (30, "EXECUTION_STARTED", "priya@example.com", "OK"), (29, "PREFLIGHT", "system", "OK"), (29, "APPROVAL_REQUESTED", "system", "OK"))]
    approvals = [{"approval_id": "9f" * 16, "status": "PENDING", "step": "DEPLOY_ROLE",
                  "step_text": "Deploy the new role/policy and update the workload", "subject": plan["plan_id"], "plan_id": plan["plan_id"],
                  "key_id": KP, "account_id": A, "requested_by": "priya@example.com", "created_at": iso(NOW - timedelta(minutes=29)),
                  "context_summary": {"pattern": plan["pattern"]}, "gates": plan["gates"]}]

    # Grounded canned answers for the "Ask the agent" panel, validated by the same grounding checker
    answers = {}
    for k, b in bundles.items():
        packet = evidence_packet(b, b["coverage"])
        if k == KP:
            w30 = packet["usage"]["windows"]["30"]
            a = {"answer": (f"This key is in active use: {w30['event_count']:,} matching CloudTrail events on {w30['active_days']} days in the last 30 days, "
                            "all S3 calls. The strongest evidence points to the ECS service payments-api: its task definition contains the key ID and the "
                            "calls carry exec-env/AWS_ECS_FARGATE from task IPs of that service. A second caller, the AWS CLI from a public IP, also used "
                            "the key and is not explained by any workload, so payments-api may not be the only consumer. Identify and register that "
                            "caller before any deactivation."),
                 "observed": [{"statement": f"{w30['event_count']:,} events on {w30['active_days']} days in the 30-day window",
                               "evidence_refs": ["usage.windows.30.event_count", "usage.windows.30.active_days"]},
                              {"statement": "Key ID found in the payments-api container environment", "evidence_refs": ["correlation.config_refs.0.location"]},
                              {"statement": "An AWS CLI caller from a public IP is not attributed to any workload", "evidence_refs": ["correlation.unattributed_callers.0.source_ip"]}],
                 "inferred": [{"statement": "payments-api on ECS Fargate is the primary consumer", "confidence": "HIGH", "evidence_refs": ["correlation.primary.signals"]},
                              {"statement": "The CLI caller is likely an engineer's workstation", "confidence": "LOW", "evidence_refs": ["usage.windows.180.callers"]}],
                 "unknowns": ["Who operates the public-IP AWS CLI caller.", "Whether any job runs outside the 180-day window."],
                 "suggested_next_step": "Register or eliminate the CLI caller, then generate an ECS task role migration plan."}
        elif k == KR:
            ch = packet["sts"]["chains"][0]
            a = {"answer": (f"No use in the last 30 days, but the key was used inside the 180-day window on quarter-end dates. It mints sessions for "
                            f"finance-export-role ({ch['sessions_issued']} sessions); downstream S3, Athena and Glue calls are linked to those sessions by "
                            "session key ID, so the dependency is real even though the key itself makes few calls. The caller IP belongs to an EC2 "
                            "instance, but ownership is not confirmed. Treat this as a likely quarterly dependency, not an unused key."),
                 "observed": [{"statement": "AssumeRole sessions with linked downstream activity", "evidence_refs": ["sts.chains.0.sessions_issued", "sts.chains.0.link"]},
                              {"statement": "Zero events in the 30-day window", "evidence_refs": ["usage.windows.30.event_count"]}],
                 "inferred": [{"statement": "A quarter-end finance export job uses this key", "confidence": "MEDIUM", "evidence_refs": ["usage.periodicity.pattern"]}],
                 "unknowns": ["Owner of the EC2 instance is not confirmed.", "Whether annual jobs also use the key."],
                 "suggested_next_step": "Confirm the owner, then plan an EC2 instance profile that can assume finance-export-role directly."}
        else:
            a = deterministic_answer(packet)
        problems = validate(a, packet)
        if problems and k in (KP, KR):
            raise SystemExit(f"Canned answer for {k} failed grounding: {problems}")
        answers[k] = {**a, "grounded": True, "fallback": k not in (KP, KR), "model_id": "demo"}

    data = {
        "generated_at": iso(NOW),
        "config": {"enable_writes": True, "enable_config_scan": True, "windows": WINDOWS, "mode": "organization",
                   "bedrock_configured": True, "user": "demo-operator@example.com",
                   "groups": ["access-key-migration-approvers", "access-key-migration-operators", "access-key-migration-viewers"], "observation_window_days": 7},
        "keys": keys, "bundles": bundles, "coverage": list(cov.values()),
        "plans": [summary], "plan_details": {plan["plan_id"]: plan}, "audit": {plan["plan_id"]: audit},
        "approvals": approvals, "answers": answers,
    }
    out_path = out_path or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "web", "src", "demo", "data.json")
    with open(out_path, "w") as f:
        json.dump(data, f, indent=1, default=str)
    return data


if __name__ == "__main__":
    res = main()
    for k in res["keys"]:
        print(f"{k['key_id_masked']:<14} {k['user_name']:<26} {k['label']:<45} {k['recommended_path']}")
