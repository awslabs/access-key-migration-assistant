# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Policy helpers for least-privilege role generation (Phase 4).

Primary source: IAM Access Analyzer policy generation (StartPolicyGeneration) from CloudTrail.
Access Analyzer does not report action-level activity for data events (for example S3 GetObject/PutObject,
Lambda Invoke, DynamoDB item calls), so observed actions it does not cover are added back for owner review.
Fallback: a draft built from observed actions, flagged as needing resource scoping.
Observed usage is evidence, not a complete statement of business requirements.
"""
import fnmatch
import json
import re

SERVICE_PREFIX_OVERRIDES = {
    "monitoring.amazonaws.com": "cloudwatch",
    "email.amazonaws.com": "ses",
    "elasticmapreduce.amazonaws.com": "elasticmapreduce",
    "es.amazonaws.com": "es",
    "streams.dynamodb.amazonaws.com": "dynamodb",
    "execute-api.amazonaws.com": "execute-api",
    "tagging.amazonaws.com": "tag",
    "aps.amazonaws.com": "aps",
}


# CloudTrail eventName -> IAM action(s), where they differ. Keyed by (IAM service prefix, eventName).
EVENT_TO_IAM_ACTIONS = {
    ("s3", "ListObjects"): ["s3:ListBucket"],
    ("s3", "ListObjectsV2"): ["s3:ListBucket"],
    ("s3", "HeadBucket"): ["s3:ListBucket"],
    ("s3", "ListObjectVersions"): ["s3:ListBucketVersions"],
    ("s3", "ListBuckets"): ["s3:ListAllMyBuckets"],
    ("s3", "HeadObject"): ["s3:GetObject"],
    ("s3", "SelectObjectContent"): ["s3:GetObject"],
    ("s3", "GetObjectAttributes"): ["s3:GetObject", "s3:GetObjectAttributes"],
    ("s3", "CreateMultipartUpload"): ["s3:PutObject"],
    ("s3", "UploadPart"): ["s3:PutObject"],
    ("s3", "CompleteMultipartUpload"): ["s3:PutObject"],
    ("s3", "CopyObject"): ["s3:PutObject", "s3:GetObject"],
    ("s3", "UploadPartCopy"): ["s3:PutObject", "s3:GetObject"],
    ("s3", "DeleteObjects"): ["s3:DeleteObject"],
    ("s3", "ListMultipartUploads"): ["s3:ListBucketMultipartUploads"],
    ("s3", "ListParts"): ["s3:ListMultipartUploadParts"],
    ("lambda", "Invoke"): ["lambda:InvokeFunction"],
    ("lambda", "InvokeAsync"): ["lambda:InvokeFunction"],
    ("lambda", "InvokeWithResponseStream"): ["lambda:InvokeFunction"],
    ("sts", "GetCallerIdentity"): [],  # never needs a permission
}
# API-version suffixes some services add to eventName (Lambda "GetFunction20150331v2", CloudFront "...2020_05_31").
_VERSION_SUFFIX_RE = re.compile(r"(\d{8}|\d{4}_\d{2}_\d{2})(v\d+)?$")


# API operations that AWS's Service Authorization Reference lists with an iam:PassRole dependency (API operations
# tables, checked 17 Nov 2026 for the 22 services below). They need iam:PassRole when the call sets a role, and
# CloudTrail never records iam:PassRole itself, so no generated or observed policy can include it.
# Left out so read-only workloads are not blocked: read-type operations the reference also lists
# (glue:GetJob, glue:GetJobs, glue:TestConnection, logs:StartQuery, sagemaker:RenderUiTemplate,
#  ssm:DescribeAutomationStepExecutions, ssm:GetAutomationExecution, states:TestState).
# Not exhaustive: other services pass roles too. The user's own policy is the second signal (see passrole_grants).
ROLE_PASSING_OPERATIONS = frozenset({
    "autoscaling:CreateAutoScalingGroup", "autoscaling:CreateLaunchConfiguration", "autoscaling:PutLifecycleHook",
    "autoscaling:UpdateAutoScalingGroup",
    "backup:CreateBackupPlan", "backup:CreateBackupSelection", "backup:CreateRestoreTestingSelection",
    "backup:StartBackupJob", "backup:StartCopyJob", "backup:StartRestoreJob", "backup:StartScanJob",
    "backup:UpdateBackupPlan", "backup:UpdateRecoveryPointIndexSettings", "backup:UpdateRestoreTestingSelection",
    "batch:CreateComputeEnvironment", "batch:RegisterJobDefinition", "batch:SubmitServiceJob",
    "batch:UpdateComputeEnvironment",
    "cloudformation:ActivateType", "cloudformation:ContinueUpdateRollback", "cloudformation:CreateChangeSet",
    "cloudformation:CreateStack", "cloudformation:CreateStackSet", "cloudformation:DeleteStack",
    "cloudformation:RegisterType", "cloudformation:RollbackStack", "cloudformation:UpdateStack",
    "cloudformation:UpdateStackSet",
    "cloudtrail:CreateTrail", "cloudtrail:EnableFederation", "cloudtrail:StartImport", "cloudtrail:UpdateTrail",
    "codebuild:CreateFleet", "codebuild:CreateProject", "codebuild:StartBuild", "codebuild:StartBuildBatch",
    "codebuild:UpdateFleet", "codebuild:UpdateProject", "codebuild:UpdateProjectVisibility",
    "codepipeline:CreatePipeline", "codepipeline:UpdatePipeline",
    "ec2:AssociateIamInstanceProfile", "ec2:CreateFlowLogs", "ec2:CreateLaunchTemplate",
    "ec2:CreateLaunchTemplateVersion", "ec2:ReplaceIamInstanceProfileAssociation", "ec2:RequestSpotFleet",
    "ec2:RequestSpotInstances", "ec2:RunInstances",
    "ecs:CreateCapacityProvider", "ecs:CreateDaemon", "ecs:CreateExpressGatewayService", "ecs:CreateGateway",
    "ecs:CreateService", "ecs:CreateTaskSet", "ecs:RegisterDaemonTaskDefinition", "ecs:RegisterTaskDefinition",
    "ecs:RunTask", "ecs:StartTask", "ecs:UpdateCapacityProvider", "ecs:UpdateDaemon",
    "ecs:UpdateExpressGatewayService", "ecs:UpdateGateway", "ecs:UpdateService",
    "eks:CreateAccessEntry", "eks:CreateAddon", "eks:CreateCapability", "eks:CreateCluster",
    "eks:CreateFargateProfile", "eks:CreateNodegroup", "eks:CreatePodIdentityAssociation", "eks:RegisterCluster",
    "eks:UpdateAddon", "eks:UpdateCapability", "eks:UpdateClusterConfig", "eks:UpdatePodIdentityAssociation",
    "elasticmapreduce:CreateStudio", "elasticmapreduce:RunJobFlow", "elasticmapreduce:StartNotebookExecution",
    "elasticmapreduce:StartSession", "elasticmapreduce:UpdateStudio",
    "events:CreateEndpoint", "events:CreateSubscriber", "events:PutRule", "events:PutTargets",
    "events:UpdateEndpoint", "events:UpdateSubscriber",
    "firehose:CreateDeliveryStream", "firehose:UpdateDestination",
    "glue:CreateCatalog", "glue:CreateColumnStatisticsTaskSettings", "glue:CreateConnection", "glue:CreateCrawler",
    "glue:CreateDevEndpoint", "glue:CreateIntegrationResourceProperty", "glue:CreateJob", "glue:CreateMLTransform",
    "glue:CreateSession", "glue:CreateTable", "glue:CreateTableOptimizer", "glue:PutDataCatalogEncryptionSettings",
    "glue:StartBlueprintRun", "glue:StartColumnStatisticsTaskRun", "glue:StartDataQualityRuleRecommendationRun",
    "glue:StartDataQualityRulesetEvaluationRun", "glue:UpdateCatalog", "glue:UpdateColumnStatisticsTaskSettings",
    "glue:UpdateConnection", "glue:UpdateCrawler", "glue:UpdateIntegrationResourceProperty", "glue:UpdateJob",
    "glue:UpdateMLTransform", "glue:UpdateTable", "glue:UpdateTableOptimizer",
    "lambda:AddEventSource", "lambda:CreateCapacityProvider", "lambda:CreateFunction", "lambda:CreateMicrovmImage",
    "lambda:CreateNetworkConnector", "lambda:CreateWebFunction", "lambda:CreateWebFunctionRevision",
    "lambda:RunMicrovm", "lambda:UpdateFunctionConfiguration", "lambda:UpdateMicrovmImage",
    "lambda:UpdateNetworkConnector",
    "logs:CreateImportTask", "logs:CreateScheduledQuery", "logs:PutAccountPolicy", "logs:PutDestination",
    "logs:PutIntegration", "logs:PutSubscriptionFilter", "logs:UpdateScheduledQuery",
    "rds:AddRoleToDBCluster", "rds:AddRoleToDBInstance", "rds:CreateBlueGreenDeployment", "rds:CreateDBCluster",
    "rds:CreateDBInstance", "rds:CreateDBInstanceReadReplica", "rds:CreateDBProxy", "rds:ModifyDBCluster",
    "rds:ModifyDBInstance", "rds:ModifyDBProxy", "rds:ModifyOptionGroup", "rds:RemoveRoleFromDBCluster",
    "rds:RemoveRoleFromDBInstance", "rds:RestoreDBClusterFromS3", "rds:RestoreDBClusterFromSnapshot",
    "rds:RestoreDBClusterToPointInTime", "rds:RestoreDBInstanceFromDBSnapshot", "rds:RestoreDBInstanceFromS3",
    "rds:RestoreDBInstanceToPointInTime", "rds:StartExportTask",
    "redshift:CreateCluster", "redshift:CreateScheduledAction", "redshift:ModifyClusterIamRoles",
    "redshift:ModifyLakehouseConfiguration", "redshift:ModifyScheduledAction", "redshift:RestoreFromClusterSnapshot",
    "sagemaker:CreateAIBenchmarkJob", "sagemaker:CreateAIRecommendationJob", "sagemaker:CreateAlgorithm",
    "sagemaker:CreateAutoMLJob", "sagemaker:CreateAutoMLJobV2", "sagemaker:CreateCluster",
    "sagemaker:CreateCompilationJob", "sagemaker:CreateDataQualityJobDefinition", "sagemaker:CreateDomain",
    "sagemaker:CreateEndpointConfig", "sagemaker:CreateFeatureGroup", "sagemaker:CreateFlowDefinition",
    "sagemaker:CreateHyperParameterTuningJob", "sagemaker:CreateImage", "sagemaker:CreateInferenceExperiment",
    "sagemaker:CreateInferenceRecommendationsJob", "sagemaker:CreateJob", "sagemaker:CreateLabelingJob",
    "sagemaker:CreateMlflowApp", "sagemaker:CreateMlflowTrackingServer", "sagemaker:CreateModel",
    "sagemaker:CreateModelBiasJobDefinition", "sagemaker:CreateModelExplainabilityJobDefinition",
    "sagemaker:CreateModelPackage", "sagemaker:CreateModelQualityJobDefinition",
    "sagemaker:CreateMonitoringSchedule", "sagemaker:CreateNotebookInstance", "sagemaker:CreateOptimizationJob",
    "sagemaker:CreatePartnerApp", "sagemaker:CreatePipeline", "sagemaker:CreateProcessingJob",
    "sagemaker:CreateProject", "sagemaker:CreateTrainingJob", "sagemaker:CreateUserProfile",
    "sagemaker:ImportHubContent", "sagemaker:UpdateCluster", "sagemaker:UpdateDomain", "sagemaker:UpdateImage",
    "sagemaker:UpdateMonitoringSchedule", "sagemaker:UpdateNotebookInstance", "sagemaker:UpdatePipeline",
    "sagemaker:UpdateUserProfile",
    "scheduler:CreateSchedule", "scheduler:UpdateSchedule",
    "ssm:CreateActivation", "ssm:CreateAssociation", "ssm:CreateAssociationBatch", "ssm:CreateCloudConnector",
    "ssm:CreateDocument", "ssm:RegisterTaskWithMaintenanceWindow", "ssm:SendCommand", "ssm:StartAutomationExecution",
    "ssm:StartChangeRequestExecution", "ssm:UpdateAssociation", "ssm:UpdateDocument",
    "ssm:UpdateMaintenanceWindowTask", "ssm:UpdateManagedInstanceRole", "ssm:UpdateServiceSetting",
    "states:CreateStateMachine", "states:UpdateStateMachine",
})
OBSERVED_ACTIONS_CAP = 40  # analysis/usage_model.py keeps the top 40 (service, action) pairs per window


def observed_actions(usage):
    """Observed (service, action) counts from the largest usage window, and whether the list may be capped."""
    windows = (usage or {}).get("windows") or {}
    if not windows:
        return [], False
    acts = (windows.get(str(max(int(k) for k in windows))) or {}).get("actions") or []
    return acts, len(acts) >= OBSERVED_ACTIONS_CAP


def _operation(event_source, event_name):
    prefix = service_prefix(event_source)
    name = _VERSION_SUFFIX_RE.sub("", event_name or "") if prefix in ("lambda", "cloudfront") else (event_name or "")
    return f"{prefix}:{name}"


def role_passing_calls(observed):
    """Observed calls to operations that pass a role to a service (and so may need iam:PassRole)."""
    out = {}
    for o in observed or []:
        op = _operation(o.get("service"), o.get("action"))
        if op in ROLE_PASSING_OPERATIONS:
            out[op] = out.get(op, 0) + int(o.get("count") or 0)
    return [{"operation": k, "count": v} for k, v in sorted(out.items())]


_FULL_WILDCARDS = {"*", "iam:*"}
# Role names no real pattern targets. A Resource pattern that matches every probe in a set covers every role name.
_ROLE_PROBES = (("ZzAccessKeyMigrationProbeAdmin", "kq-0-probe"),                                   # roles without a path
                ("zz-access-key-migration-path/ZzAccessKeyMigrationProbeAdmin", "kq-0-path/kq-0-probe"))        # roles with a path


def passrole_resource_is_broad(resource):
    """True if a PassRole Resource pattern lets the caller pass (almost) any role: "*", a wildcard account field
    (roles in any account), or a role pattern that matches every role name, such as role/* or role/*/*.
    Prefixes such as role/app-* or role/service-role/* count as scoped."""
    r = str(resource)
    if r == "*":
        return True
    parts = r.split(":", 5)
    if len(parts) < 6:  # not a full ARN, e.g. "arn:*"
        return fnmatch.fnmatchcase("arn:aws:iam::000000000000:role/ZzAccessKeyMigrationProbeAdmin", r)
    account, res = parts[4], parts[5]
    if "*" in account or "?" in account:
        return True
    return any(all(fnmatch.fnmatchcase(f"role/{name}", res) for name in probes) for probes in _ROLE_PROBES)


def _covers_passrole(patterns):
    return [p for p in (str(a).lower() for a in _as_list(patterns)) if fnmatch.fnmatchcase("iam:passrole", p)]


# Condition operators that restrict iam:PassedToService. "...IfExists" variants are not accepted: they also match
# when the key is absent.
_SERVICE_CONDITION_OPERATORS = {"stringequals", "stringlike"}


def _names_receiving_service(stmt):
    """True if the statement limits which service may receive the role: StringEquals or StringLike on
    iam:PassedToService with a value that is not just "*"."""
    cond = stmt.get("Condition")
    if not isinstance(cond, dict):
        return False
    for op, body in cond.items():
        if str(op).lower() not in _SERVICE_CONDITION_OPERATORS or not isinstance(body, dict):
            continue
        for key, value in body.items():
            if str(key).lower() == "iam:passedtoservice" and any(str(v).strip("*") for v in _as_list(value)):
                return True
    return False


def passrole_grants(doc):
    """How a policy allows iam:PassRole.

    explicit: an Action names it (iam:PassRole, iam:Pass*), so someone granted it on purpose.
    granted without explicit: only "*", "iam:*" or a NotAction statement covers it (broad policies).
    any_resource: a granting statement covers (almost) any role: Resource "*", a wildcard account, role/*, a
    NotResource statement, or no Resource at all. `broad` lists those patterns. `resources` lists the scoped ones.
    no_service_condition: role resources granted by a statement that does not limit the receiving service
    (StringEquals or StringLike on iam:PassedToService). Without it, the workload chooses which service gets the role.
    Deny statements are ignored, which errs towards blocking. checked is False when the policy could not be read.
    """
    if doc is None:
        return {"checked": False, "granted": False, "explicit": False, "resources": [], "any_resource": False, "broad": [],
                "no_service_condition": []}
    granted = explicit = False
    resources, broad, unconditioned = [], [], []
    for s in statements(doc):
        if s.get("Effect") != "Allow":
            continue
        if "NotAction" in s:
            # NotAction grants everything it does not list, so it grants PassRole unless PassRole is excluded.
            if _covers_passrole(s.get("NotAction")):
                continue
        else:
            hits = _covers_passrole(s.get("Action"))
            if not hits:
                continue
            explicit = explicit or any(p not in _FULL_WILDCARDS for p in hits)
        granted = True
        if "NotResource" in s:
            excluded = _as_list(s.get("NotResource"))
            label = "NotResource (every role except " + ", ".join(str(x) for x in excluded[:2]) + ("..." if len(excluded) > 2 else "") + ")"
            if label not in broad:
                broad.append(label)
            continue
        if "Resource" not in s:
            if "no Resource" not in broad:
                broad.append("no Resource")
            continue
        for r in _as_list(s.get("Resource")):
            target = broad if passrole_resource_is_broad(r) else resources
            if r not in target:
                target.append(r)
            if not _names_receiving_service(s) and r not in unconditioned:
                unconditioned.append(r)
    return {"checked": True, "granted": granted, "explicit": explicit, "resources": resources[:20],
            "any_resource": bool(broad), "broad": broad[:10], "no_service_condition": unconditioned[:20]}


def service_prefix(event_source):
    if event_source in SERVICE_PREFIX_OVERRIDES:
        return SERVICE_PREFIX_OVERRIDES[event_source]
    return (event_source or "").split(".", 1)[0]


def _as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def statements(doc):
    if isinstance(doc, str):
        doc = json.loads(doc)
    return _as_list((doc or {}).get("Statement"))


def iam_actions_for(event_source, event_name):
    """IAM actions needed for one CloudTrail event (eventSource, eventName). [] when none is needed."""
    prefix = service_prefix(event_source)
    name = _VERSION_SUFFIX_RE.sub("", event_name or "") if prefix in ("lambda", "cloudfront") else (event_name or "")
    if not prefix or not name:
        return []
    mapped = EVENT_TO_IAM_ACTIONS.get((prefix, name))
    return list(mapped) if mapped is not None else [f"{prefix}:{name}"]


def action_covered(action, doc):
    """True if an Allow statement's Action (wildcards allowed, case-insensitive) matches the IAM action.
    NotAction statements are ignored, so this errs towards adding an action rather than missing one."""
    a = action.lower()
    for s in statements(doc):
        if s.get("Effect") != "Allow":
            continue
        for pattern in _as_list(s.get("Action")):
            if fnmatch.fnmatchcase(a, str(pattern).lower()):
                return True
    return False


def denied_only_actions(observed):
    """IAM actions whose every observed call was refused (AccessDenied and similar), so the key never had them.

    An IAM action is left out only if no observed event that needs it succeeded: one CloudTrail event can map to
    several IAM actions, and several events to one action."""
    refused, allowed = {}, set()
    for o in observed or []:
        acts = iam_actions_for(o.get("service"), o.get("action"))
        if o.get("denied_only"):
            for a in acts:
                refused.setdefault(a, set()).add(f"{o.get('service')}:{o.get('action')}")
        else:
            allowed.update(acts)
    return {a: sorted(ev) for a, ev in refused.items() if a not in allowed}


def drop_denied_only(doc, observed):
    """Remove actions the key was always refused from Allow statements (exact names only, case-insensitive).

    Access Analyzer policy generation includes actions from refused calls (seen in the sandbox: tag:GetResources).
    Granting them would give the new role access the key never had. Returns (new_doc, dropped)."""
    refused = {a.lower(): a for a in denied_only_actions(observed)}
    stmts, dropped = [], set()
    for s in statements(doc):
        s = dict(s)
        acts = _as_list(s.get("Action"))
        if s.get("Effect") == "Allow" and acts:
            keep = [a for a in acts if str(a).lower() not in refused]
            dropped |= {refused[str(a).lower()] for a in acts if str(a).lower() in refused}
            if not keep:
                continue
            s["Action"] = keep if isinstance(s.get("Action"), list) else keep[0]
        stmts.append(s)
    return {"Version": "2012-10-17", "Statement": stmts}, sorted(dropped)


def add_observed_actions(doc, observed):
    """Add observed IAM actions that `doc` does not allow, one statement per service with Resource '*'.

    Returns (new_doc, added). `added` lists each action with the CloudTrail events it came from. The '*'
    resource makes the policy need owner review (POLICY_REVIEWED gate), which is intended: the owner must
    scope the resources and confirm each action belongs to this workload, because a key's observed actions
    can include calls from other consumers of the same key.
    """
    needed = {}
    for o in observed or []:
        if o.get("denied_only"):
            continue  # never granted to the key (see drop_denied_only)
        for act in iam_actions_for(o.get("service"), o.get("action")):
            n = needed.setdefault(act, {"action": act, "from_events": set(), "count": 0})
            n["from_events"].add(f"{o.get('service')}:{o.get('action')}")
            n["count"] += int(o.get("count") or 0)
    added = [needed[a] for a in sorted(needed) if not action_covered(a, doc)]
    if not added:
        return {"Version": "2012-10-17", "Statement": [dict(s) for s in statements(doc)]}, []
    by_prefix = {}
    for a in added:
        by_prefix.setdefault(a["action"].split(":", 1)[0], []).append(a["action"])
    extra = [{"Sid": f"ObservedNotGenerated{p.title().replace('-', '')}", "Effect": "Allow",
              "Action": sorted(v), "Resource": "*"} for p, v in sorted(by_prefix.items())]
    new_doc = {"Version": "2012-10-17", "Statement": [dict(s) for s in statements(doc)] + extra}
    return new_doc, [{"action": a["action"], "from_events": sorted(a["from_events"]), "count": a["count"]} for a in added]


def describe_policy_source(base, added, actions_truncated=False, dropped=None):
    """Human-readable policy source shown on the plan page."""
    text = base
    if dropped:
        text += (f" - {len(dropped)} action(s) left out because every observed call was refused, so the key never had "
                 f"them ({', '.join(dropped[:6])}{', ...' if len(dropped) > 6 else ''})")
    if added:
        names = ", ".join(a["action"] for a in added[:6]) + (", ..." if len(added) > 6 else "")
        text += (f" + {len(added)} observed action(s) it does not report ({names}) with Resource \"*\": "
                 "scope them and confirm they belong to this workload")
    if actions_truncated:
        text += ". Observed action list is capped; check CloudTrail for further actions"
    return text


def merge_policy_documents(docs):
    stmts = []
    for i, d in enumerate(docs or []):
        for j, s in enumerate(statements(d)):
            s = dict(s)
            s.pop("Sid", None)
            stmts.append(s)
    return {"Version": "2012-10-17", "Statement": stmts}


def _action_in(action, stmt):
    a = action.lower()
    return any(fnmatch.fnmatchcase(a, str(p).lower()) for p in _as_list(stmt.get("Action")))


def scope_to_existing_access(doc, existing, sid_prefix="Observed"):
    """Give observed actions the resources the user's current policies allow them on, not Resource "*".

    The fallback draft (observed_actions_policy) and the actions added to a generated policy (add_observed_actions)
    use Resource "*", which grants more than the key has and makes CheckNoNewAccess fail. For each action in a
    statement whose Sid starts with sid_prefix and whose Resource is "*", the user's Allow statements that allow it
    are looked up and their Resource (and Condition) are copied: the role gets exactly the scope that worked for
    the key. An action allowed on "*" without a condition, or allowed by no statement (for example through a
    resource policy), keeps "*" and is reported in `unscoped`. The user's Deny statements that apply to the actions
    are copied too, so the role can do nothing the user cannot.

    Returns (new_doc, report) with report {"scoped": [...], "unscoped": [...], "denies_copied": n}."""
    allows = [s for s in statements(existing) if s.get("Effect") == "Allow" and s.get("Action") and not s.get("NotResource")]
    out, scoped, unscoped = [], [], []
    for st in statements(doc):
        if (st.get("Effect") != "Allow" or not str(st.get("Sid", "")).startswith(sid_prefix)
                or _as_list(st.get("Resource")) != ["*"] or st.get("Condition") or st.get("NotAction")):
            out.append(dict(st))
            continue
        groups = {}  # (resources, condition) -> actions
        for act in _as_list(st.get("Action")):
            cover = [s for s in allows if _action_in(act, s)]
            if not cover or any(_as_list(s.get("Resource")) == ["*"] and not s.get("Condition") for s in cover):
                groups.setdefault((("*",), None), []).append(act)
                if not cover:
                    unscoped.append(act)
                continue
            for s in cover:
                key = (tuple(sorted({str(r) for r in _as_list(s.get("Resource"))})),
                       json.dumps(s["Condition"], sort_keys=True) if s.get("Condition") else None)
                groups.setdefault(key, []).append(act)
            scoped.append(act)
        for n, ((res, cond), acts) in enumerate(sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][1] or ""))):
            new = {"Sid": f"{st.get('Sid')}{n + 1}" if len(groups) > 1 else st.get("Sid"), "Effect": "Allow",
                   "Action": sorted(set(acts)), "Resource": list(res) if len(res) > 1 else res[0]}
            if cond:
                new["Condition"] = json.loads(cond)
            out.append(new)
    actions = {a for s in out if s.get("Effect") == "Allow" for a in _as_list(s.get("Action"))}
    denies = []
    for s in statements(existing):
        if s.get("Effect") == "Deny" and s.get("Action") and any(_action_in(a, s) for a in actions):
            d = {k: v for k, v in s.items() if k != "Sid"}
            denies.append({"Sid": f"CopiedFromUserDeny{len(denies) + 1}", **d})
    report = {"scoped": sorted(set(scoped)), "unscoped": sorted(set(unscoped)), "denies_copied": len(denies)}
    return {"Version": "2012-10-17", "Statement": out + denies}, report


def describe_scoping(report):
    """Text added to the policy source on the plan page."""
    if not report or not (report.get("scoped") or report.get("unscoped")):
        return ""
    text = ""
    if report.get("scoped"):
        text += f"; resources for {len(report['scoped'])} action(s) copied from the user's current policies"
    if report.get("unscoped"):
        text += (f"; {len(report['unscoped'])} action(s) not allowed by any of the user's own policies keep Resource "
                 f"\"*\" ({', '.join(report['unscoped'][:6])}{', ...' if len(report['unscoped']) > 6 else ''}): scope them")
    if report.get("denies_copied"):
        text += f"; {report['denies_copied']} Deny statement(s) copied from the user's policies"
    return text


def observed_actions_policy(actions):
    """Fallback draft: one Allow per service with observed actions; Resource '*' must be scoped."""
    by_service = {}
    for a in actions or []:
        if not a.get("service") or not a.get("action") or a.get("denied_only"):
            continue
        for act in iam_actions_for(a["service"], a["action"]):  # IAM names, e.g. ListObjectsV2 -> s3:ListBucket
            by_service.setdefault(act.split(":", 1)[0], set()).add(act)
    stmts = [{"Sid": f"Observed{p.title().replace('-', '')}", "Effect": "Allow",
              "Action": sorted(v), "Resource": "*"} for p, v in sorted(by_service.items())]
    return {"Version": "2012-10-17", "Statement": stmts}


def summarize_policy(doc):
    stmts = statements(doc)
    actions, services, wildcard_actions, wildcard_resources, placeholders = set(), set(), [], 0, 0
    for s in stmts:
        if s.get("Effect") != "Allow":
            continue
        for a in _as_list(s.get("Action")):
            actions.add(a)
            services.add(a.split(":", 1)[0])
            if "*" in a:
                wildcard_actions.append(a)
        res = _as_list(s.get("Resource"))
        if "*" in res:
            wildcard_resources += 1
        placeholders += sum(1 for r in res if "${" in str(r))
    return {
        "statements": len(stmts),
        "actions": len(actions),
        "services": sorted(services),
        "wildcard_actions": sorted(set(wildcard_actions)),
        "statements_with_wildcard_resource": wildcard_resources,
        "resource_placeholders": placeholders,
        "needs_review": bool(wildcard_actions or wildcard_resources or placeholders),
    }


def policy_size(doc):
    return len(json.dumps(doc, separators=(",", ":")))


def trust_allows(trust_doc, principal_arn, role_account, partition="aws"):
    """(trusted, reason): does a role trust policy let `principal_arn` call sts:AssumeRole?

    Trusting the account root (or "*") counts: the caller's own identity policy then decides, and Access Key Migration Assistant's
    policy grants sts:AssumeRole on the role. Conditions are not evaluated, so a trusted result can still be
    narrowed by a condition; a Deny naming the principal counts as not trusted."""
    if isinstance(trust_doc, str):
        trust_doc = json.loads(trust_doc)
    stmts = (trust_doc or {}).get("Statement") or []
    stmts = [stmts] if isinstance(stmts, dict) else stmts
    accepted = {principal_arn, f"arn:{partition}:iam::{role_account}:root", role_account, "*"}

    def assumes(st):
        acts = st.get("Action") or []
        acts = [acts] if isinstance(acts, str) else acts
        return any(a.lower() in ("sts:assumerole", "sts:*", "*") for a in acts)

    def principals(st):
        p = st.get("Principal")
        if p == "*":
            return ["*"]
        aws = (p or {}).get("AWS") if isinstance(p, dict) else None
        return [aws] if isinstance(aws, str) else list(aws or [])

    for st in stmts:
        if st.get("Effect") == "Deny" and assumes(st) and accepted & set(principals(st)):
            return False, "a Deny statement names it"
    for st in stmts:
        if st.get("Effect") == "Allow" and assumes(st):
            hit = accepted & set(principals(st))
            if hit:
                how = "the role itself" if principal_arn in hit else "the account root"
                return True, f"trusted via {how}" + (" (with conditions)" if st.get("Condition") else "")
    return False, f"trust policy does not name {principal_arn}"
