# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Assemble a reviewable migration plan: change preview, blast radius, rollback and validation."""
import hashlib
import json

from akm_common.jsonutil import from_ddb, to_ddb
from akm_common.labels import TARGET_PATTERN_BY_CLASS
from akm_common.timeutil import iso, utcnow
from akm_common.validate import mask_key_id
from remediation.policy_tools import observed_actions, passrole_grants, policy_size, role_passing_calls, summarize_policy
from remediation.templates import (build_template, creates_role, ecs_task_definition_revision, passed_roles,
                                   template_boundary, without_environment_values, workload_role_arn)
from remediation import gates as G


def content_sha256(plan):
    """SHA-256 of what a plan deploys: its CloudFormation template and policy document, as canonical JSON (sorted
    keys, no spaces). Stored in the plan whenever they change, carried by the run from its start and the approval
    request, and recomputed before the stack is created, so a template changed after review is never deployed.
    The content goes through the same conversion as a DynamoDB write and read (numbers, empty values), so the hash
    is the same before and after storing."""
    body = from_ddb(to_ddb({"cfn_template": (plan or {}).get("cfn_template"),
                            "policy_document": (plan or {}).get("policy_document")}))
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                          .encode("utf-8")).hexdigest()


def normalize_target(target, recommendation=None):
    """Fill workload class / region / identifiers from a resource ARN or the recommendation."""
    t = dict(target or {})
    if not t.get("resource_arn"):
        t["resource_arn"] = ((recommendation or {}).get("workload") or {}).get("resource_arn")
    if not t.get("workload_class"):
        t["workload_class"] = ((recommendation or {}).get("workload") or {}).get("class")
    arn = t.get("resource_arn") or ""
    parts = arn.split(":")
    if len(parts) >= 6:
        t.setdefault("region", parts[3])
        svc, rest = parts[2], ":".join(parts[5:])
        if svc == "ecs" and rest.startswith("service/"):
            segs = rest.split("/")
            if len(segs) >= 3:
                t.setdefault("cluster", segs[1])
                t.setdefault("service", segs[2])
            t.setdefault("short_name", segs[-1])
        elif svc == "lambda" and rest.startswith("function:"):
            t.setdefault("function_name", rest.split(":")[1])
            t.setdefault("short_name", rest.split(":")[1])
            t["workload_class"] = t.get("workload_class") or "LAMBDA"
        elif svc == "ec2" and rest.startswith("instance/"):
            t.setdefault("instance_id", rest.split("/")[1])
            t.setdefault("short_name", rest.split("/")[1])
            t["workload_class"] = t.get("workload_class") or "EC2"
        elif svc == "eks" and rest.startswith("cluster/"):
            t.setdefault("eks_cluster", rest.split("/")[1])
            t.setdefault("short_name", rest.split("/")[1])
            t["workload_class"] = "EKS"
    if t.get("workload_class") == "ECS" and t.get("launch_type") == "FARGATE":
        t["workload_class"] = "ECS_FARGATE"
    return t


def default_consumers_for_target(correlation, target):
    """Suggest caller-matching rules for the migrated workload from correlation evidence."""
    rules = []
    arn = target.get("resource_arn")
    ips = sorted(ip for ip, m in (correlation.get("ip_matches") or {}).items() if m.get("resource_arn") == arn)
    if ips:
        rules.append({"source_ips": ips})
    exec_prefix = {"LAMBDA": "AWS_Lambda", "ECS_FARGATE": "AWS_ECS_FARGATE", "ECS_EC2": "AWS_ECS_EC2", "ECS": "AWS_ECS"}.get(target.get("workload_class"))
    if exec_prefix:
        rules.append({"exec_env_prefix": exec_prefix})
    return [{"consumer_id": "migration-target", "type": "MIGRATION_TARGET", "resource_arn": arn,
             "match_rules": rules, "source": "suggested from correlation evidence - review before execution"}]


def lambda_customer_task(refs):
    """Customer step for a Lambda function that signs calls with an access key."""
    names = [r["location"].split(":", 1)[1] if r.get("location", "").startswith("environment:") else r.get("location")
             for r in refs or []]
    names = [n for n in dict.fromkeys(names) if n]
    if names:
        what = "environment variable" + ("s " if len(names) > 1 else " ") + ", ".join(names)
        step = f"then remove the {what}"
    else:
        step = ("then remove whatever supplies the key (environment variables, a secret or a config file): "
                "Access Key Migration Assistant did not find where it is configured")
    return ("The function passes this access key to the SDK explicitly (Lambda reserves AWS_ACCESS_KEY_ID, so it cannot "
            "be set the usual way). Change the code to use the SDK's default credentials, which come from the execution "
            f"role, deploy it, {step}.")


STS_USER_ONLY_APIS = ("GetSessionToken", "GetFederationToken")
LAMBDA_ROLLBACK_NOTE = ("Lambda: Access Key Migration Assistant does not change the function's code, so it cannot undo the code change. To roll "
                        "back before deactivation, redeploy the previous code; the old key stays active until then.")


def eks_pod_identity_tasks(cluster, role_arn, account, region):
    """Manual steps for an EKS workload (Access Key Migration Assistant has no access inside the cluster)."""
    cl = cluster or "<cluster-name>"
    return [
        {"task": "EKS: find the pod", "detail": (
            f"Find the pod(s) in cluster {cl} that use this key: search the cluster's Deployments, Secrets and "
            "ConfigMaps for AWS_ACCESS_KEY_ID or the key ID, and note the namespace and service account. If several "
            "workloads share the key, migrate them one at a time and keep the key until all are done.")},
        {"task": "EKS: Pod Identity agent", "detail": (
            f"EKS console -> Clusters -> {cl} -> Add-ons: check 'Amazon EKS Pod Identity Agent' is installed (Get more "
            "add-ons -> select it -> Create if not). For IRSA instead, an IAM OIDC provider for the cluster is needed.")},
        {"task": "EKS: create the role", "detail": (
            f"Deploy the CloudFormation change preview of this plan as a stack in account {account}, Region {region} "
            f"(it creates {role_arn} trusted by pods.eks.amazonaws.com, with the reviewed policy). Do not attach the "
            "policy to the node role: every pod on the node could use it.")},
        {"task": "EKS: link the role", "detail": (
            f"EKS console -> {cl} -> Access -> Pod Identity associations -> Create: namespace and service account from "
            f"the first step, IAM role {role_arn}. If the pod has no dedicated service account, create one first "
            "(several pods sharing 'default' would all get the role).")},
        {"task": "EKS: remove the key and restart", "detail": (
            "Remove AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY (or the Secret that supplies them) from the Deployment, "
            "set serviceAccountName if needed, then roll out (kubectl rollout restart deployment/<name> -n "
            "<namespace>). Check the new pods work and their calls show the role in CloudTrail.")},
        {"task": "EKS: retire the key", "detail": (
            "When CloudTrail shows no use of the key for your agreed period, deactivate it in IAM (reversible), watch "
            "the application, then delete it. Access Key Migration Assistant's next scans show whether the key is still used.")},
    ]


def role_chain_tasks(sts, workload_role_arn):
    """(role_chains, customer_tasks) for the STS calls the key makes, from the STS evidence chains."""
    chains, tasks = [], []
    for c in (sts or {}).get("chains") or []:
        api, role = c.get("issuing_api"), c.get("role_arn")
        if api == "AssumeRole" and role:
            n = c.get("sessions_issued") or 0
            chains.append({"role_arn": role, "in_scope": bool(c.get("in_scope")), "sessions_issued": n})
            tasks.append({"task": "Role trust", "role_arn": role, "detail": (
                f"The key assumes {role} ({n} session(s) observed), and that role's trust policy names the IAM user. "
                f"After the change the workload calls AssumeRole as {workload_role_arn}: add that role to the trust "
                "policy before the code change, and keep the IAM user in it until the old key is deleted (a rollback "
                "needs it). Access Key Migration Assistant checks the trust policy at cut-over.")})
        elif api in STS_USER_ONLY_APIS:
            tasks.append({"task": "Application change", "detail": (
                f"The key calls sts:{api}, which role credentials cannot call. Remove that call and use the role's "
                "own credentials directly.")})
    return chains, tasks


def assemble_plan(plan_id, requested_by, bundle, target, policy_doc, policy_source, validation_findings,
                  no_new_access_result, settings_view, workload_detail=None, now=None, existing_policy=None,
                  requested_by_sub=None):
    now = now or utcnow()
    prof = bundle.get("profile") or {}
    rec = bundle.get("recommendation") or {}
    corr = bundle.get("correlation") or {}
    wclass = target.get("workload_class")
    pattern = TARGET_PATTERN_BY_CLASS.get(wclass)
    account = prof.get("account_id")
    region = target.get("region")
    workload_detail = workload_detail or {}
    target = {**target, "existing_role_name": workload_detail.get("existing_role_name"),
              "existing_role_arn": workload_detail.get("existing_role_arn")}
    template, tnotes = build_template(pattern, plan_id, policy_doc, account, region, target,
                                      settings_view.get("partition", "aws"), settings_view.get("permissions_boundary_arn"))
    psum = summarize_policy(policy_doc)
    customer_tasks, workload_change, requires_code_change = [], {}, False

    if pattern == "ECS_TASK_ROLE":
        td = workload_detail.get("task_definition") or {}
        new_td, removed, custom = ecs_task_definition_revision(td, [prof.get("key_id")], None)
        # Environment values are never stored in the plan (any dashboard user can read it); the run rebuilds the
        # revision from current_task_definition, which is immutable.
        workload_change = {"type": "ECS_UPDATE_SERVICE", "cluster": target.get("cluster"), "service": target.get("service"),
                           "current_task_definition": td.get("taskDefinitionArn"),
                           "task_definition_input": without_environment_values(new_td), "removed_credential_entries": removed,
                           "task_role": "existing" if workload_detail.get("existing_role_name") else "new"}
        if custom:
            requires_code_change = True
            customer_tasks.append({"task": "Application change", "detail": f"Containers read the key from custom variables {custom}. "
                                   "Change the code to use the SDK default credential chain, then remove these variables."})
        if not td.get("taskRoleArn") and not workload_detail.get("existing_role_name"):
            tnotes.append("Sets taskRoleArn on a new task definition revision (not the task execution role).")
    elif pattern == "LAMBDA_EXECUTION_ROLE":
        requires_code_change = True
        refs = [r for r in corr.get("config_refs", []) if r.get("resource_arn") == target.get("resource_arn")]
        workload_change = {"type": "LAMBDA_ATTACH_POLICY", "function": target.get("resource_arn"),
                           "execution_role": workload_detail.get("existing_role_name"), "env_refs": refs}
        customer_tasks.append({"task": "Application change", "detail": lambda_customer_task(refs)})
    elif pattern == "EKS_POD_IDENTITY_OR_IRSA":
        requires_code_change = True
        workload_change = {"type": "EKS_MANUAL", "cluster": target.get("eks_cluster"),
                           "node_instance": target.get("instance_id")}
        customer_tasks += eks_pod_identity_tasks(target.get("eks_cluster"),
                                                 workload_role_arn(plan_id, account, target, settings_view.get("partition", "aws")),
                                                 account, region)
    elif pattern == "EC2_INSTANCE_PROFILE":
        has_profile = bool(workload_detail.get("existing_role_name"))
        workload_change = {"type": "EC2_ASSOCIATE_PROFILE" if not has_profile else "EC2_EXISTING_PROFILE",
                           "instance_id": target.get("instance_id"),
                           "existing_association_id": workload_detail.get("association_id")}
        requires_code_change = True
        customer_tasks.append({"task": "Host change", "detail": "Remove static credentials from ~/.aws/credentials, environment "
                               "variables and application config on the instance: they take precedence over the instance profile."})

    # Roles the key assumes trust the IAM user, not the workload's role: without a trust change the workload's
    # AssumeRole calls are denied after cut-over, however complete the new policy is.
    role_arn = workload_role_arn(plan_id, account, target, settings_view.get("partition", "aws"))
    role_chains, chain_tasks = role_chain_tasks(bundle.get("sts"), role_arn)
    if chain_tasks:
        customer_tasks = chain_tasks + customer_tasks  # trust first: it must be in place before the code change
        requires_code_change = True

    observed, truncated = observed_actions(bundle.get("usage"))
    passrole = {"calls": role_passing_calls(observed), "existing": passrole_grants(existing_policy),
                "truncated": truncated, "ack": None}
    ok_window = settings_view.get("observation_window_days", 7)
    plan = {
        "plan_id": plan_id,
        "type": "ROLE_MIGRATION",
        "status": "READY_FOR_REVIEW",
        "key_id": prof.get("key_id"),
        "key_id_masked": mask_key_id(prof.get("key_id")),
        "account_id": account,
        "user_name": prof.get("user_name"),
        "requested_by": requested_by,
        "requested_by_sub": requested_by_sub,
        "created_at": iso(now),
        "pattern": pattern,
        "target": target,
        "evidence_label": rec.get("label"),
        "evidence_completeness": rec.get("evidence_completeness"),
        "policy_source": policy_source,
        "policy_document": policy_doc,
        "policy_summary": psum,
        "policy_size_chars": policy_size(policy_doc),
        "policy_validation_findings": validation_findings or [],
        "no_new_access": no_new_access_result,
        "policy_reviewed": False,
        "passrole": passrole,
        "cfn_template": template,
        "template_notes": tnotes,
        "workload_change": workload_change,
        "requires_code_change": requires_code_change,
        "customer_tasks": customer_tasks,
        "workload_role_arn": role_arn,
        "passed_roles": passed_roles(pattern, plan_id, account, target, workload_detail.get("task_definition"),
                                     settings_view.get("partition", "aws")),
        "role_chains": role_chains,
        "consumers": default_consumers_for_target(corr, target),
        "blast_radius": {
            "account": account, "region": region, "workload": target.get("resource_arn"),
            "iam_changes": tnotes,
            "permissions": {"services": psum["services"], "actions": psum["actions"]},
            "other_consumers_suspected": corr.get("multiple_consumers_suspected", False),
            "unattributed_callers": corr.get("unattributed_callers", [])[:5],
        },
        "rollback_steps": [
            "Before deactivation: revert the workload change (previous task definition / disassociate profile); the old key stays active.",
            "After deactivation: reactivate the old key (Access Key Migration Assistant does this automatically if health checks fail during observation).",
            "The Access Key Migration Assistant CloudFormation stack can be deleted to remove the new role/policy once rolled back.",
        ] + ([LAMBDA_ROLLBACK_NOTE] if pattern == "LAMBDA_EXECUTION_ROLE" else []),
        "validation_plan": {
            "health_alarms": target.get("health_alarms", []),
            "health_check_lambda_arn": target.get("health_check_lambda_arn"),
            "cutover_grace_minutes": 20,
            "checks": ["Workload alarms exist, have data and are not in ALARM",
                       *(["The function ran since cut-over with no errors (its own Errors and Invocations metrics)"]
                         if pattern == "LAMBDA_EXECUTION_ROLE" else []),
                       *(["Every role the key assumes trusts the workload role (checked at cut-over)"] if role_chains else []),
                       "No events signed by the old key after cut-over (CloudTrail LookupEvents + IAM last-used)",
                       "All observed caller fingerprints map to registered consumers"],
            "observation_window_days": ok_window,
        },
        "gates": [],
    }
    plan["gates"] = [
        G.not_root(prof), G.not_quarantined(prof), G.key_status(prof), G.supported_pattern(wclass),
        G.pattern_enabled(pattern, settings_view.get("allowed_patterns", ["LAMBDA_EXECUTION_ROLE"])),
        *([G.workload_role_opted_in(workload_detail.get("existing_role_name"), workload_detail.get("existing_role_opted_in"))]
          if pattern in ("LAMBDA_EXECUTION_ROLE", "ECS_TASK_ROLE", "EC2_INSTANCE_PROFILE") else []),
        # An existing role must carry the workload boundary (checked again when the run starts).
        *([G.existing_role_bounded(workload_detail.get("existing_role_name"), workload_detail.get("existing_role_boundary"),
                                   settings_view.get("permissions_boundary_arn"))]
          if pattern in ("LAMBDA_EXECUTION_ROLE", "ECS_TASK_ROLE", "EC2_INSTANCE_PROFILE") else []),
        G.health_signals(pattern, target.get("health_alarms"), target.get("health_check_lambda_arn")),
        G.health_check_lambda(target.get("health_check_lambda_arn"), account, target.get("region"),
                              settings_view.get("prefix", "access-key-migration")),
        G.policy_findings(validation_findings), G.policy_reviewed(psum, False), G.no_new_access(no_new_access_result),
        G.passrole_covered(passrole["calls"], passrole["existing"], passrole_grants(policy_doc), None, truncated),
        G.telemetry_sufficient(rec),
        # Checked again with the remediation role when the run starts (steps.preflight).
        G.passed_roles_allowed(plan["passed_roles"]),
        G.permissions_boundary(creates_role(template), template_boundary(template),
                               settings_view.get("permissions_boundary_arn")),
    ]
    plan["approved_content_sha256"] = content_sha256(plan)
    return plan


def apply_reviewed_policy(plan, new_doc, findings, reviewer, reviewed_at, partition="aws", *, no_new_access_result,
                          passrole_context=None, passrole_not_needed=None, boundary_arn=None, reviewer_sub=None):
    """Replace a plan's policy after owner review and re-derive everything assemble_plan builds from it:
    summary, size, CloudFormation template, blast radius and the three policy gates (kept in place).

    `no_new_access_result` is CheckNoNewAccess re-run for the reviewed policy against the user's current
    policies ("PASS", "FAIL", or why it could not run: "TOO_LARGE", "NO_EXISTING_POLICY", "ERROR:<code>"; see
    gates.no_new_access - only PASS passes). A result from plan creation must not be reused:
    the reviewed policy can be narrower (a FAIL that should now pass) or wider (a PASS that should now fail).
    A BLOCKED plan returns to READY_FOR_REVIEW so it can be executed again; preflight re-checks every gate.

    `passrole_context` refreshes the observed role-passing calls and the user's PassRole grants (planner.revise_policy
    passes current values). `passrole_not_needed` True records the reviewer's confirmation that iam:PassRole is not
    needed, for the role-passing calls known now; False withdraws it; None keeps any earlier confirmation.

    Every reviewer is added to `policy_revisers` (email and Cognito user ID). None of them may approve the
    plan's steps (separation of duties, security review finding 2)."""
    psum = summarize_policy(new_doc)
    # The account's current workload boundary (planner.revise_policy reads it); else keep the plan's.
    boundary = boundary_arn or template_boundary(plan.get("cfn_template"))
    tpl, notes = build_template(plan["pattern"], plan["plan_id"], new_doc, plan["account_id"],
                                (plan.get("target") or {}).get("region"), plan.get("target") or {}, partition, boundary)
    notes += [n for n in plan.get("template_notes") or [] if n not in notes]  # keep workload notes assemble_plan added
    plan.update({"policy_document": new_doc, "policy_summary": psum, "policy_size_chars": policy_size(new_doc),
                 "policy_validation_findings": findings or [], "cfn_template": tpl, "template_notes": notes,
                 "no_new_access": no_new_access_result,
                 "policy_reviewed": True, "policy_reviewed_by": reviewer, "policy_reviewed_by_sub": reviewer_sub,
                 "policy_reviewed_at": reviewed_at})
    revisers = [r for r in plan.get("policy_revisers") or [] if isinstance(r, dict)]
    if not any(r.get("user") == reviewer and r.get("sub") == reviewer_sub for r in revisers):
        revisers.append({"user": reviewer, "sub": reviewer_sub, "at": reviewed_at})
    plan["policy_revisers"] = revisers
    br = plan.setdefault("blast_radius", {})
    br["permissions"] = {"services": psum["services"], "actions": psum["actions"]}
    br["iam_changes"] = notes
    pr = dict(plan.get("passrole") or {"calls": [], "existing": passrole_grants(None), "truncated": False, "ack": None})
    pr.update({k: v for k, v in (passrole_context or {}).items() if k in ("calls", "existing", "truncated")})
    if passrole_not_needed is True:
        pr["ack"] = {"by": reviewer, "at": reviewed_at, "operations": [c["operation"] for c in pr.get("calls") or []]}
    elif passrole_not_needed is False:
        pr["ack"] = None
    plan["passrole"] = pr
    fresh = {"POLICY_VALIDATION": G.policy_findings(findings), "POLICY_REVIEWED": G.policy_reviewed(psum, True),
             "NO_NEW_ACCESS": G.no_new_access(no_new_access_result),
             "PASSROLE_COVERED": G.passrole_covered(pr.get("calls"), pr.get("existing"), passrole_grants(new_doc),
                                                    pr.get("ack"), pr.get("truncated")),
             "PERMISSIONS_BOUNDARY": G.permissions_boundary(creates_role(tpl), template_boundary(tpl), boundary_arn
                                                            or template_boundary(tpl))}
    gates = [fresh.pop(g["name"], g) for g in plan.get("gates") or []]
    plan["gates"] = gates + list(fresh.values())
    if plan.get("status") == "BLOCKED":
        plan["status"] = "READY_FOR_REVIEW"
        plan["blocked_gates"] = []
    plan["approved_content_sha256"] = content_sha256(plan)
    return plan
