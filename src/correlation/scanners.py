# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""AWS calls for Phase 3 correlation (read-only discovery role)."""
import base64

from botocore.exceptions import ClientError

from akm_common.aws import client, paginate
from akm_common.log import warn
from correlation.config_scan_model import scan_mapping, scan_text, ecs_secret_references
from correlation.network_model import EKS_NODE_TAG_FILTERS, build_ip_index, eks_cluster_from_tags, lambda_vpc


def network_index(session, account, region, partition="aws"):
    ec2 = client(session, "ec2", region)
    try:
        enis = list(paginate(ec2, "describe_network_interfaces", "NetworkInterfaces"))
        nats = list(paginate(ec2, "describe_nat_gateways", "NatGateways"))
    except ClientError as e:
        warn("network scan failed", region=region, error=e.response["Error"]["Code"])
        return {}
    return build_ip_index(enis, nats, account, region, partition, eks_node_instances(ec2, region))


def eks_node_instances(ec2, region):
    """{instance_id: cluster} for instances tagged as EKS nodes (ec2:DescribeInstances, already in the discovery role)."""
    out = {}
    try:
        for res in paginate(ec2, "describe_instances", "Reservations",
                            Filters=[{"Name": "tag-key", "Values": EKS_NODE_TAG_FILTERS}]):
            for inst in res.get("Instances", []):
                tags = {t["Key"]: t["Value"] for t in inst.get("Tags", []) or []}
                cluster = eks_cluster_from_tags(tags)
                if cluster:
                    out[inst["InstanceId"]] = cluster
    except ClientError as e:
        warn("EKS node lookup failed", region=region, error=e.response["Error"]["Code"])
    return out


def ecs_task_ips(session, account, region, max_services=300, eni_services=None):
    """Map awsvpc task private IPs to their ECS service (no configuration values are read).

    eni_services, if given, is filled with {eni_id: service entry} so a task's public IP, which is only on its ENI,
    can be pointed at the service too (network_model.resolve_ecs_attachments)."""
    ecs = client(session, "ecs", region)
    idx, seen = {}, 0
    try:
        for cluster in paginate(ecs, "list_clusters", "clusterArns"):
            for svc_arn in paginate(ecs, "list_services", "serviceArns", cluster=cluster):
                seen += 1
                if seen > max_services:
                    return idx
                task_arns = list(paginate(ecs, "list_tasks", "taskArns", cluster=cluster, serviceName=svc_arn.rsplit("/", 1)[-1]))
                for i in range(0, len(task_arns), 100):
                    for t in ecs.describe_tasks(cluster=cluster, tasks=task_arns[i:i + 100]).get("tasks", []):
                        cls = "ECS_FARGATE" if t.get("launchType") == "FARGATE" else "ECS"
                        for att in t.get("attachments", []) or []:
                            details = {d.get("name"): d.get("value") for d in att.get("details", []) or []}
                            entry = {"resource_type": "ECS_SERVICE_TASK", "resource_arn": svc_arn,
                                     "workload_class": cls, "eni_id": details.get("networkInterfaceId"), "vpc_id": None,
                                     "region": region, "scope": "PRIVATE", "task_arn": t.get("taskArn")}
                            if details.get("privateIPv4Address"):
                                idx[details["privateIPv4Address"]] = entry
                            if eni_services is not None and details.get("networkInterfaceId"):
                                eni_services[details["networkInterfaceId"]] = entry
    except ClientError as e:
        warn("ecs task ip mapping failed", region=region, error=e.response["Error"]["Code"])
    return idx


def scan_lambda(session, region, key_ids):
    refs, findings, meta = [], [], {}
    lam = client(session, "lambda", region)
    for f in paginate(lam, "list_functions", "Functions"):
        arn = f["FunctionArn"]
        meta[arn] = {"role": f.get("Role"), "runtime": f.get("Runtime"), "name": f.get("FunctionName")}
        vpc = lambda_vpc(f)
        if vpc:
            meta[arn]["vpc"] = vpc  # subnet and security group IDs only: links Lambda interfaces (resolve_lambda_enis)
        env_block = f.get("Environment") or {}
        if env_block.get("Error"):
            # Lambda could not decrypt the variables for this caller (KMS permissions): the function was not scanned.
            meta[arn]["environment_unreadable"] = (env_block["Error"] or {}).get("ErrorCode") or "Error"
        env = env_block.get("Variables") or {}
        r, fi = scan_mapping(env, key_ids, "Lambda function", arn, "LAMBDA", region, "environment")
        refs += r
        findings += fi
    return refs, findings, meta


def scan_ecs(session, region, key_ids, max_task_defs=300):
    refs, findings, secret_refs, services, tags = [], [], [], [], {}
    ecs = client(session, "ecs", region)
    td_to_services = {}
    for cluster in paginate(ecs, "list_clusters", "clusterArns"):
        arns = list(paginate(ecs, "list_services", "serviceArns", cluster=cluster))
        for i in range(0, len(arns), 10):
            for s in ecs.describe_services(cluster=cluster, services=arns[i:i + 10], include=["TAGS"]).get("services", []):
                services.append({"cluster": cluster, "service_arn": s["serviceArn"], "service_name": s["serviceName"],
                                 "task_definition": s["taskDefinition"], "launch_type": s.get("launchType")})
                td_to_services.setdefault(s["taskDefinition"], []).append(s["serviceArn"])
                tags[s["serviceArn"]] = {t["key"]: t["value"] for t in s.get("tags", []) or []}
    for td_arn in list(td_to_services)[:max_task_defs]:
        try:
            td = ecs.describe_task_definition(taskDefinition=td_arn)["taskDefinition"]
        except ClientError:
            continue
        targets = td_to_services.get(td_arn) or [td_arn]
        cls = "ECS_FARGATE" if "FARGATE" in (td.get("requiresCompatibilities") or []) else "ECS"
        for c in td.get("containerDefinitions", []):
            env = {e["name"]: e.get("value") for e in c.get("environment", []) or []}
            for target in targets:
                r, fi = scan_mapping(env, key_ids, "ECS service" if target != td_arn else "ECS task definition",
                                     target, cls, region, f"container {c.get('name')} environment")
                refs += r
                findings += fi
        for sref in ecs_secret_references(td.get("containerDefinitions"), td_arn, region):
            sref["services"] = targets
            secret_refs.append(sref)
    describe_credential_secrets(session, region, secret_refs)
    return refs, findings, secret_refs, services, tags


def secret_arn_from_value_from(value_from):
    """The secret's ARN (or name) from an ECS `valueFrom`, which may add :json-key:version-stage:version-id."""
    v = value_from or ""
    if v.startswith("arn:"):
        parts = v.split(":")
        return ":".join(parts[:7]) if len(parts) >= 7 else v
    return v.split(":", 1)[0]


def describe_credential_secrets(session, region, secret_refs, max_secrets=100):
    """Add the name and tags of each Secrets Manager secret an ECS task reads AWS credentials from.

    DescribeSecret only: the discovery role is denied GetSecretValue, so Access Key Migration Assistant never sees the value. The name
    and tags let correlation link the secret to an IAM user (network_model.secret_matches_user)."""
    sm, seen = None, {}
    for sref in secret_refs:
        sid = secret_arn_from_value_from(sref.get("value_from"))
        if not sid or not sid.startswith("arn:") or ":secretsmanager:" not in sid:
            continue  # SSM parameters and same-account names without an ARN are left as they are
        if sid not in seen and len(seen) < max_secrets:
            sm = sm or client(session, "secretsmanager", region)
            try:
                d = sm.describe_secret(SecretId=sid)
                seen[sid] = {"secret_arn": d.get("ARN") or sid, "secret_name": d.get("Name"),
                             "secret_tags": {t["Key"]: t["Value"] for t in d.get("Tags", []) or []}}
            except ClientError as e:
                warn("secret not describable", region=region, error=e.response["Error"]["Code"])
                seen[sid] = {"secret_arn": sid, "secret_name": sid.split(":")[-1].rsplit("-", 1)[0], "secret_tags": {}}
        sref.update(seen.get(sid) or {})
    return secret_refs


def scan_codebuild(session, region, key_ids):
    refs, findings = [], []
    cb = client(session, "codebuild", region)
    names = list(paginate(cb, "list_projects", "projects"))
    for i in range(0, len(names), 100):
        for p in cb.batch_get_projects(names=names[i:i + 100]).get("projects", []):
            env = {v["name"]: v.get("value") for v in (p.get("environment") or {}).get("environmentVariables", [])
                   if v.get("type", "PLAINTEXT") == "PLAINTEXT"}
            r, fi = scan_mapping(env, key_ids, "CodeBuild project", p["arn"], "CODEBUILD", region, "environment")
            refs += r
            findings += fi
    return refs, findings


def scan_ec2_user_data(session, account, region, key_ids, partition="aws", max_instances=100):
    refs, tags = [], {}
    ec2 = client(session, "ec2", region)
    count = 0
    for res in paginate(ec2, "describe_instances", "Reservations",
                        Filters=[{"Name": "instance-state-name", "Values": ["running", "stopped"]}]):
        for inst in res.get("Instances", []):
            if count >= max_instances:
                return refs, tags
            count += 1
            iid = inst["InstanceId"]
            arn = f"arn:{partition}:ec2:{region}:{account}:instance/{iid}"
            tags[arn] = {t["Key"]: t["Value"] for t in inst.get("Tags", []) or []}
            try:
                ud = ec2.describe_instance_attribute(InstanceId=iid, Attribute="userData").get("UserData", {}).get("Value")
            except ClientError:
                continue
            if ud:
                text = base64.b64decode(ud).decode("utf-8", errors="ignore")
                # User data is a script anyone who can launch or modify the instance writes: see config_scan_model.
                refs += scan_text(text, key_ids, "EC2 instance", arn, "EC2", region, "user data", require_assignment=True)
                del text
    return refs, tags


def scan_region(session, account, region, key_ids, partition="aws"):
    """Run all config scanners for one Region. Returns refs, findings, secret refs, meta."""
    out = {"refs": [], "findings": [], "secret_refs": [], "ecs_services": [], "lambda": {}, "tags": {}, "lambda_listed": False}
    for name, fn in (("lambda", lambda: scan_lambda(session, region, key_ids)),
                     ("ecs", lambda: scan_ecs(session, region, key_ids)),
                     ("codebuild", lambda: scan_codebuild(session, region, key_ids)),
                     ("ec2", lambda: scan_ec2_user_data(session, account, region, key_ids, partition))):
        try:
            res = fn()
        except ClientError as e:
            warn("scanner failed", scanner=name, region=region, error=e.response["Error"]["Code"])
            continue
        if name == "lambda":
            out["refs"] += res[0]; out["findings"] += res[1]; out["lambda"].update(res[2]); out["lambda_listed"] = True
            unreadable = [a for a, m in res[2].items() if m.get("environment_unreadable")]
            if unreadable:
                warn("lambda environments not readable", region=region, functions=len(unreadable),
                     error=res[2][unreadable[0]]["environment_unreadable"])
        elif name == "ecs":
            out["refs"] += res[0]; out["findings"] += res[1]; out["secret_refs"] += res[2]
            out["ecs_services"] += res[3]; out["tags"].update(res[4])
        elif name == "codebuild":
            out["refs"] += res[0]; out["findings"] += res[1]
        else:
            out["refs"] += res[0]; out["tags"].update(res[1])
    return out
