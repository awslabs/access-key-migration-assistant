# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Map CloudTrail sourceIPAddress values to network resources (ENIs, NAT gateways)."""
import ipaddress
import re

from akm_common.timeutil import to_dt

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
# Lambda writes "AWS Lambda VPC ENI-<function name>", with or without a trailing UUID (an interface created in a test
# deployment on 11 December 2026 had none). The name is only a hint: see resolve_lambda_enis.
_LAMBDA_ENI_RE = re.compile(r"^AWS Lambda VPC ENI-(.+?)(?:-" + _UUID + r")?$")

LAMBDA_LINK_NOT_CHECKED = "NOT_CHECKED"
LAMBDA_LINK_CONFIRMED, LAMBDA_LINK_SHARED, LAMBDA_LINK_NO_MATCH = "CONFIRMED", "SHARED", "NO_MATCH"


EKS_NODE_TAG_KEYS = ("eks:cluster-name", "aws:eks:cluster-name", "eks:nodegroup-name", "alpha.eksctl.io/cluster-name")
EKS_NODE_TAG_FILTERS = list(EKS_NODE_TAG_KEYS) + ["kubernetes.io/cluster/*"]


def eks_cluster_from_tags(tags):
    """Cluster name if the instance is an EKS node (tags EKS, eksctl or Karpenter put on nodes), else None."""
    tags = tags or {}
    for k in ("eks:cluster-name", "aws:eks:cluster-name", "alpha.eksctl.io/cluster-name"):
        if tags.get(k):
            return tags[k]
    for k in tags:
        if k.startswith("kubernetes.io/cluster/"):
            return k.split("/", 2)[2] or "unknown"
    return "unknown" if tags.get("eks:nodegroup-name") else None


def lambda_eni_name(eni):
    """The function name in a Lambda interface's description, or None. Only for interfaces Lambda created."""
    if not (eni.get("InterfaceType") == "lambda" or eni.get("RequesterManaged")):
        return None
    m = _LAMBDA_ENI_RE.match(eni.get("Description") or "")
    return m.group(1) if m else None


def eni_owner(eni, account, region, partition="aws", eks_instances=None):
    """(resource type, resource ARN, workload class) for a network interface.

    The Description names a Lambda function or an ECS task only on interfaces an AWS service created
    (RequesterManaged, or InterfaceType "lambda", which no one can set): their attributes cannot be modified, so the
    description is the service's own. On any other interface anyone with ec2:ModifyNetworkInterfaceAttribute can
    write any description, so it is ignored and the interface counts as what it is attached to.

    A Lambda interface gets no ARN here: Lambda shares one interface between all functions in the account that use
    the same subnet and security groups, and the description names only one of them. resolve_lambda_enis decides
    which function, if any, the interface can be linked to."""
    desc = eni.get("Description") or ""
    itype = eni.get("InterfaceType") or "interface"
    att = eni.get("Attachment") or {}
    aws_made = bool(eni.get("RequesterManaged")) or itype == "lambda"
    if itype == "nat_gateway":
        return "NAT_GATEWAY", None, None
    if aws_made and (itype == "lambda" or desc.startswith("AWS Lambda VPC ENI")):
        return "LAMBDA", None, "LAMBDA"
    if aws_made and desc.startswith(f"arn:{partition}:ecs:{region}:{account}:"):
        return "ECS_TASK_ENI", desc, "ECS"
    # The EKS VPC CNI writes this description itself (not requester-managed). It only marks the instance the
    # interface is attached to as an EKS node, which is never migrated automatically; it cannot name another resource.
    if desc.startswith("aws-K8S-"):
        return "EKS_NODE_ENI", f"arn:{partition}:ec2:{region}:{account}:instance/{att.get('InstanceId')}" if att.get("InstanceId") else None, "EKS"
    # An EKS node's primary ENI has no EKS description, but pods using it (default VPC CNI, hostNetwork) call AWS
    # from its addresses. Treating that as a plain EC2 server would put the key's permissions on the node role,
    # which every pod on the node can use.
    if att.get("InstanceId") and att["InstanceId"] in (eks_instances or {}):
        return "EKS_NODE_ENI", f"arn:{partition}:ec2:{region}:{account}:instance/{att['InstanceId']}", "EKS"
    if att.get("InstanceId"):
        return "EC2_INSTANCE", f"arn:{partition}:ec2:{region}:{account}:instance/{att['InstanceId']}", "EC2"
    if itype == "vpc_endpoint":
        return "VPC_ENDPOINT", None, None
    return "ENI_" + itype.upper(), None, None


def build_ip_index(enis, nat_gateways, account, region, partition="aws", eks_instances=None):
    idx = {}
    for e in enis or []:
        rtype, arn, wclass = eni_owner(e, account, region, partition, eks_instances)
        base = {"resource_type": rtype, "resource_arn": arn, "workload_class": wclass,
                "eni_id": e.get("NetworkInterfaceId"), "vpc_id": e.get("VpcId"), "region": region}
        iid = (e.get("Attachment") or {}).get("InstanceId")
        if wclass == "EKS" and iid in (eks_instances or {}):
            base["eks_cluster"] = eks_instances[iid]
        if rtype == "LAMBDA":
            base.update({"named_function": lambda_eni_name(e), "subnet_id": e.get("SubnetId"),
                         "security_groups": sorted(g.get("GroupId") for g in e.get("Groups", []) or [] if g.get("GroupId")),
                         "lambda_link": LAMBDA_LINK_NOT_CHECKED})
        for p in e.get("PrivateIpAddresses", []) or []:
            if p.get("PrivateIpAddress"):
                idx[p["PrivateIpAddress"]] = {**base, "scope": "PRIVATE"}
            pub = (p.get("Association") or {}).get("PublicIp")
            if pub:
                idx[pub] = {**base, "scope": "PUBLIC"}
        pub = (e.get("Association") or {}).get("PublicIp")
        if pub:
            idx[pub] = {**base, "scope": "PUBLIC"}
    for n in nat_gateways or []:
        for a in n.get("NatGatewayAddresses", []) or []:
            if a.get("PublicIp"):
                idx[a["PublicIp"]] = {
                    "resource_type": "NAT_GATEWAY", "resource_arn": None, "workload_class": None,
                    "nat_gateway_id": n.get("NatGatewayId"), "vpc_id": n.get("VpcId"), "region": region,
                    "scope": "PUBLIC",
                    "note": "Caller egresses through this NAT gateway: a workload inside this VPC, not a specific resource.",
                }
    return idx


_VPC_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]


def is_vpc_private(addr):
    """RFC 1918 / CGNAT / ULA only (ipaddress.is_private also treats documentation ranges as private)."""
    return any(addr.version == n.version and addr in n for n in _VPC_PRIVATE)


def classify_ip(ip, index, vpc_endpoint_id=None):
    if not ip:
        return {"class": "NONE"}
    if ip.endswith(".amazonaws.com") or ip == "AWS Internal":
        return {"class": "AWS_SERVICE", "note": "Call made by an AWS service on behalf of the principal."}
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {"class": "OTHER", "value": ip}
    if ip in index:
        hit = index[ip]
        return {"class": "KNOWN_" + hit["scope"], **hit, "vpc_endpoint_id": vpc_endpoint_id}
    if is_vpc_private(addr):
        return {"class": "PRIVATE_UNMAPPED", "vpc_endpoint_id": vpc_endpoint_id,
                "note": "Private source (VPC endpoint) not matched to a scanned ENI: may be another account, Region, or a terminated resource."}
    return {"class": "PUBLIC_UNMAPPED",
            "note": "Public IP not owned by a scanned NAT gateway or ENI: likely outside this account (on-premises, CI/SaaS, another cloud or AWS account)."}


def resolve_ecs_attachments(ip_index, eni_services):
    """Point ECS task ENIs at their service.

    A Fargate task's ENI description is the task's network *attachment* ARN, so a call from the task's public IP
    used to name that attachment as the workload (and the plan form pre-filled it). eni_services maps an ENI id to
    the service found by scanners.ecs_task_ips; ENIs of tasks that are not part of a service keep their entry."""
    for ip, hit in list(ip_index.items()):
        svc = (eni_services or {}).get(hit.get("eni_id")) if hit.get("resource_type") == "ECS_TASK_ENI" else None
        if svc:
            ip_index[ip] = {**hit, "resource_type": "ECS_SERVICE_TASK", "resource_arn": svc["resource_arn"],
                            "workload_class": svc.get("workload_class") or hit.get("workload_class"),
                            "task_arn": svc.get("task_arn"), "attachment_arn": hit.get("resource_arn")}
    return ip_index


def resolve_lambda_enis(ip_index, functions, listed_regions):
    """Link a Lambda interface to a function only when the function is certain.

    Lambda creates one interface for each subnet and security-group combination and shares it between every function
    in the account that uses that combination; the description names only one of them, possibly one that no longer
    exists. So a function is linked when it is the only function listed (lambda:ListFunctions, configuration scan)
    whose VpcConfig has the interface's subnet and exactly its security groups. functions: {function ARN: meta with
    "vpc"} from scanners.scan_lambda; listed_regions: the Regions whose functions were listed. Interfaces in other
    Regions (configuration scan off, or the listing failed) are not linked: the description is kept as a hint only."""
    for ip, h in list(ip_index.items()):
        if h.get("resource_type") != "LAMBDA":
            continue
        named = h.get("named_function")
        hint = f" The interface's description names {named}." if named else ""
        if h.get("region") not in (listed_regions or ()):
            ip_index[ip] = {**h, "resource_arn": None, "lambda_link": LAMBDA_LINK_NOT_CHECKED,
                            "note": "Lambda interface. Lambda shares one interface between the functions that use the "
                                    "same subnet and security groups, and the functions were not listed (configuration "
                                    "scan off), so no function is linked." + hint}
            continue
        sgs = set(h.get("security_groups") or [])
        same = sorted(arn for arn, f in (functions or {}).items()
                      if arn.split(":")[3:4] == [h.get("region")]
                      and h.get("subnet_id") in ((f.get("vpc") or {}).get("subnet_ids") or [])
                      and set((f.get("vpc") or {}).get("security_group_ids") or []) == sgs)
        if len(same) == 1:
            ip_index[ip] = {**h, "resource_arn": same[0], "lambda_link": LAMBDA_LINK_CONFIRMED,
                            "note": "The only function that uses this interface's subnet and security groups." + hint}
        elif same:
            ip_index[ip] = {**h, "resource_arn": None, "lambda_link": LAMBDA_LINK_SHARED, "candidates": same[:10],
                            "note": f"{len(same)} functions use this interface's subnet and security groups, so their "
                                    "calls cannot be told apart by address." + hint}
        else:
            ip_index[ip] = {**h, "resource_arn": None, "lambda_link": LAMBDA_LINK_NO_MATCH,
                            "note": "No listed function uses this interface's subnet and security groups (the function "
                                    "may have been deleted or changed)." + hint}
    return ip_index


def lambda_vpc(function):
    """The VpcConfig part of a lambda:ListFunctions entry that resolve_lambda_enis needs, or None."""
    v = function.get("VpcConfig") or {}
    if not v.get("SubnetIds"):
        return None
    return {"vpc_id": v.get("VpcId"), "subnet_ids": sorted(v["SubnetIds"]),
            "security_group_ids": sorted(v.get("SecurityGroupIds") or [])}


def merge_task_ips(ip_index, task_ips):
    """Add ECS task addresses (scanners.ecs_task_ips) to the index, keeping the VPC the ENI scan found.

    ecs_task_ips knows the service but not the VPC; the ENI entry for the same address knows the VPC. Without the
    VPC, a task behind a NAT gateway could not be listed as a workload behind it (workloads_behind_nat)."""
    for ip, t in (task_ips or {}).items():
        known = ip_index.get(ip) or {}
        ip_index[ip] = {**t, "vpc_id": t.get("vpc_id") or known.get("vpc_id")}
    return ip_index


_BEHIND_NAT_TYPES = ("ECS_SERVICE_TASK", "ECS_TASK_ENI", "EC2_INSTANCE", "LAMBDA")


def workloads_behind_nat(ip_index):
    """{vpc_id: [workload]} for workloads that have only private addresses.

    Such a workload reaches AWS public endpoints through a NAT gateway, so CloudTrail shows the NAT gateway's
    public address instead of the workload's. A workload with a public address of its own is left out: its calls
    come from that address. The VPC is a superset of what can be behind one NAT gateway (route tables decide which
    subnets use which gateway); Access Key Migration Assistant does not read route tables, so the list says "in this VPC"."""
    public_arns = {h.get("resource_arn") for h in ip_index.values() if h.get("scope") == "PUBLIC" and h.get("resource_arn")}
    out = {}
    for ip, h in ip_index.items():
        arn, vpc = h.get("resource_arn"), h.get("vpc_id")
        if (h.get("scope") != "PRIVATE" or not arn or not vpc or arn in public_arns
                or h.get("resource_type") not in _BEHIND_NAT_TYPES or not h.get("workload_class")):
            continue
        w = out.setdefault(vpc, {}).setdefault(arn, {"resource_arn": arn, "workload_class": h["workload_class"],
                                                     "resource_type": h["resource_type"], "region": h.get("region"),
                                                     "private_ips": []})
        w["private_ips"] = sorted(set(w["private_ips"]) | {ip})[:5]
    return {vpc: sorted(ws.values(), key=lambda w: w["resource_arn"]) for vpc, ws in out.items()}


def secret_matches_user(sref, user_name, key_id=None):
    """How a Secrets Manager secret that an ECS task reads AWS credentials from is linked to an IAM user.

    Access Key Migration Assistant may not read secret values, so it cannot see which key a secret holds. Two links are used:
      * TAG: the secret is tagged access-key-migration:access-key-user = <IAM user name> (or access-key-migration:access-key-id = <key ID>);
      * NAME: one "/"-separated part of the secret's name is the IAM user name, alone or followed by a credentials
        word (for example prod/<user>, <user>-credentials, <user>_access_key). A longer name that only contains the
        user name (another user called <user>-reader) does not match.
    Returns "TAG", "NAME" or None."""
    if not user_name:
        return None
    tags = sref.get("secret_tags") or {}
    if tags.get("access-key-migration:access-key-user") == user_name or (key_id and tags.get("access-key-migration:access-key-id") == key_id):
        return "TAG"
    rx = re.compile(r"^" + re.escape(user_name.lower()) + _CREDENTIAL_WORD_SUFFIX_RE + r"$")
    return "NAME" if any(rx.match(part) for part in (sref.get("secret_name") or "").lower().split("/")) else None


_CREDENTIAL_WORD_SUFFIX_RE = (r"(?:[-_.](?:aws[-_.]?)?(?:credentials?|creds?|keys?|access[-_.]?keys?|secrets?)"
                              r"(?:[-_.]v?\d+)?)?")

_UNMAPPED = ("PUBLIC_UNMAPPED", "PRIVATE_UNMAPPED")


def _seen_by_ip(callers, field, pick):
    out = {}
    for c in callers or []:
        ip, v = c.get("source_ip"), to_dt(c.get(field))
        if ip and v:
            out[ip] = v if ip not in out else pick(out[ip], v)
    return out


def carry_forward_matches(ip_matches, callers, previous, previous_at, now):
    """Keep what an earlier scan knew about an address that no longer belongs to anything in the account.

    An EC2 instance's auto-assigned public IP changes when it is stopped and started, so calls it made from the old
    address became PUBLIC_UNMAPPED at the next scan and blocked ALL_CALLERS_ACCOUNTED. An earlier match is kept, and
    marked from_earlier_scan, only when one of these shows the calls were made while the address was that resource's:
      * every call from the address is at or before the time a scan last saw the resource own it (verified_at), or
      * the resource is still in the account with a new address, and the old address's last call came before the
        first call from the new one (the address changed; calls did not come from both at once).
    Fresh matches record verified_at = now. previous_at (the earlier correlation's time) stands in for verified_at
    for older matches that have none."""
    now_dt = to_dt(now)
    last_seen = _seen_by_ip(callers, "last_seen", max)
    first_seen = _seen_by_ip(callers, "first_seen", min)
    out = {}
    for ip, m in (ip_matches or {}).items():
        m = dict(m or {})
        if str(m.get("class", "")).startswith("KNOWN_"):
            m["verified_at"] = now
            out[ip] = m
    for ip, m in (ip_matches or {}).items():
        if ip in out:
            continue
        prev = (previous or {}).get(ip) or {}
        arn = prev.get("resource_arn")
        if m.get("class") not in _UNMAPPED or not str(prev.get("class", "")).startswith("KNOWN_") or not arn:
            out[ip] = m
            continue
        verified = to_dt(prev.get("verified_at") or previous_at)
        last = last_seen.get(ip)
        within = bool(verified and last and last <= verified)
        new_ips = [x for x, mm in out.items() if mm.get("resource_arn") == arn and x != ip]
        new_first = min((first_seen[x] for x in new_ips if x in first_seen), default=None)
        moved = bool(new_ips and last and new_first and last <= new_first)
        if not (within or moved):
            out[ip] = m
            continue
        out[ip] = {**prev, "from_earlier_scan": True,
                   "verified_at": prev.get("verified_at") or previous_at,
                   "now_class": m.get("class"), "current_ips": new_ips,
                   "note": (f"This address belonged to {arn} when an earlier scan ran"
                            + (f" (it now uses {', '.join(new_ips)})" if new_ips else "")
                            + "; it no longer belongs to anything in the account. Its calls are counted as that "
                            "resource's because they were made " + ("while the address was its own." if within else
                            "before the resource's calls moved to its new address."))}
    return out
