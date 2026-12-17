# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Find where a key ID is configured. Values are compared in memory and never stored.

A key ID is an identifier, not a secret: it appears in CloudTrail, IAM listings and this dashboard, and anyone
who can edit a resource's configuration can paste it there. A match shows that the configuration names the key,
not that anything uses it. Matches in a Lambda environment, ECS task definition or CodeBuild project are
variable values the workload reads. EC2 user data is free text (a script anyone who can launch or modify the
instance writes), so a match there counts only inside a credential assignment such as AWS_ACCESS_KEY_ID=<id>;
anywhere else (a comment, other text) it is kept as an unverified reference ("verified": False) that never
picks a workload or changes a key's label on its own.
"""
import re

CREDENTIAL_VAR_NAMES = {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"}
_SECRET_RE = re.compile(r"^[A-Za-z0-9/+]{40}$")
_CRED_NAME_RE = re.compile(r"(ACCESS[_-]?KEY|SECRET[_-]?(ACCESS[_-]?)?KEY|AWS[_-]?KEY)", re.I)


def looks_like_secret_access_key(value):
    return bool(_SECRET_RE.match(value or ""))


def scan_mapping(mapping, key_ids, resource_type, resource_arn, workload_class, region, location_prefix):
    refs, findings = [], []
    for name, value in (mapping or {}).items():
        v = "" if value is None else str(value)
        for k in key_ids:
            if k in v:
                refs.append({"key_id": k, "resource_type": resource_type, "resource_arn": resource_arn,
                             "workload_class": workload_class, "region": region,
                             "location": f"{location_prefix}:{name}"})
        if looks_like_secret_access_key(v.strip()) or (name.upper() == "AWS_SECRET_ACCESS_KEY" and v):
            findings.append({"resource_arn": resource_arn, "location": f"{location_prefix}:{name}",
                             "finding": "PLAINTEXT_SECRET_SUSPECTED",
                             "message": "A value shaped like a secret access key is stored in plaintext configuration."})
        elif _CRED_NAME_RE.search(name or "") and v and not refs:
            findings.append({"resource_arn": resource_arn, "location": f"{location_prefix}:{name}",
                             "finding": "CREDENTIAL_LIKE_VARIABLE", "message": "Credential-like variable name."})
    return refs, findings


# AWS_ACCESS_KEY_ID=<id>, export AWS_ACCESS_KEY_ID="<id>", aws_access_key_id = <id> (credentials file),
# $env:AWS_ACCESS_KEY_ID="<id>" (PowerShell) and "AWS_ACCESS_KEY_ID": "<id>" (JSON), each at the start of a line
# after optional whitespace. A line starting with # (a comment) never matches.
_ASSIGNMENT = (r"^[ \t]*(?:export[ \t]+|set[ \t]+|setx[ \t]+|\$env:)?[\"']?aws_access_key_id[\"']?[ \t]*[=:][ \t]*"
               r"[\"']?{key}(?![A-Z0-9])")


def in_credential_assignment(text, key_id):
    """True if `key_id` is assigned to an access key variable on a line of its own (not in a comment)."""
    return bool(re.search(_ASSIGNMENT.replace("{key}", re.escape(key_id)), text or "", re.I | re.M))


def scan_text(text, key_ids, resource_type, resource_arn, workload_class, region, location, require_assignment=False):
    """References to each key ID in free text. With `require_assignment`, a match outside a credential
    assignment is returned with "verified": False."""
    refs = []
    for k in key_ids:
        if k in (text or ""):
            ref = {"key_id": k, "resource_type": resource_type, "resource_arn": resource_arn,
                   "workload_class": workload_class, "region": region, "location": location}
            if require_assignment:
                ref["verified"] = in_credential_assignment(text, k)
                if not ref["verified"]:
                    ref["location"] = f"{location} (key ID in text, not in a credential assignment)"
            refs.append(ref)
    return refs


def verified_refs(refs):
    """References that count as configuration evidence (all but user-data text outside an assignment)."""
    return [r for r in refs or [] if r.get("verified", True)]


def unverified_refs(refs):
    return [r for r in refs or [] if not r.get("verified", True)]


def ecs_secret_references(container_defs, task_def_arn, region):
    """ECS `secrets` entries that inject AWS credentials: candidate rotation consumers."""
    out = []
    for c in container_defs or []:
        for s in c.get("secrets", []) or []:
            if (s.get("name") or "").upper() in CREDENTIAL_VAR_NAMES:
                out.append({"task_definition_arn": task_def_arn, "container": c.get("name"),
                            "env_name": s.get("name"), "value_from": s.get("valueFrom"), "region": region})
    return out
