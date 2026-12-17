# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""User-agent parsing. The SDK `exec-env/` token is one of the strongest workload clues
CloudTrail offers: SDKs append the AWS_EXECUTION_ENV of the runtime (Lambda, ECS, CloudShell)."""
import re

_EXEC_ENV_RE = re.compile(r"exec-env/([A-Za-z0-9_.\-]+)")
_TOOL_PATTERNS = (
    ("aws-cli", re.compile(r"aws-cli/([\d.]+)")),
    ("boto3", re.compile(r"Boto3/([\d.]+)")),
    ("botocore", re.compile(r"Botocore/([\d.]+)")),
    ("aws-sdk-java", re.compile(r"aws-sdk-java/([\d.]+)")),
    ("aws-sdk-go-v2", re.compile(r"aws-sdk-go-v2/([\d.]+)")),
    ("aws-sdk-go", re.compile(r"aws-sdk-go/([\d.]+)")),
    ("aws-sdk-js", re.compile(r"aws-sdk-js(?:-v3)?/([\d.]+)")),
    ("aws-sdk-dotnet", re.compile(r"aws-sdk-dotnet-(?:coreclr|45)?/?([\d.]+)")),
    ("aws-sdk-php", re.compile(r"aws-sdk-php/([\d.]+)")),
    ("aws-sdk-ruby", re.compile(r"aws-sdk-ruby\d?/([\d.]+)")),
    ("aws-sdk-rust", re.compile(r"aws-sdk-rust/([\d.]+)")),
    ("terraform", re.compile(r"Terraform/([\d.]+)")),
    ("pulumi", re.compile(r"[Pp]ulumi/([\d.]+)")),
    ("aws-powershell", re.compile(r"AWSPowerShell[^/]*/([\d.]+)")),
)
# Parts of a userAgent that change from call to call for the same client: the CLI command
# (md/command#s3.ls) and the SDK feature-id list (m/b,D,Z), whose order varies per request.
_VOLATILE_RE = re.compile(r"(?<!\S)(?:md/command#\S+|m/[A-Za-z0-9,]+)(?!\S)")
_COMMAND_RE = re.compile(r"(?<!\S)md/command#(\S+)")
_LANG_RE = re.compile(r"lang/([a-z]+)#?([\d.]*)|(Python|Java|Ruby|PHP|node)/([\d.]+)")
_OS_RE = re.compile(r"os/([a-z]+)|\b(Linux|Darwin|Windows_NT|Windows)\b")


def exec_env_to_class(exec_env):
    if not exec_env:
        return None
    e = exec_env.upper()
    if e.startswith("AWS_LAMBDA"):
        return "LAMBDA"
    if e == "AWS_ECS_FARGATE":
        return "ECS_FARGATE"
    if e == "AWS_ECS_EC2":
        return "ECS_EC2"
    if e.startswith("AWS_ECS"):
        return "ECS"
    if "CLOUDSHELL" in e:
        return "CLOUDSHELL"
    if "CODEBUILD" in e:
        return "CODEBUILD"
    return None


def normalize_user_agent(ua):
    """Remove one enclosing pair of square brackets. CloudTrail records some calls from the same client
    as "[aws-cli/2.34.40 ...]" and others as "aws-cli/2.34.40 ..."."""
    s = (ua or "").strip()
    if len(s) >= 2 and s[0] == "[" and s[-1] == "]":
        s = s[1:-1].strip()
    return s


def client_fingerprint(ua):
    """The stable part of a userAgent, so one client is one caller however many commands it runs."""
    return " ".join(_VOLATILE_RE.sub(" ", normalize_user_agent(ua)).split())


def cli_command(ua):
    """The CLI command recorded in the userAgent (e.g. "sts.get-caller-identity"), or None."""
    m = _COMMAND_RE.search(normalize_user_agent(ua))
    return m.group(1) if m else None


def parse_user_agent(ua):
    """Return structured clues from a CloudTrail userAgent string. Never raises."""
    ua = normalize_user_agent(ua)
    out = {"raw": ua[:512], "tool": "unknown", "tool_version": None, "language": None,
           "os": None, "exec_env": None, "workload_class": None, "kind": "SDK_OR_CLI"}
    low = ua.lower()
    if not ua:
        out["kind"] = "EMPTY"
        return out
    if ua.endswith(".amazonaws.com") and " " not in ua:
        out.update(tool=ua, kind="AWS_SERVICE")
        return out
    if "console.amazonaws.com" in low or low.startswith("aws internal") or "signin.amazonaws.com" in low:
        out.update(tool="aws-console", kind="CONSOLE")
        return out
    for name, rx in _TOOL_PATTERNS:
        m = rx.search(ua)
        if m:
            out["tool"], out["tool_version"] = name, m.group(1)
            break
    if out["tool"] == "botocore":
        out["tool"] = "boto3/botocore"
    if out["tool"] == "terraform" or "terraform-provider-aws" in low:
        out["tool"] = "terraform"
        out["workload_class"] = "TERRAFORM"
    m = _LANG_RE.search(ua)
    if m:
        out["language"] = (m.group(1) or m.group(3) or "").lower() or None
    m = _OS_RE.search(ua)
    if m:
        out["os"] = (m.group(1) or m.group(2) or "").lower() or None
    m = _EXEC_ENV_RE.search(ua)
    if m:
        out["exec_env"] = m.group(1)
        out["workload_class"] = exec_env_to_class(m.group(1)) or out["workload_class"]
    return out
