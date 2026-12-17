# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Fixes from the 0.2.0 security review: the health-check invoke permission is limited to the deployment's accounts
and Regions, the invoke goes to the function's own Region, and the review zip leaves out the same files as the
release archive. The stack is read as text, so these tests run without Node.js."""
import importlib.util
import io
import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path

from fixtures import ACCOUNT
from remediation import aws_ops

ROOT = Path(__file__).resolve().parents[2]
STACK = (ROOT / "infra" / "lib" / "remediation-stack.ts").read_text()
SCANS = (ROOT / "tools" / "run_security_scans.sh").read_text()


# ---------------------------------------------------------------- health-check invoke permission
def test_the_health_check_invoke_is_limited_to_the_deployments_accounts_and_regions():
    m = re.search(r"actions: \['lambda:InvokeFunction'\],(.*?)\}\)\);", STACK, re.S)
    assert m, "no lambda:InvokeFunction statement in remediation-stack.ts"
    statement = m.group(1)
    assert "healthAccounts.map((a) => `arn:${this.partition}:lambda:*:${a}:function:${cfg.prefix}-health-*`)" in statement
    assert "'aws:RequestedRegion': cfg.regions" in statement
    assert "lambda:*:*:function" not in STACK, "an account wildcard is back"


def test_the_health_check_accounts_follow_the_scan_scope():
    helper = re.search(r"export function healthCheckAccounts\(.*?\n\}", STACK, re.S)
    assert helper, "healthCheckAccounts is missing"
    body = helper.group(0)
    assert "cfg.targetAccounts.length ? cfg.targetAccounts : [homeAccount]" in body
    assert "!cfg.excludeAccounts.includes(a)" in body
    assert "const healthAccounts = healthCheckAccounts(cfg, this.account);" in STACK
    assert "if (healthAccounts.length)" in STACK


def test_the_health_check_is_invoked_in_the_functions_own_region(monkeypatch):
    calls = []

    class _Lambda:
        def invoke(self, FunctionName, Payload):
            calls.append(("invoke", FunctionName))
            return {"Payload": io.BytesIO(b'{"healthy": true}')}

    def fake_client(service, region=None):
        calls.append((service, region))
        return _Lambda()

    monkeypatch.setattr(aws_ops, "local_client", fake_client)
    arn = f"arn:aws:lambda:eu-west-1:{ACCOUNT}:function:access-key-migration-health-demo-ecs"
    assert aws_ops.invoke_health_lambda(arn, {"plan_id": "p"}) == {"healthy": True}
    assert calls == [("lambda", "eu-west-1"), ("invoke", arn)]
    assert aws_ops.invoke_health_lambda(None, {}) is None


# ---------------------------------------------------------------- review zip matches the release archive
def _review_zip_script():
    part = SCANS.split('echo "== 7. Review zip"', 1)[1]
    return part.split("<<'EOF'\n", 1)[1].split("\nEOF\n", 1)[0]


def test_the_review_zip_passes_the_left_out_list():
    script = _review_zip_script()
    assert "exclude = mr.load_exclude(root)" in script
    assert "mr.shipped(f, exclude)" in script


def test_the_review_zip_leaves_out_the_same_files_as_the_release(tmp_path):
    root = tmp_path / "repo"
    (root / "tools").mkdir(parents=True)
    (root / "tools" / "make_release.py").write_text((ROOT / "tools" / "make_release.py").read_text())
    (root / "VERSION").write_text("9.9.9\n")
    (root / "README.md").write_text("readme\n")
    (root / "docs").mkdir()
    (root / "docs" / "SHIPPED.md").write_text("shipped\n")
    (root / "docs" / "MAINTAINER_ONLY.md").write_text("left out\n")
    spec = importlib.util.spec_from_file_location("make_release", root / "tools" / "make_release.py")
    mr = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mr)
    (root / mr.MAINTAINER_LIST).write_text("docs/MAINTAINER_ONLY.md\n")
    out = tmp_path / "review.zip"
    subprocess.run([sys.executable, "-", str(root), str(out)], input=_review_zip_script(), text=True, check=True,
                   capture_output=True)  # nosec B603
    names = {n.split("/", 1)[1] for n in zipfile.ZipFile(out).namelist()}
    release = {f for f in mr.list_files(str(root)) if mr.shipped(f, mr.load_exclude(str(root)))}
    assert "docs/MAINTAINER_ONLY.md" not in names and mr.MAINTAINER_LIST not in names
    assert names == release, json.dumps(sorted(names ^ release))
