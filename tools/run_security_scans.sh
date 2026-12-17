#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
# Run the code, dependency and infrastructure scanners that a security review of Access Key Migration Assistant on AWS asks for, write the
# results to security-reports/, and build a zip of the shipped files for upload to a code-scanning service.
#
# Usage (from anywhere; needs python3.12 or python3, node and npm, and internet access for pip and npm):
#     bash tools/run_security_scans.sh
#
# What it runs:
#   1. Release check     tools/make_release.py --check-only (account IDs, key IDs, private keys, emails, links)
#   2. Bandit            Python static analysis of src/, tools/ and demo/
#   3. pip-audit         known vulnerabilities in the Python dependencies (requirements-dev.txt)
#   4. npm audit         known vulnerabilities in infra/ and web/ (from the lock files)
#   5. Checkov           the customer CloudFormation templates, and the CDK templates if they synthesize
#   6. ShellCheck        shell scripts in tools/ (skipped with a note if shellcheck is not installed)
#   7. Review zip        security-reports/review-upload-access-key-migration-assistant-<version>.zip: the files a release would ship,
#                        without .git, build output or local state
#
# Nothing here changes AWS resources. The scanners are installed in a throwaway virtual environment under $TMPDIR.
# It is a new private folder each run (mktemp -d, mode 700), removed on exit, so nothing another user could have
# placed in a shared temp folder is ever run.
# security-reports/ is git-ignored. Copy the summary table from security-reports/SUMMARY.md into
# docs/SECURITY_SCANS.md once the findings are triaged.
set -uo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT" || exit 1
OUT="$ROOT/security-reports"
VERSION=$(tr -d '[:space:]' < VERSION)
PY=python3.12
command -v "$PY" >/dev/null 2>&1 || PY=python3
SCRATCH=$(mktemp -d "${TMPDIR:-/tmp}/access-key-migration-scan.XXXXXX") || { echo "Could not create a temporary folder"; exit 1; }
chmod 700 "$SCRATCH"
trap 'rm -rf "$SCRATCH"' EXIT
VENV="$SCRATCH/venv"
SYNTH="$SCRATCH/cdk-out"

rm -rf "$OUT" && mkdir -p "$OUT"
printf '| Scanner | Version | Result |\n|---|---|---|\n' > "$OUT/summary-rows.md"
row() { printf '| %s | %s | %s |\n' "$1" "$2" "$3" >> "$OUT/summary-rows.md"; echo "   -> $1: $3"; }

echo "== Scanner environment ($PY, $VENV)"
"$PY" -m venv "$VENV" || { echo "Could not create a virtual environment with $PY"; exit 1; }
"$VENV/bin/python" -m pip install --quiet --upgrade pip
"$VENV/bin/python" -m pip install --quiet --upgrade bandit pip-audit checkov || {
  echo "Could not install the scanners (needs internet access to PyPI)"; exit 1; }
VPY="$VENV/bin/python"

echo "== 1. Release check"
if "$PY" tools/make_release.py --source "$ROOT" --check-only > "$OUT/release-check.txt" 2>&1; then
  row "Release check (make_release.py)" "$VERSION" "No findings"
else
  row "Release check (make_release.py)" "$VERSION" "Findings: see release-check.txt"
fi

echo "== 2. Bandit"
"$VENV/bin/bandit" -r src tools demo -q -f json -o "$OUT/bandit.json" >/dev/null 2>&1
"$VENV/bin/bandit" -r src tools demo -q -f txt -o "$OUT/bandit.txt" >/dev/null 2>&1
BANDIT_V=$("$VENV/bin/bandit" --version 2>/dev/null | head -1 | awk '{print $2}')
BANDIT_R=$("$VPY" - "$OUT/bandit.json" <<'EOF'
import json, sys, collections
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print(f"Did not run ({e.__class__.__name__})"); sys.exit()
c = collections.Counter(r["issue_severity"] for r in d.get("results", []))
print(f"High {c['HIGH']}, Medium {c['MEDIUM']}, Low {c['LOW']}")
EOF
)
row "Bandit (Python)" "${BANDIT_V:-?}" "$BANDIT_R"

echo "== 3. pip-audit"
"$VENV/bin/pip-audit" -r requirements-dev.txt -f json -o "$OUT/pip-audit.json" >/dev/null 2>&1
PIPA_V=$("$VENV/bin/pip-audit" --version 2>/dev/null | awk '{print $2}')
PIPA_R=$("$VPY" - "$OUT/pip-audit.json" <<'EOF'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print(f"Did not run ({e.__class__.__name__})"); sys.exit()
deps = d.get("dependencies", d if isinstance(d, list) else [])
vulns = [(x.get("name"), v.get("id")) for x in deps for v in x.get("vulns", [])]
print("No known vulnerabilities" if not vulns else f"{len(vulns)} known: " + ", ".join(f"{n} {i}" for n, i in vulns[:6]))
EOF
)
row "pip-audit (Python dependencies)" "${PIPA_V:-?}" "$PIPA_R"

echo "== 4. npm audit"
NPM_V=$(npm --version 2>/dev/null || echo "not installed")
for dir in infra web; do
  if [ -f "$dir/package-lock.json" ] && command -v npm >/dev/null 2>&1; then
    (cd "$dir" && npm audit --json > "$OUT/npm-audit-$dir.json" 2>/dev/null)
    R=$("$VPY" - "$OUT/npm-audit-$dir.json" <<'EOF'
import json, sys
try:
    m = json.load(open(sys.argv[1])).get("metadata", {}).get("vulnerabilities", {})
except Exception as e:
    print(f"Did not run ({e.__class__.__name__})"); sys.exit()
print(", ".join(f"{k.capitalize()} {m.get(k, 0)}" for k in ("critical", "high", "moderate", "low")))
EOF
)
    row "npm audit ($dir/)" "$NPM_V" "$R"
  else
    row "npm audit ($dir/)" "$NPM_V" "Skipped: no lock file or npm"
  fi
done

echo "== 5. Checkov"
CHK_V=$("$VENV/bin/checkov" --version 2>/dev/null | tail -1)
checkov_count() {
  "$VPY" - "$1" <<'EOF'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print(f"Did not run ({e.__class__.__name__})"); sys.exit()
reports = d if isinstance(d, list) else [d]
failed = sum(r.get("summary", {}).get("failed", 0) for r in reports if isinstance(r, dict))
passed = sum(r.get("summary", {}).get("passed", 0) for r in reports if isinstance(r, dict))
print(f"{failed} failed, {passed} passed checks")
EOF
}
"$VENV/bin/checkov" -d customer-templates --framework cloudformation --quiet --compact -o json \
  > "$OUT/checkov-customer-templates.json" 2>/dev/null
row "Checkov (customer-templates/)" "${CHK_V:-?}" "$(checkov_count "$OUT/checkov-customer-templates.json")"
if [ -d infra/node_modules ] && (cd infra && npx --no-install cdk synth --quiet -o "$SYNTH" \
     -c bucket=example-trail-bucket -c "externalId=$(openssl rand -hex 24)" -c regions=us-east-1 \
     -c extraCallbackUrls= > "$OUT/cdk-synth.log" 2>&1); then
  "$VENV/bin/checkov" -d "$SYNTH" --framework cloudformation --quiet --compact -o json \
    > "$OUT/checkov-cdk.json" 2>/dev/null
  row "Checkov (CDK templates, synthesized)" "${CHK_V:-?}" "$(checkov_count "$OUT/checkov-cdk.json")"
else
  row "Checkov (CDK templates, synthesized)" "${CHK_V:-?}" "Skipped: run make install first (see cdk-synth.log)"
fi

echo "== 6. ShellCheck"
if command -v shellcheck >/dev/null 2>&1; then
  SC_V=$(shellcheck --version | awk '/^version:/ {print $2}')
  if shellcheck tools/*.sh > "$OUT/shellcheck.txt" 2>&1; then
    row "ShellCheck (tools/*.sh)" "$SC_V" "No findings"
  else
    row "ShellCheck (tools/*.sh)" "$SC_V" "$(grep -c '^In ' "$OUT/shellcheck.txt") finding(s): see shellcheck.txt"
  fi
else
  row "ShellCheck (tools/*.sh)" "not installed" "Skipped: install with 'brew install shellcheck' or 'apt install shellcheck'"
fi

echo "== 7. Review zip"
ZIP="$OUT/review-upload-access-key-migration-assistant-$VERSION.zip"
"$PY" - "$ROOT" "$ZIP" <<'EOF'
import importlib.util, os, sys, zipfile
root, out = sys.argv[1], sys.argv[2]
spec = importlib.util.spec_from_file_location("make_release", os.path.join(root, "tools", "make_release.py"))
mr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mr)
# Same left-out files as the release archive (make_release.py), so the scanned zip matches what ships.
exclude = mr.load_exclude(root)
files = [f for f in mr.list_files(root) if mr.shipped(f, exclude) and not f.startswith("security-reports/")]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for f in files:
        z.write(os.path.join(root, f), f"access-key-migration-assistant-{open(os.path.join(root, 'VERSION')).read().strip()}/{f}")
print(f"   {len(files)} files -> {out}")
EOF

{
  echo "# Security scan summary"
  echo
  echo "Access Key Migration Assistant on AWS $VERSION, $(date -u '+%Y-%m-%d %H:%M UTC'), $(uname -s)."
  if git -C "$ROOT" rev-parse --short HEAD >/dev/null 2>&1; then
    echo "Commit $(git -C "$ROOT" rev-parse --short HEAD)$(git -C "$ROOT" diff --quiet 2>/dev/null || echo ' (with uncommitted changes)')."
  fi
  echo
  cat "$OUT/summary-rows.md"
  echo
  echo "Detailed reports are in this folder. Triage every high and critical finding before you copy this table into"
  echo "docs/SECURITY_SCANS.md."
} > "$OUT/SUMMARY.md"
rm -f "$OUT/summary-rows.md"

echo
cat "$OUT/SUMMARY.md"
