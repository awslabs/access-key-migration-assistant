#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Build the customer release archive of Access Key Migration Assistant on AWS from a clean copy of the committed tree.

    make release
or, by hand:
    mkdir -p /tmp/ks-src && git archive --format=tar HEAD | tar -x -C /tmp/ks-src
    python3 tools/make_release.py --source /tmp/ks-src --out release --commit "$(git rev-parse --short HEAD)"

What it does:
  1. Copies every file except build output and the files listed in .maintainer-files, if the tree has one: files
     used only to develop and test the assistant. The list itself is not shipped either.
  2. Fails if a shipped file contains something that looks like a real identifier or secret: a 12-digit account ID
     outside the documented examples, an access key ID outside the test and demo data, a private key, an email
     address outside example domains, an environment file, or a match for any --extra-pattern.
  3. Fails if a shipped Markdown file links to a file that is not shipped, if a shipped file names a left-out file
     (a reader would look for it), if a source file has no licence header, or if a required file is missing.
  4. Writes access-key-migration-assistant-<version>.zip (one top folder, sorted entries, fixed timestamps, so the same tree gives the
     same archive) with RELEASE-MANIFEST.txt listing the SHA-256 of every file.

A public repository starts from the archive's contents as its first commit.
"""
import argparse
import hashlib
import io
import os
import re
import sys
import zipfile

# Files used only to develop and test the assistant are listed one per line ("#" starts a comment) in this file
# at the top of the tree. They are never shipped, and neither is the list. A tree without it ships everything else.
MAINTAINER_LIST = ".maintainer-files"
# Never shipped, wherever they appear (a git archive has none of them; a working tree might).
EXCLUDE_DIRS = {".git", "node_modules", "cdk.out", "cdk.out.tsc", "dist", "__pycache__", ".pytest_cache", ".venv",
                "release", "security-reports"}
# ".git" as a file too: in a git worktree it is a pointer file that holds a local path. As a folder it is already
# left out by EXCLUDE_DIRS.
EXCLUDE_NAMES = {".DS_Store", ".demo-state.json", ".git"}
# Never shipped, but only at the top of the tree: the package file of the internal build system, which the
# internal repository has and the project does not use. A file with the same name elsewhere is shipped as usual.
EXCLUDE_TOP_LEVEL = {"Config"}
EXCLUDE_SUFFIXES = (".zip", ".pyc", ".log", ".pem", ".tgz")
REQUIRED = ("README.md", "SECURITY.md", "VERSION", "LICENSE", "NOTICE", "docs/SAFETY.md", "docs/CHANGELOG.md",
            "customer-templates/discovery-role.yaml", "customer-templates/remediation-role.yaml")
# 0.2.0: Apache-2.0. Every source file starts with this header (see CONTRIBUTING.md).
HEADER_RE = re.compile(r"Copyright Amazon\.com, Inc\. or its affiliates\. All Rights Reserved\.\s*"
                       r"(?:\*/|-->)?\s*\n\s*(?:#|//|/\*|<!--) SPDX-License-Identifier: Apache-2\.0")
HEADER_SUFFIXES = (".py", ".sh", ".yaml", ".yml", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".css", ".html")
HEADER_NAMES = ("Makefile",)

# Documented example values (AWS documentation style) and constants that are not account IDs.
ALLOWED_NUMBERS = {"111122223333", "444455556666", "999988887777", "123456789012", "000000000000",
                   "107374182400"}
FAKE_KEY_RE = re.compile(r"EXAMPLE|DEMO|0{6}|X{6}|A{6}|OLD0|NEW0|GONE")
KEY_DATA_DIRS = ("tests/", "demo/", "web/src/demo/")
# Example domains, plus the one published address in the standard Amazon Open Source Code of Conduct text.
ALLOWED_EMAIL_RE = re.compile(r"@(?:example\.(?:com|org|net)|noreply\.)|^opensource-codeofconduct@amazon\.com$",
                              re.I)
ALLOWED_ENV_FILES = {"web/.env.demo"}

ACCOUNT_RE = re.compile(r"(?<![\w.])\d{12}(?!\w)")  # not inside a longer word, such as a hex digest
KEY_ID_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
MD_LINK_RE = re.compile(r"\]\(([^)#\s]+)(?:#[^)]*)?\)")


def load_exclude(source):
    """The left-out files of `source` (paths relative to it), the list itself first."""
    names = [MAINTAINER_LIST]
    path = os.path.join(source, MAINTAINER_LIST)
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            line = line.split("#", 1)[0].strip()
            if line:
                names.append(line)
    return tuple(names)


def excluded_name_re(exclude):
    """Matches the file name of any left-out file except the list itself; None if there is none."""
    names = sorted({os.path.basename(p) for p in exclude if p != MAINTAINER_LIST})
    if not names:
        return None
    return re.compile(r"(?<![\w.-])(" + "|".join(re.escape(n) for n in names) + r")(?![\w.-])")


def shipped(rel, exclude):
    """Whether `rel` goes into the release. `exclude` is load_exclude(<source>) and has no default, so a caller
    cannot leave out the listed maintainer-only files by forgetting to pass them."""
    parts = rel.split("/")
    if rel in exclude or rel in EXCLUDE_TOP_LEVEL or any(p in EXCLUDE_DIRS for p in parts[:-1]):
        return False
    name = parts[-1]
    return name not in EXCLUDE_NAMES and not name.endswith(EXCLUDE_SUFFIXES)


def needs_header(rel):
    name = rel.rsplit("/", 1)[-1]
    return name.endswith(HEADER_SUFFIXES) or name in HEADER_NAMES


def list_files(source):
    out = []
    for dp, dn, fn in os.walk(source):
        dn[:] = sorted(d for d in dn if d not in EXCLUDE_DIRS)
        for f in sorted(fn):
            out.append(os.path.relpath(os.path.join(dp, f), source).replace(os.sep, "/"))
    return sorted(out)


def _line(text, pos):
    return text.count("\n", 0, pos) + 1


def scan_text(rel, text, extra=()):
    """Findings for one shipped text file: [(rel, line, kind, value)]."""
    found = []
    for m in ACCOUNT_RE.finditer(text):
        if m.group(0) not in ALLOWED_NUMBERS:
            found.append((rel, _line(text, m.start()), "account-id", m.group(0)))
    for m in KEY_ID_RE.finditer(text):
        v = m.group(0)
        if not (rel.startswith(KEY_DATA_DIRS) and FAKE_KEY_RE.search(v)):
            found.append((rel, _line(text, m.start()), "access-key-id", v))
    for m in PRIVATE_KEY_RE.finditer(text):
        found.append((rel, _line(text, m.start()), "private-key", m.group(0)))
    for m in EMAIL_RE.finditer(text):
        if not ALLOWED_EMAIL_RE.search(m.group(0)):
            found.append((rel, _line(text, m.start()), "email", m.group(0)))
    for rx in extra:
        for m in rx.finditer(text):
            found.append((rel, _line(text, m.start()), "extra-pattern", m.group(0)))
    return found


def excluded_mentions(rel, text, name_re):
    """A shipped file that names a left-out file: the reader would look for a file they do not have."""
    if name_re is None:
        return []
    return [(rel, _line(text, m.start()), "names-left-out-file", m.group(1)) for m in name_re.finditer(text)]


def broken_links(rel, text, shipped_set):
    """Relative Markdown links from a shipped file to a file that is not shipped."""
    out = []
    base = os.path.dirname(rel)
    for m in MD_LINK_RE.finditer(text):
        target = m.group(1)
        if re.match(r"^[a-z]+:", target):  # http:, https:, mailto:
            continue
        path = os.path.normpath(os.path.join(base, target)).replace(os.sep, "/")
        if path not in shipped_set and not any(s.startswith(path.rstrip("/") + "/") for s in shipped_set):
            out.append((rel, _line(text, m.start()), "broken-link", target))
    return out


def check(source, extra=()):
    """Return (shipped files, findings, notes)."""
    files = list_files(source)
    exclude = load_exclude(source)
    name_re = excluded_name_re(exclude)
    ship = [f for f in files if shipped(f, exclude)]
    ship_set = set(ship)
    findings, notes = [], []
    for rel in exclude[1:]:
        if rel not in files:
            notes.append(f"not in source (nothing to leave out): {rel}")
    for rel in REQUIRED:
        if rel not in ship_set:
            findings.append((rel, 0, "missing-required-file", rel))
    if "LICENSE" in ship_set and "Version 2.0, January 2004" not in open(os.path.join(source, "LICENSE")).read(600):
        findings.append(("LICENSE", 1, "licence-text", "not the Apache License, Version 2.0"))
    for rel in ship:
        name = rel.rsplit("/", 1)[-1]
        if rel == "RELEASE-MANIFEST.txt":  # SHA-256 digests only (present when checking an unpacked release)
            continue
        if (name == ".env" or name.startswith(".env.")) and rel not in ALLOWED_ENV_FILES:
            findings.append((rel, 0, "env-file", rel))
        raw = open(os.path.join(source, rel), "rb").read()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            findings.append((rel, 0, "binary-file", "not checked; remove it or review it by hand"))
            continue
        findings += scan_text(rel, text, extra)
        if needs_header(rel) and not HEADER_RE.search("\n".join(text.split("\n")[:6])):
            findings.append((rel, 1, "missing-licence-header", "see CONTRIBUTING.md, Licensing"))
        findings += excluded_mentions(rel, text, name_re)
        if rel.endswith(".md"):
            findings += broken_links(rel, text, ship_set)
    return ship, findings, notes


def build(source, out_dir, version, commit, ship):
    top = f"access-key-migration-assistant-{version}"
    manifest = io.StringIO()
    manifest.write(f"Access Key Migration Assistant on AWS {version}\nsource commit: {commit or 'unknown'}\nfiles: {len(ship)}\n\n")
    for rel in ship:
        digest = hashlib.sha256(open(os.path.join(source, rel), "rb").read()).hexdigest()
        manifest.write(f"{digest}  {rel}\n")
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"{top}.zip")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for rel in ship + ["RELEASE-MANIFEST.txt"]:
            info = zipfile.ZipInfo(f"{top}/{rel}", date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            data = manifest.getvalue().encode() if rel == "RELEASE-MANIFEST.txt" else \
                open(os.path.join(source, rel), "rb").read()
            z.writestr(info, data)
    return path, hashlib.sha256(open(path, "rb").read()).hexdigest()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--source", required=True, help="a clean copy of the committed tree (git archive)")
    ap.add_argument("--out", default="release", help="output folder")
    ap.add_argument("--commit", default="", help="source commit, recorded in the manifest")
    ap.add_argument("--extra-pattern", action="append", default=[],
                    help="regular expression that must not appear in any shipped file (repeatable)")
    ap.add_argument("--check-only", action="store_true", help="run the checks, build nothing")
    a = ap.parse_args(argv)
    version = open(os.path.join(a.source, "VERSION")).read().strip()
    extra = [re.compile(p) for p in a.extra_pattern]
    ship, findings, notes = check(a.source, extra)
    for n in notes:
        print(f"note: {n}")
    if findings:
        print(f"{len(findings)} finding(s); nothing was built:")
        for rel, line, kind, value in findings:
            print(f"  {rel}:{line}  {kind}  {value[:80]}")
        return 1
    print(f"checks passed: {len(ship)} files to ship, {len(load_exclude(a.source)) - 1} listed files left out")
    if a.check_only:
        return 0
    path, digest = build(a.source, a.out, version, a.commit, ship)
    print(f"built {path}\nsha256 {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
