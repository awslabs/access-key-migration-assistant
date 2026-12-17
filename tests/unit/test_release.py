# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Release archive: tools/make_release.py leaves out listed files and build output, and refuses real identifiers."""
import importlib.util
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("make_release", ROOT / "tools" / "make_release.py")
mr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mr)


def test_listed_files_and_build_output_are_not_shipped(tmp_path):
    (tmp_path / mr.MAINTAINER_LIST).write_text("# used only to develop the assistant\ndocs/NOTES.md\n\ndemo/live.py  # creates users\n")
    exclude = mr.load_exclude(str(tmp_path))
    assert exclude == (mr.MAINTAINER_LIST, "docs/NOTES.md", "demo/live.py")
    for rel in exclude:
        assert not mr.shipped(rel, exclude), rel
    assert mr.load_exclude(str(tmp_path / "missing")) == (mr.MAINTAINER_LIST,)
    assert not mr.shipped(mr.MAINTAINER_LIST, exclude)
    for rel in ("web/node_modules/x/index.js", "infra/cdk.out/manifest.json", "src/api/__pycache__/h.pyc",
                "access-key-migration-assistant-0.2.0.zip", "demo/.demo-state.json", "release/access-key-migration-assistant-0.2.0.zip",
                "security-reports/bandit.json"):
        assert not mr.shipped(rel, exclude), rel
    for rel in ("README.md", "SECURITY.md", "demo/generate_fixtures.py", "tools/clear_stopped_run.py",
                "web/.env.demo", "customer-templates/discovery-role.yaml"):
        assert mr.shipped(rel, exclude), rel


def test_the_internal_build_file_at_the_top_is_not_shipped():
    # Left out by path, not listed in .maintainer-files: a listed name may not appear in shipped files, and
    # "Config" is an ordinary word in the code (botocore.config.Config).
    none = (mr.MAINTAINER_LIST,)
    assert not mr.shipped("Config", none)
    assert mr.shipped("src/akm_common/Config", none) and mr.shipped("docs/Config.md", none)


def test_a_git_worktree_pointer_file_is_not_shipped(tmp_path):
    # In a git worktree ".git" is a file holding a local path ("gitdir: /Users/..."), not a folder.
    (tmp_path / "README.md").write_text("readme\n")
    (tmp_path / ".git").write_text("gitdir: /home/someone/repo/.git/worktrees/x\n")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / ".git").write_text("gitdir: elsewhere\n")
    exclude = mr.load_exclude(str(tmp_path))
    ship = [f for f in mr.list_files(str(tmp_path)) if mr.shipped(f, exclude)]
    assert ship == ["README.md"], ship
    assert not mr.shipped(".git", exclude) and not mr.shipped("src/.git", exclude)
    assert mr.shipped("docs/git.md", exclude) and mr.shipped(".github/workflows/x.yml", exclude)


def test_the_left_out_list_must_always_be_passed():
    # Security review: with a default, a caller that forgot load_exclude() shipped the listed files.
    import inspect
    import pytest
    assert inspect.signature(mr.shipped).parameters["exclude"].default is inspect.Parameter.empty
    with pytest.raises(TypeError):
        mr.shipped("README.md")  # pylint: disable=no-value-for-parameter


def test_real_looking_identifiers_are_findings_and_documented_examples_are_not():
    ok = ("arn:aws:iam::111122223333:role/x 444455556666 AKIAIOSFODNN7EXAMPLE alice@example.com "
          "cutoff 107374182400")
    assert mr.scan_text("tests/unit/t.py", ok) == []
    assert mr.scan_text("tests/unit/t.py", "AKIA4KSDEMOPAYMNT001") == []
    # Built from pieces so this file does not itself contain what it tests for.
    bad = ("account " + "2109876" + "54321\nkey " + "AKIA" + "ZZZZQQQQ7777WWWW\nmail someone" + "@" + "corp-mail.test\n"
           + "-----BEGIN RSA " + "PRIVATE KEY-----")
    kinds = sorted(k for _, _, k, _ in mr.scan_text("src/x.py", bad))
    assert kinds == ["access-key-id", "account-id", "email", "private-key"]
    # The standard Code of Conduct address is allowed; any other address at that domain is still a finding.
    assert mr.scan_text("CODE_OF_CONDUCT.md", "contact opensource-codeofconduct" + "@" + "amazon.com") == []
    assert [k for _, _, k, _ in mr.scan_text("README.md", "mail someone" + "@" + "amazon.com")] == ["email"]
    assert [k for _, _, k, _ in mr.scan_text("README.md", "x-opensource-codeofconduct" + "@" + "amazon.com")] == ["email"]
    # demo-looking key IDs are allowed only in test and demo data
    assert [k for _, _, k, _ in mr.scan_text("src/x.py", "AKIA4KSDEMOPAYMNT001")] == ["access-key-id"]
    assert [k for _, _, k, _ in mr.scan_text("README.md", "see internal-wiki", [re.compile("internal-wiki")])] == \
        ["extra-pattern"]


def test_links_to_files_that_are_not_shipped_are_findings():
    shipped = {"README.md", "docs/SAFETY.md", "SECURITY.md"}
    text = "[a](docs/SAFETY.md#stopping-a-run) [b](docs/NOTES.md) [c](https://aws.amazon.com/) [d](SECURITY.md)"
    assert [v for _, _, _, v in mr.broken_links("README.md", text, shipped)] == ["docs/NOTES.md"]
    assert mr.broken_links("docs/SAFETY.md", "[r](../README.md)", shipped) == []


def test_a_shipped_file_naming_a_left_out_file_is_a_finding():
    name_re = mr.excluded_name_re((mr.MAINTAINER_LIST, "docs/NOTES.md", "demo/live.py"))
    text = "see docs/NOTES.md and `live.py`; not NOTES.mdx; " + mr.MAINTAINER_LIST + " itself may be named"
    assert [v for _, _, _, v in mr.excluded_mentions("docs/CHANGELOG.md", text, name_re)] == ["NOTES.md", "live.py"]
    assert mr.excluded_name_re((mr.MAINTAINER_LIST,)) is None
    assert mr.excluded_mentions("README.md", text, None) == []


def test_this_repository_passes_the_release_checks():
    ship, findings, notes = mr.check(str(ROOT))
    assert findings == [], findings[:10]
    assert "README.md" in ship and "SECURITY.md" in ship and "VERSION" in ship
    assert not any(f in ship for f in mr.load_exclude(str(ROOT)))
    version = (ROOT / "VERSION").read_text().strip()
    assert re.fullmatch(r"\d+\.\d+\.\d+", version)
    assert version in (ROOT / "README.md").read_text()


def test_licence_files_and_headers_are_required():
    """0.2.0: Apache-2.0 (IP review). LICENSE and NOTICE must ship, and every source file needs the header."""
    assert "LICENSE" in mr.REQUIRED and "NOTICE" in mr.REQUIRED
    assert "Version 2.0, January 2004" in (ROOT / "LICENSE").read_text()
    assert (ROOT / "NOTICE").read_text().splitlines()[1] == "Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved."
    assert not (ROOT / "LICENSE-PENDING.md").exists()
    for rel, text in (("src/x.py", "# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.\n"
                                   "# SPDX-License-Identifier: Apache-2.0\n"),
                      ("web/a.css", "/* Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved. */\n"
                                    "/* SPDX-License-Identifier: Apache-2.0 */\n"),
                      ("web/i.html", "<!doctype html>\n<!-- Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved. -->\n"
                                     "<!-- SPDX-License-Identifier: Apache-2.0 -->\n")):
        assert mr.needs_header(rel) and mr.HEADER_RE.search(text), rel
    assert not mr.HEADER_RE.search("# just a comment\nimport os\n")
    assert not mr.needs_header("README.md") and not mr.needs_header("infra/cdk.json")


def test_pull_requests_carry_the_licensing_statement():
    pr = (ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md").read_text()
    assert ("By submitting this pull request, I confirm that you can use, modify, copy, and redistribute this "
            "contribution, under the terms of your choice.") in pr
    wf = (ROOT / ".github" / "workflows" / "dependency-review.yml").read_text()
    assert "actions/dependency-review-action@" in wf and \
        "config-file: 'amazon-ospo/dependency-review-config/default/dependency-review-config.yml@main'" in wf
    contributing = (ROOT / "CONTRIBUTING.md").read_text()
    assert "Portions Copyright <year>" in contributing and "pre-release" not in contributing
