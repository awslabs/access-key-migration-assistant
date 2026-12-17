# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
from explainer.grounding import validate, deterministic_answer, evidence_numbers
from akm_common.redact import Pseudonymizer

EVIDENCE = {"usage": {"windows": {"30": {"event_count": 1450, "active_days": 22, "last_seen": "2026-11-16T09:00:00Z"}}},
            "correlation": {"primary": {"signals": [{"detail": "exec-env/AWS_ECS_FARGATE"}]}},
            "recommendation": {"label_text": "Active dependency observed", "reasons": ["r"], "caveats": [], "recommended_path": "ROLE_MIGRATION",
                               "evidence_completeness": 85, "next_steps": ["Generate plan"]},
            "coverage": {"gaps": []}}


def test_grounded_answer_passes():
    a = {"answer": "The key signed 1,450 events on 22 days in the last 30 days.",
         "observed": [{"statement": "1,450 events in 30 days", "evidence_refs": ["usage.windows.30.event_count"]}],
         "inferred": [{"statement": "Likely an ECS Fargate task", "confidence": "MEDIUM", "evidence_refs": ["correlation.primary.signals.0.detail"]}],
         "unknowns": ["Owner not confirmed"]}
    assert validate(a, EVIDENCE) == []


def test_invented_numbers_bad_paths_and_banned_phrases_fail():
    a = {"answer": "It is safe to delete; it made 9,999 calls.",
         "observed": [{"statement": "x", "evidence_refs": ["usage.windows.7.event_count"]}],
         "inferred": [{"statement": "y", "confidence": "LOW", "evidence_refs": []}], "unknowns": []}
    problems = " ".join(validate(a, EVIDENCE))
    assert "safe to delete" in problems and "9,999" in problems and "usage.windows.7.event_count" in problems
    assert "without evidence reference" in problems


def test_small_counts_allowed_and_numbers_from_strings():
    assert 2026 in evidence_numbers(EVIDENCE)
    a = {"answer": "Seen in 2 Regions.", "observed": [], "inferred": [], "unknowns": []}
    assert validate(a, EVIDENCE) == []


def test_deterministic_fallback_has_no_banned_language():
    d = deterministic_answer(EVIDENCE)
    assert "Active dependency observed" in d["answer"]
    assert validate(d, EVIDENCE) == []


def test_pseudonymizer_round_trip():
    ps = Pseudonymizer()
    masked = ps.mask({"k": "AKIA4KSDEMOPAYMNT001 from 10.0.1.15 in 111122223333",
                      "s": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"})
    assert "AKIA" not in masked["k"] and "10.0.1.15" not in masked["k"] and "111122223333" not in masked["k"]
    assert masked["s"] == "[REDACTED]"
    assert ps.unmask_text(masked["k"]) == "AKIA4KSDEMOPAYMNT001 from 10.0.1.15 in 111122223333"


def test_deterministic_answer_lists_inferences():
    ev = {**EVIDENCE, "correlation": {"primary": {"workload_class": "EXTERNAL", "confidence": "HIGH",
                                                  "signals": [{"detail": "Public IP 203.0.113.36 not owned by this account (aws-cli)"}]},
                                      "owner": {"value": None}, "multiple_consumers_suspected": True}}
    d = deterministic_answer(ev)
    texts = [i["statement"] for i in d["inferred"]]
    assert any(t.startswith("The key is most likely used by an EXTERNAL workload") for t in texts)
    assert any("More than one consumer" in t for t in texts) and any("ROLE_MIGRATION" in t for t in texts)
    assert all(i["evidence_refs"] and i["confidence"] for i in d["inferred"])
    assert validate(d, ev) == []


def test_key_gap_is_not_repeated_in_unknowns():
    # A key-level gap always comes with a caveat that explains it; the summary lists it once.
    caveat = "IAM last-used is later than the newest matching CloudTrail event."
    rec = {**EVIDENCE["recommendation"], "caveats": [caveat, caveat],
           "key_gaps": [{"code": "LAST_USED_NOT_IN_CLOUDTRAIL", "severity": "HIGH",
                         "message": "IAM recorded use of this key that the queried CloudTrail logs do not contain."}]}
    d = deterministic_answer({**EVIDENCE, "recommendation": rec})
    assert d["unknowns"] == [caveat, "Owner is unknown."]


def test_summary_without_a_score_does_not_print_none():
    # The plan narrative's packet has no evidence completeness score.
    d = deterministic_answer({"recommendation": {"label_text": "Migration plan", "recommended_path": "LAMBDA_EXECUTION_ROLE"}})
    assert "None" not in d["answer"] and "completeness" not in d["answer"]
