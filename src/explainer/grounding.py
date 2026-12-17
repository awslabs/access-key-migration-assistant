# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Code-level grounding checks on model output. If these fail, the answer is not shown."""
import json
import re

from akm_common.labels import BANNED_PHRASES

_NUM_RE = re.compile(r"(?<![A-Za-z_#])(\d{1,3}(?:,\d{3})+|\d+(?:\.\d+)?)(?![A-Za-z_])")
_VERSION_RE = re.compile(r"\d+\.\d+(?:\.\d+)*")
SMALL_INT_ALLOWANCE = 12  # list counts like "2 Regions" are tolerated
# Answers are explanations only (system prompt rules 7, 10, 11). Evidence text can be written by anyone in a scanned
# account, so an answer that carries a link, a command or code is rejected rather than shown.
_URL_RE = re.compile(r"(?i)\b(?:https?|ftp|file|s3)://|\bwww\.[a-z0-9-]+\.|\b[a-z0-9-]+\.(?:com|net|org|io|xyz|ru|cn)/")
# Case-sensitive: prose such as "an AWS Lambda function" or "SSH" must pass; CLI and shell commands are lowercase.
_COMMAND_RE = re.compile(
    r"(?:^|[\s`'\"(])(?:aws\s+[a-z0-9-]+\s+[a-z0-9]+-[a-z0-9-]+|aws\s+s3\s+(?:cp|ls|mv|rm|sync|mb|rb)\b|aws\s+[a-z0-9-]+\s+[a-z0-9-]+\s+--[a-z]|"
    r"curl\s+-?\S|wget\s+\S|sudo\s+\S|bash\s+-|sh\s+-c|pwsh\s+-|powershell(?:\.exe)?\s+-|python3?\s+-c|"
    r"chmod\s+[0-7+]|rm\s+-[rf]|eval\s*\(|base64\s+(?:-d|--decode)|nc\s+-[a-z])")
_CODE_RE = re.compile(r"\$\(|&&|\|\s*(?:sh|bash)\b|;\s*(?:rm|curl|wget)\b")


def _norm(n):
    try:
        f = float(str(n).replace(",", ""))
    except ValueError:
        return None
    return int(f) if f.is_integer() else round(f, 4)


def evidence_numbers(obj, acc=None):
    acc = set() if acc is None else acc
    if isinstance(obj, bool):
        return acc
    if isinstance(obj, (int, float)):
        acc.add(_norm(obj))
    elif isinstance(obj, str):
        for m in _NUM_RE.findall(obj):
            acc.add(_norm(m))
        for m in _VERSION_RE.findall(obj):  # "python3.12" allows "3.12"; bare digits are not taken
            acc.add(_norm(m))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            evidence_numbers(k, acc)
            evidence_numbers(v, acc)
    elif isinstance(obj, list):
        for v in obj:
            evidence_numbers(v, acc)
    return acc


_INDEX_RE = re.compile(r"\[(\d+)\]")


def normalize_path(path):
    """`a.b[0].c` and `a.b.0.c` name the same value; models write both. Leading `evidence.` is dropped."""
    p = _INDEX_RE.sub(r".\1", str(path).strip()).strip(".")
    return p[len("evidence."):] if p.startswith("evidence.") else p


def resolve_path(obj, path):
    cur = obj
    for part in normalize_path(path).split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return False, None
    return True, cur


def text_fields(answer):
    texts = [answer.get("answer", ""), answer.get("suggested_next_step", "") or ""]
    for section in ("observed", "inferred"):
        texts += [s.get("statement", "") for s in answer.get(section, []) or []]
    texts += list(answer.get("unknowns", []) or [])
    return [t for t in texts if t]


def _maybe_json(v):
    if isinstance(v, str) and v.strip()[:1] in ("{", "["):
        try:
            return json.loads(v)
        except ValueError:
            return v
    return v


def normalize_answer(raw):
    """Turn the model's tool output into the answer shape, or say why it cannot be.

    Models sometimes return the whole answer, or one of its lists, as a JSON string, or a list item as a bare
    string. Those used to crash validate() with AttributeError. Returns (answer or None, problems)."""
    raw = _maybe_json(raw)
    if not isinstance(raw, dict):
        return None, [f"The answer was not an object (got {type(raw).__name__})."]
    out, problems = dict(raw), []
    if not isinstance(out.get("answer"), str) or not out["answer"].strip():
        problems.append("Missing answer.")
    nxt = out.get("suggested_next_step")
    if nxt is not None and not isinstance(nxt, str):
        problems.append("suggested_next_step must be text.")
    for section in ("observed", "inferred"):
        items = _maybe_json(out.get(section) or [])
        if not isinstance(items, list):
            problems.append(f"{section} must be a list.")
            out[section] = []
            continue
        clean = []
        for n, item in enumerate(items, 1):
            item = _maybe_json(item)
            if not isinstance(item, dict) or not isinstance(item.get("statement"), str):
                problems.append(f"{section} item {n} must be an object with a statement.")
                continue
            refs = _maybe_json(item.get("evidence_refs") or [])
            if isinstance(refs, str):
                refs = [refs]
            if not isinstance(refs, list) or not all(isinstance(r, str) for r in refs):
                problems.append(f"{section} item {n}: evidence_refs must be a list of paths.")
                refs = []
            clean.append({**item, "evidence_refs": refs})
        out[section] = clean
    unknowns = _maybe_json(out.get("unknowns") or [])
    if isinstance(unknowns, str):
        unknowns = [unknowns]
    if not isinstance(unknowns, list) or not all(isinstance(u, str) for u in unknowns):
        problems.append("unknowns must be a list of text.")
        unknowns = []
    out["unknowns"] = unknowns
    return (None if problems else out), problems


def check(raw, evidence):
    """normalize_answer + validate; never raises. Returns (answer or None, problems)."""
    try:
        answer, problems = normalize_answer(raw)
        if problems:
            return None, problems
        problems = validate(answer, evidence)
        return (None if problems else answer), problems
    except Exception as e:  # a checker bug must fall back, not fail the request
        return None, [f"The answer could not be checked ({type(e).__name__})."]


def validate(answer, evidence):
    problems = []
    if not isinstance(answer, dict) or not answer.get("answer"):
        return ["Missing answer."]
    allowed = evidence_numbers(evidence)
    for text in text_fields(answer):
        low = text.lower()
        for phrase in BANNED_PHRASES:
            if phrase in low:
                problems.append(f"Banned phrase used: '{phrase}'.")
        if _URL_RE.search(text):
            problems.append("The answer contains a link.")
        if _COMMAND_RE.search(text) or _CODE_RE.search(text):
            problems.append("The answer contains a command or code.")
        for m in _NUM_RE.findall(text):
            n = _norm(m)
            if n is None or n in allowed:
                continue
            if isinstance(n, int) and 0 <= n <= SMALL_INT_ALLOWANCE:
                continue
            problems.append(f"Number {m} does not appear in the evidence.")
    for section in ("observed", "inferred"):
        for s in answer.get(section, []) or []:
            refs = s.get("evidence_refs") or []
            if not refs:
                problems.append(f"{section} statement without evidence reference: '{s.get('statement', '')[:60]}'.")
            for r in refs:
                ok, _ = resolve_path(evidence, r)
                if not ok:
                    problems.append(f"Evidence path does not exist: {r}.")
    return sorted(set(problems))


def deterministic_inferences(packet):
    """Inferred statements built by code from the correlation result, each pointing at its evidence."""
    rec = packet.get("recommendation") or {}
    corr = packet.get("correlation") or {}
    out = []
    primary = corr.get("primary") or {}
    if primary.get("workload_class") or primary.get("resource_arn"):
        cls = str(primary.get("workload_class"))
        what = primary.get("resource_arn") or f"{'an' if cls[:1] in 'AEIOU' else 'a'} {cls} workload"
        signals = []  # the two strongest distinct signals (the same detail used to appear twice)
        for s in primary.get("signals") or []:
            d = s.get("detail")
            if d and d not in signals:
                signals.append(d)
            if len(signals) == 2:
                break
        why = f" Strongest signals: {'; '.join(signals)}." if signals else ""
        out.append({"statement": f"The key is most likely used by {what}.{why}",
                    "confidence": primary.get("confidence") or "LOW", "evidence_refs": ["correlation.primary"]})
    owner = corr.get("owner") or {}
    if owner.get("value") and owner.get("confidence") != "HIGH":
        out.append({"statement": f"The owner is probably {owner['value']} (from {owner.get('source')}); not confirmed.",
                    "confidence": owner.get("confidence") or "LOW", "evidence_refs": ["correlation.owner"]})
    if corr.get("multiple_consumers_suspected"):
        out.append({"statement": "More than one consumer may use this key: some callers are not explained by the likely workload.",
                    "confidence": "MEDIUM", "evidence_refs": ["correlation.multiple_consumers_suspected"]})
    if rec.get("recommended_path"):
        out.append({"statement": f"Recommended path {rec['recommended_path']} follows from the evidence label and the likely workload.",
                    "confidence": "MEDIUM", "evidence_refs": ["recommendation.recommended_path"]})
    return out


def deterministic_answer(packet, question=None):
    """Fallback when the model is unavailable or its answer fails grounding."""
    rec = packet.get("recommendation") or {}
    cov = packet.get("coverage") or {}
    corr = packet.get("correlation") or {}
    observed = [{"statement": r, "evidence_refs": ["recommendation.reasons"]} for r in rec.get("reasons", [])]
    inferred = deterministic_inferences(packet)
    # Key-level gaps are not listed: every key gap also adds a caveat that explains it in more detail.
    unknowns = list(rec.get("caveats", [])) + [g.get("message") for g in (cov.get("gaps") or [])][:5]
    owner = corr.get("owner") or {}
    if not owner.get("value"):
        unknowns.append("Owner is unknown.")
    score = rec.get("evidence_completeness")
    score_text = f"Evidence completeness score: {score} (higher means more complete evidence). " if score is not None else ""
    return {
        "answer": f"{rec.get('label_text', 'Evidence summary')}. Recommended path: {rec.get('recommended_path')}. "
                  f"{score_text}This summary was generated from deterministic evidence only.",
        "observed": observed,
        "inferred": inferred,
        "unknowns": list(dict.fromkeys(u for u in unknowns if u)),
        "suggested_next_step": (rec.get("next_steps") or [None])[0],
    }
