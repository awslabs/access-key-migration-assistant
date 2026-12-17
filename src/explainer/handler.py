# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""AI explainer Lambda: one Bedrock Runtime Converse call path, grounded and validated.

Input:  {"mode": "ask", "key_id": "...", "question": "...", "history": [{"q": "...", "a": "..."}]}
        {"mode": "plan_narrative", "plan_id": "..."}
Output: answer object + grounded flag. Ordinary code computes every metric; the model only explains.
"""
import json

import boto3

from akm_common import store
from akm_common.config import Settings
from akm_common.log import info, warn
from akm_common.redact import Pseudonymizer
from akm_common.validate import access_key_id
from explainer.prompt import SYSTEM_PROMPT, TOOL_CONFIG, evidence_packet, user_message
from explainer.grounding import check, deterministic_answer

_bedrock = None
MAX_QUESTION_CHARS = 1000


def bedrock():
    global _bedrock
    if _bedrock is None:
        _bedrock = boto3.client("bedrock-runtime")
    return _bedrock


def _tool_input(resp):
    for block in resp.get("output", {}).get("message", {}).get("content", []):
        if "toolUse" in block:
            return block["toolUse"].get("input")
        if "text" in block:
            try:
                return json.loads(block["text"])
            except ValueError:
                continue
    return None


def converse(model_id, messages):
    return bedrock().converse(
        modelId=model_id,
        system=[{"text": SYSTEM_PROMPT}],
        messages=messages,
        toolConfig=TOOL_CONFIG,
        inferenceConfig={"maxTokens": 1500, "temperature": 0},
    )


def answer_question(settings, packet, question, history=None):
    ps = Pseudonymizer()
    masked = ps.mask(packet)
    messages = [{"role": "user", "content": [{"text": user_message(masked, "Summarise the evidence.")}]},
                {"role": "assistant", "content": [{"text": "Understood. I will answer only from this evidence."}]}]
    for turn in usable_history(history):
        messages.append({"role": "user", "content": [{"text": ps.mask_text(turn["q"][:MAX_QUESTION_CHARS])}]})
        messages.append({"role": "assistant", "content": [{"text": ps.mask_text(turn["a"][:2000])}]})
    messages.append({"role": "user", "content": [{"text": ps.mask_text(question[:MAX_QUESTION_CHARS])}]})

    if not settings.bedrock_model_id:
        return fallback(packet, question, ["No Bedrock model configured."], "AI explanations are turned off in this deployment.")
    problems, reason = [], "The model's answer did not pass the evidence checks, so it is not shown."
    for attempt in range(MAX_ATTEMPTS):
        try:
            resp = converse(settings.bedrock_model_id, messages)
        except Exception as e:  # model access, throttling, Region availability
            warn("bedrock converse failed", error=str(e)[:300])
            problems.append(f"Model call failed: {type(e).__name__}")
            reason = f"The model could not be reached ({type(e).__name__})."
            break
        raw = _tool_input(resp)
        out, problems = check(raw, masked)
        if out is not None:
            info("explainer grounded", attempt=attempt, usage=resp.get("usage"))
            return {**ps.unmask(out), "grounded": True, "fallback": False, "model_id": settings.bedrock_model_id}
        warn("explainer answer rejected", attempt=attempt, problems=problems[:5])
        shown = json.dumps(raw, default=str)[:4000] if raw is not None else ""
        messages.append({"role": "assistant", "content": [{"text": shown.strip() or "(no structured answer)"}]})
        messages.append({"role": "user", "content": [{"text": "Your answer failed validation: " + "; ".join(problems)
                                                     + " Call the answer tool again with the documented fields, using"
                                                     + " only values and paths present in the evidence."}]})
    return fallback(packet, question, problems, reason)


MAX_ATTEMPTS = 2


def usable_history(history, keep=4):
    """Earlier turns with a non-empty question and answer; Bedrock rejects empty text blocks."""
    out = []
    for turn in history if isinstance(history, list) else []:
        if isinstance(turn, dict) and isinstance(turn.get("q"), str) and turn["q"].strip() \
                and isinstance(turn.get("a"), str) and turn["a"].strip():
            out.append(turn)
    return out[-keep:]


def fallback(packet, question, problems, reason):
    """Deterministic summary, clearly marked as such, with the reason the model's answer is not shown."""
    return {**deterministic_answer(packet, question), "grounded": True, "fallback": True,
            "problems": problems, "fallback_reason": reason}


def handler(event, context):
    settings = Settings.load()
    mode = event.get("mode", "ask")
    if mode == "plan_narrative":
        plan = store.get(settings.table_name, f"PLAN#{event['plan_id']}", "META") or {}
        packet = {k: plan.get(k) for k in ("pattern", "target", "blast_radius", "rollback_steps", "validation_plan",
                                           "customer_tasks", "gates", "policy_summary", "requires_code_change")}
        packet["recommendation"] = {"label_text": "Migration plan", "reasons": [], "caveats": [],
                                    "recommended_path": plan.get("pattern")}
        q = ("Explain this migration plan for a change approval board in under 180 words: what changes, "
             "blast radius, rollback and validation. Do not add steps that are not in the plan.")
        return answer_question(settings, packet, q)
    key_id = access_key_id(event["key_id"])
    bundle = store.key_bundle(settings.table_name, key_id)
    if not bundle.get("profile"):
        return {"error": "Unknown key"}
    coverage = store.get(settings.table_name, f"ACCOUNT#{bundle['profile']['account_id']}", "COVERAGE")
    packet = evidence_packet(bundle, coverage)
    return answer_question(settings, packet, str(event.get("question") or "What is known versus inferred about this key?"),
                           event.get("history"))
