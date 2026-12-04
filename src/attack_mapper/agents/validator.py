"""Validate proposals with offline checks and a semantic model judgment."""

import json
import re

from langchain_core.messages import AIMessage, BaseMessage

from attack_mapper import config
from attack_mapper.agents.common import (
    StructuredOutputError,
    ToolLoopError,
    build_transcript,
    run_tool_agent,
    structured_call,
)
from attack_mapper.llm import get_llm
from attack_mapper.state import AgentState, Mapping, Rejection, RejectionReason, ValidationReport
from attack_mapper.tools.quote import make_quote_checker
from attack_mapper.tools.validate import validate_technique_id, validate_technique_id_tool

AGENT = "validator"
TOOL_STEPS = 3
MAX_TRANSCRIPT_CHARS = 4000
# Rejection detail for a proposal the model gave no semantic verdict for.
NO_VERDICT_DETAIL = "no semantic verdict returned"


def _rejection(mapping: Mapping, reason: RejectionReason, detail: str) -> Rejection:
    return Rejection(
        behavior_index=mapping.behavior_index,
        technique_id=mapping.technique_id,
        reason=reason,
        detail=detail,
    )


def _finish(
    state: AgentState,
    accepted: list[Mapping],
    rejections: list[Rejection],
    messages: list[BaseMessage],
    error: str | None = None,
) -> dict:
    summary = f"Accepted {len(accepted)} new mapping(s) and rejected {len(rejections)} on this pass."
    for r in rejections:
        summary += f"\nBehavior {r.behavior_index} {r.technique_id}: {r.reason.value}. {r.detail}"
    if error:
        summary += f"\nValidation stopped: {error}"
    update = {
        "accepted_mappings": [*state.accepted_mappings, *accepted],
        "rejections": rejections,
        "retry_count": state.retry_count + int(bool(rejections)),
        "messages": [*messages, AIMessage(content=summary, name=AGENT)],
    }
    if error and not state.error:
        update["error"] = f"{AGENT}: {error}"
    return update


def _semantic_detail(detail: str) -> str:
    first = re.split(r"(?<=[.!?])\s+", " ".join(detail.split()), maxsplit=1)[0][:239]
    if not first:
        return "Choose a technique whose documented behavior is supported by the quote."
    return first if first.endswith((".", "!", "?")) else first.rstrip() + "."


def validator_node(state: AgentState) -> dict:
    """Validate the current pass and retain accepted mappings from earlier passes."""
    if not state.proposals or state.error:
        return _finish(state, [], [], [])

    quote_checker = make_quote_checker(state.report_text)
    rejections: list[Rejection] = []
    eligible: list[Mapping] = []
    candidates: list[dict] = []
    index_error = None
    prior_indices = {m.behavior_index for m in state.accepted_mappings}
    for mapping in state.proposals:
        if mapping.behavior_index in prior_indices:
            continue
        check = validate_technique_id(mapping.technique_id)
        reason = check.get("reason")
        if reason == RejectionReason.UNKNOWN_ID:
            rejections.append(_rejection(
                mapping, RejectionReason.UNKNOWN_ID,
                "Choose an exact technique ID listed in the local ATT&CK catalog.",
            ))
            continue
        if reason == RejectionReason.DEPRECATED_ID:
            replacement = check.get("revoked_by")
            detail = (
                f"Check whether replacement {replacement} applies to this behavior."
                if replacement else "Choose an active ATT&CK technique that fits this behavior."
            )
            rejections.append(_rejection(mapping, RejectionReason.DEPRECATED_ID, detail))
            continue
        if "error" in check:
            index_error = check["error"]
            continue
        if not quote_checker.invoke({"quote": mapping.evidence_quote})["found"]:
            rejections.append(_rejection(
                mapping, RejectionReason.QUOTE_NOT_FOUND,
                "Copy a verbatim excerpt for this behavior from the original report.",
            ))
            continue
        eligible.append(mapping)
        candidates.append({
            "behavior_index": mapping.behavior_index,
            "technique_id": check["id"],
            "technique_name": check["name"],
            "description": check["description"],
            "evidence_quote": mapping.evidence_quote,
        })

    if index_error or not eligible:
        return _finish(state, [], rejections, [], error=index_error)

    system = (config.PROMPTS_DIR / "validator.md").read_text(encoding="utf-8")
    candidate_block = "<candidates>\n" + json.dumps(candidates, ensure_ascii=False) + "\n</candidates>"
    llm = get_llm()
    messages: list[BaseMessage] = []
    try:
        messages = run_tool_agent(
            llm, [validate_technique_id_tool, quote_checker], system,
            "Check each candidate with both tools, then assess semantic fit.\n\n" + candidate_block,
            max_steps=TOOL_STEPS, agent_name=AGENT,
        )
        transcript = build_transcript(messages, max_result_chars=800)[:MAX_TRANSCRIPT_CHARS]
        verdicts = structured_call(
            llm, ValidationReport, system,
            "Return a semantic verdict for every candidate below. Use its exact behavior_index "
            "and technique_id. Only semantic_mismatch is a permitted rejection reason here.\n\n"
            f"{candidate_block}\n\n<tool_results>\n{transcript}\n</tool_results>",
            agent_name=AGENT, log=messages,
        )
    except ToolLoopError as exc:
        return _finish(state, [], rejections, exc.messages, error=str(exc))
    except StructuredOutputError:
        return _finish(state, [], rejections, messages, error="Structured ValidationReport failed twice.")

    mismatches = {
        (r.behavior_index, r.technique_id.upper()): r.detail
        for r in verdicts.rejections if r.reason == RejectionReason.SEMANTIC_MISMATCH
    }
    accepted_indices = set(verdicts.accepted_indices)
    accepted: list[Mapping] = []
    for mapping in eligible:
        key = (mapping.behavior_index, mapping.technique_id.upper())
        if key in mismatches:
            rejections.append(_rejection(
                mapping, RejectionReason.SEMANTIC_MISMATCH, _semantic_detail(mismatches[key])
            ))
        elif mapping.behavior_index in accepted_indices:
            accepted.append(mapping)
        else:
            # Fail closed for this proposal only: it is not accepted, the other verdicts stand,
            # and the retry loop gets a normal rejection instead of the whole run stopping.
            rejections.append(_rejection(mapping, RejectionReason.SEMANTIC_MISMATCH, NO_VERDICT_DETAIL))
    return _finish(state, accepted, rejections, messages)
