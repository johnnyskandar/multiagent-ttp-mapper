"""Extractor agent node.

OWNER: P2. Spec: AGENTS.md 6.2, 8.4, prompt in prompts/extractor.md, tool extract_iocs.
Returns: {"behaviors", "iocs", "messages"}, plus "error" when structured output fails.

Steps: tool loop with extract_iocs, then structured ExtractionResult, then a check that keeps
only behaviors found verbatim in the report (the Validator matches quotes against it).
"""

from langchain_core.messages import AIMessage, BaseMessage

from attack_mapper import config
from attack_mapper.agents.common import (
    StructuredOutputError,
    build_transcript,
    run_tool_agent,
    structured_call,
)
from attack_mapper.llm import get_llm
from attack_mapper.state import AgentState, Behavior, ExtractionResult
from attack_mapper.tools.iocs import extract_iocs, extract_iocs_tool

AGENT = "extractor"


def _system_prompt() -> str:
    return (config.PROMPTS_DIR / "extractor.md").read_text(encoding="utf-8")


def _tool_prompt(report: str) -> str:
    return (
        "Call extract_iocs once with the full report text, then list the attacker behaviors.\n\n"
        f"<report>\n{report}\n</report>"
    )


def _structured_prompt(report: str, transcript: str) -> str:
    return (
        "Return the attacker behaviors in the report as an ExtractionResult. Each sentence must "
        "be copied verbatim from the report. Use the tool results below only as context.\n\n"
        f"<report>\n{report}\n</report>\n\n<tool_results>\n{transcript}\n</tool_results>"
    )


def _normalize(text: str) -> str:
    return " ".join(text.split())


def keep_verbatim(behaviors: list[Behavior], report: str) -> tuple[list[Behavior], list[str]]:
    """Keep behaviors whose sentence appears in the report (whitespace-insensitive), drop
    duplicates, and renumber from 0. Returns (kept, dropped sentences)."""
    haystack = _normalize(report)
    kept: list[Behavior] = []
    dropped: list[str] = []
    seen: set[str] = set()
    for b in behaviors:
        sentence = b.sentence.strip()
        key = _normalize(sentence)
        if not key or key not in haystack:
            dropped.append(b.sentence)
            continue
        if key in seen:
            continue
        seen.add(key)
        kept.append(Behavior(index=len(kept), sentence=sentence))
    return kept, dropped


def _summary(kept: list[Behavior], dropped: list[str], iocs: dict) -> AIMessage:
    counts = ", ".join(f"{k}={len(v)}" for k, v in iocs.items() if v) or "none"
    text = f"Extracted {len(kept)} behavior(s). IOCs: {counts}."
    if dropped:
        text += f" Dropped {len(dropped)} sentence(s) not found verbatim in the report: {dropped}"
    return AIMessage(content=text, name=AGENT)


def extractor_node(state: AgentState) -> dict:
    report = state.report_text
    if not report.strip():
        return {
            "behaviors": [],
            "iocs": {},
            "messages": [AIMessage(content="Empty report, nothing to extract.", name=AGENT)],
        }

    # Computed on the full text so IOCs do not depend on the model copying it into the tool call.
    iocs = extract_iocs(report)
    if "error" in iocs:
        iocs = {}

    llm = get_llm()
    system = _system_prompt()
    messages: list[BaseMessage] = []
    try:
        messages = run_tool_agent(
            llm, [extract_iocs_tool], system, _tool_prompt(report), max_steps=3, agent_name=AGENT
        )
        result = structured_call(
            llm,
            ExtractionResult,
            system,
            _structured_prompt(report, build_transcript(messages)),
            agent_name=AGENT,
            log=messages,
        )
    except StructuredOutputError as exc:
        messages = getattr(exc, "messages", messages)  # ToolLoopError carries the partial loop
        error = f"{AGENT}: {exc}"
        return {
            "behaviors": [],
            "iocs": iocs,
            "messages": messages + [AIMessage(content=f"Extraction failed: {exc}", name=AGENT)],
            "error": error,
        }

    kept, dropped = keep_verbatim(result.behaviors, report)
    return {
        "behaviors": kept,
        "iocs": iocs,
        "messages": messages + [_summary(kept, dropped, iocs)],
    }
