"""Advisor agent node.

OWNER: P2. Spec: AGENTS.md 6.2, 8.4, prompt in prompts/advisor.md, tool retrieve_mitigations
(rag/retrievers.py) behind an Advisor wrapper that records which mitigation IDs were
retrieved for which technique. Detection text and tactics come from a direct
retrieve_techniques lookup filtered by exact ID.
Returns: {"final_report", "status", "messages"}, plus "error" when structured output fails.

Input is state.accepted_mappings only. The model writes the mitigation wording, detection
hints and summary; IDs, names, quotes, confidence, IOCs and unmapped behaviors come from state.
"""

import re

from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.tools import StructuredTool

from attack_mapper import config as app_config
from attack_mapper.agents.common import (
    StructuredOutputError,
    build_transcript,
    run_tool_agent,
    structured_call,
)
from attack_mapper.llm import get_llm
from attack_mapper.rag.retrievers import retrieve_mitigations, retrieve_techniques
from attack_mapper.state import AgentState, FinalReport, Mapping, ReportEntry, Status

AGENT = "advisor"
HOW_CHARS = 200
DETECTION_CHARS = 250
LOOKUP_K = 10
_MITIGATION = re.compile(r"^\s*(M\d{4})\b[^:]*:?\s*(.*)$", re.DOTALL)


def _norm(tid: str) -> str:
    return tid.strip().upper()


def _cut(text: str, limit: int) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


class MitigationLog:
    """Mitigation IDs and names retrieved per accepted technique ID."""

    def __init__(self, technique_ids: list[str]):
        self.ids: dict[str, dict[str, str]] = {t: {} for t in technique_ids}

    def make_tool(self) -> StructuredTool:
        def lookup(technique_id: str, k: int = 3) -> list[dict] | dict:
            """Look up MITRE ATT&CK mitigations linked to one accepted technique ID.

            Args:
                technique_id: one of the accepted technique IDs, such as T1566.001.
                k: how many mitigations to return (1 to 20, default 3).

            Returns mitigations: mitigation_id, name, how_it_applies (shortened), technique_id
            (a sub-technique without its own mitigations falls back to its parent).
            Only these mitigation IDs may be cited for this technique.
            """
            tid = _norm(technique_id) if isinstance(technique_id, str) else ""
            if tid not in self.ids:
                return {"error": f"{technique_id!r} is not an accepted technique; use one of {sorted(self.ids)}"}
            result = retrieve_mitigations.invoke({"technique_id": tid, "k": k})
            if not isinstance(result, list):
                return result
            for m in result:
                self.ids[tid].setdefault(m["mitigation_id"].upper(), m["name"])
            return [
                {
                    "mitigation_id": m["mitigation_id"],
                    "name": m["name"],
                    "how_it_applies": _cut(m["how_it_applies"], HOW_CHARS),
                    "technique_id": m["technique_id"],
                }
                for m in result
            ]

        return StructuredTool.from_function(func=lookup, name="retrieve_mitigations")


def lookup_technique(mapping: Mapping) -> dict:
    """Tactics and detection text for one accepted ID, from a search filtered by exact ID."""
    tid = _norm(mapping.technique_id)
    result = retrieve_techniques.invoke({"query": f"{tid} {mapping.technique_name}", "k": LOOKUP_K})
    if isinstance(result, list):
        for r in result:
            if _norm(r["id"]) == tid:
                return {"tactics": list(r.get("tactics") or []), "detection": _cut(r.get("detection", ""), DETECTION_CHARS)}
    return {"tactics": [], "detection": ""}


def _unmapped(state: AgentState):
    accepted = {m.behavior_index for m in state.accepted_mappings}
    return [b for b in state.behaviors if b.index not in accepted]


def _status(state: AgentState) -> Status:
    if state.error:
        return Status.ERROR
    return Status.COMPLETE_WITH_UNMAPPED if _unmapped(state) else Status.COMPLETE


def _system_prompt() -> str:
    return (app_config.PROMPTS_DIR / "advisor.md").read_text(encoding="utf-8")


def _mappings_block(mappings: list[Mapping], facts: dict[str, dict], state: AgentState) -> str:
    lines = []
    for n, m in enumerate(mappings):
        tid = _norm(m.technique_id)
        lines.append(f'[{n}] {tid} {m.technique_name} | quote: "{m.evidence_quote}"')
        lines.append(f"    Detection: {facts[tid]['detection'] or '(none retrieved)'}")
    ioc_counts = ", ".join(f"{k}={len(v)}" for k, v in state.iocs.items() if v) or "none"
    return (
        "<accepted_mappings>\n" + "\n".join(lines) + "\n</accepted_mappings>\n"
        f"Behaviors without an accepted mapping: {len(_unmapped(state))}. IOCs found: {ioc_counts}."
    )


def _tool_prompt(block: str) -> str:
    return (
        "Call retrieve_mitigations once for each accepted technique ID below, then write the "
        f"defensive advice.\n\n{block}"
    )


def _structured_prompt(block: str, transcript: str) -> str:
    return (
        "Return a FinalReport with one entry per accepted mapping below. Each mitigation must "
        'be written as "M#### Name: one concrete action" using only mitigation IDs retrieved for '
        "that technique. detection_hint is one sentence based on the Detection text, or null if "
        "none was retrieved. summary is 2 to 3 sentences.\n\n"
        f"{block}\n\n<tool_results>\n{transcript}\n</tool_results>"
    )


def _clean_mitigations(raw: list[str], retrieved: dict[str, str], tid: str, notes: list[str]) -> list[str]:
    kept: list[str] = []
    seen: set[str] = set()
    for item in raw:
        match = _MITIGATION.match(item or "")
        mid = match.group(1).upper() if match else None
        if mid is None or mid not in retrieved:
            notes.append(f"dropped mitigation {item[:40]!r} for {tid}: not returned by retrieval for it")
            continue
        if mid in seen:
            continue
        seen.add(mid)
        text = " ".join(match.group(2).split())
        kept.append(f"{mid} {retrieved[mid]}: {text}" if text else f"{mid} {retrieved[mid]}")
    return kept


def build_entries(
    report: FinalReport, mappings: list[Mapping], facts: dict[str, dict], log: MitigationLog
) -> tuple[list[ReportEntry], list[str]]:
    """One entry per accepted mapping. Facts come from state and the lookup; only mitigation
    text and detection hints come from the model, and only when backed by retrieval."""
    notes: list[str] = []
    pool = list(report.entries)
    accepted_ids = {_norm(m.technique_id) for m in mappings}
    for e in pool:
        if _norm(e.technique_id) not in accepted_ids:
            notes.append(f"dropped entry {e.technique_id}: not accepted by the Validator")
    entries: list[ReportEntry] = []
    for m in mappings:
        tid = _norm(m.technique_id)
        model_entry = next((e for e in pool if _norm(e.technique_id) == tid), None)
        if model_entry is None:
            notes.append(f"{tid}: missing from the model output, added without mitigations")
        else:
            pool.remove(model_entry)
        mitigations = _clean_mitigations(model_entry.mitigations if model_entry else [], log.ids[tid], tid, notes)
        hint = model_entry.detection_hint if model_entry and facts[tid]["detection"] else None
        entries.append(ReportEntry(
            technique_id=tid,
            technique_name=m.technique_name,
            tactics=facts[tid]["tactics"],
            evidence_quote=m.evidence_quote,
            confidence=m.confidence,
            mitigations=mitigations,
            detection_hint=hint,
        ))
    return entries, notes


def advisor_node(state: AgentState) -> dict:
    mappings = list(state.accepted_mappings)
    unmapped = _unmapped(state)
    if not mappings:
        summary = (
            f"No ATT&CK technique passed validation for the {len(state.behaviors)} behavior(s) found, "
            "so no mitigations are listed."
        )
        report = FinalReport(entries=[], unmapped_behaviors=unmapped, iocs=state.iocs, summary=summary)
        return {
            "final_report": report,
            "status": _status(state),
            "messages": [AIMessage(content=summary, name=AGENT)],
        }

    technique_ids = list(dict.fromkeys(_norm(m.technique_id) for m in mappings))
    facts = {tid: lookup_technique(next(m for m in mappings if _norm(m.technique_id) == tid)) for tid in technique_ids}
    log = MitigationLog(technique_ids)
    block = _mappings_block(mappings, facts, state)
    llm = get_llm()
    system = _system_prompt()
    messages: list[BaseMessage] = []
    try:
        messages = run_tool_agent(
            llm, [log.make_tool()], system, _tool_prompt(block), max_steps=3, agent_name=AGENT
        )
        report = structured_call(
            llm,
            FinalReport,
            system,
            _structured_prompt(block, build_transcript(messages)),
            agent_name=AGENT,
            log=messages,
        )
    except StructuredOutputError as exc:
        messages = getattr(exc, "messages", messages)  # ToolLoopError carries the partial loop
        return {
            "final_report": None,
            "status": Status.ERROR,
            "messages": messages + [AIMessage(content=f"Advisor failed: {exc}", name=AGENT)],
            "error": f"{AGENT}: {exc}",
        }

    entries, notes = build_entries(report, mappings, facts, log)
    final = FinalReport(entries=entries, unmapped_behaviors=unmapped, iocs=state.iocs, summary=report.summary)
    text = f"Final report with {len(entries)} entr{'y' if len(entries) == 1 else 'ies'}, {len(unmapped)} unmapped behavior(s)."
    if notes:
        text += " Notes: " + "; ".join(notes)
    return {
        "final_report": final,
        "status": _status(state),
        "messages": messages + [AIMessage(content=text, name=AGENT)],
    }
