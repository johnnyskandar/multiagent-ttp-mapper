"""Follow-up agent node.

OWNER: P2. Spec: AGENTS.md 8.4, prompt in prompts/followup.md, tools retrieve_techniques and
retrieve_mitigations (rag/retrievers.py) behind wrappers that record the IDs they return.
Returns: {"followup_answer", "follow_up_question": None, "status", "messages"}, plus "error"
when structured output fails. Status is ERROR on failure, else recomputed from the report.
The no-report fallback leaves status unchanged.

Runs on a later call with the same thread_id, so final_report and the earlier messages come
from the MemorySaver checkpoint. Each follow-up logs its question and answer as two marked
messages; the prompt gets the marked turns since the latest report, trimmed to the last 6.
Nothing is removed from state.
"""

import re

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage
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
from attack_mapper.state import AgentState, FinalReport, FollowupAnswer, Status

AGENT = "followup"
TURN_KEY = "followup_turn"
HISTORY_MESSAGES = 6
SNIPPET_CHARS = 200
MITIGATION_CHARS = 150
NO_REPORT_ANSWER = "There is no earlier report on this thread to answer from. Run a report first on the same thread."
_TECHNIQUE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_MITIGATION_ID = re.compile(r"\bM\d{4}\b")
REMOVED = "[unverified ID removed]"


def _cut(text: str, limit: int) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def turn_messages(question: str, answer: str) -> list[BaseMessage]:
    """The two marked messages one follow-up adds to the log."""
    return [
        HumanMessage(content=question, name=AGENT, additional_kwargs={TURN_KEY: "question"}),
        AIMessage(content=answer, name=AGENT, additional_kwargs={TURN_KEY: "answer"}),
    ]


def history(messages: list[BaseMessage], limit: int = HISTORY_MESSAGES) -> list[BaseMessage]:
    """Marked follow-up turns after the latest report, last `limit` messages."""
    start = max((i for i, m in enumerate(messages) if m.name == "advisor"), default=-1) + 1
    turns = [m for m in messages[start:] if m.additional_kwargs.get(TURN_KEY)]
    return turns[-limit:] if limit else []


class IdLog:
    """Technique and mitigation IDs allowed in the answer: the report's plus this call's retrievals."""

    def __init__(self, report: FinalReport):
        self.techniques = {e.technique_id.upper() for e in report.entries}
        self.mitigations = {
            m.group(0) for e in report.entries for text in e.mitigations for m in [_MITIGATION_ID.match(text)] if m
        }

    def make_tools(self) -> list[StructuredTool]:
        def search(query: str, k: int = 5) -> list[dict] | dict:
            """Search the MITRE ATT&CK technique knowledge base, for facts the report does not contain.

            Args:
                query: what to look up, in plain words.
                k: how many techniques to return (1 to 10, default 5).

            Returns candidates best first: id, name, tactics, snippet.
            """
            result = retrieve_techniques.invoke({"query": query, "k": min(max(int(k), 1), 10)})
            if not isinstance(result, list):
                return result
            self.techniques.update(r["id"].upper() for r in result)
            return [
                {"id": r["id"], "name": r["name"], "tactics": r.get("tactics", []), "snippet": _cut(r.get("snippet", ""), SNIPPET_CHARS)}
                for r in result
            ]

        def lookup(technique_id: str, k: int = 3) -> list[dict] | dict:
            """Look up MITRE ATT&CK mitigations for a technique ID from the report or a search in this answer.

            Args:
                technique_id: a technique ID such as T1566.001.
                k: how many mitigations to return (1 to 10, default 3).

            Returns mitigations: mitigation_id, name, how_it_applies (shortened), technique_id.
            """
            tid = technique_id.strip().upper() if isinstance(technique_id, str) else ""
            if tid not in self.techniques:
                return {"error": f"{technique_id!r} is not in the report or a search result; known IDs: {sorted(self.techniques)}"}
            result = retrieve_mitigations.invoke({"technique_id": tid, "k": min(max(int(k), 1), 10)})
            if not isinstance(result, list):
                return result
            self.mitigations.update(m["mitigation_id"].upper() for m in result)
            return [
                {"mitigation_id": m["mitigation_id"], "name": m["name"],
                 "how_it_applies": _cut(m["how_it_applies"], SNIPPET_CHARS), "technique_id": m["technique_id"]}
                for m in result
            ]

        return [
            StructuredTool.from_function(func=search, name="retrieve_techniques"),
            StructuredTool.from_function(func=lookup, name="retrieve_mitigations"),
        ]

    def allowed(self, found_id: str) -> bool:
        return found_id.upper() in (self.mitigations if found_id.upper().startswith("M") else self.techniques)


def check_answer(answer: FollowupAnswer, ids: IdLog) -> tuple[FollowupAnswer, list[str]]:
    """Drop cited IDs that are not allowed and remove unallowed IDs from the answer text."""
    notes: list[str] = []
    cited: list[str] = []
    for tid in answer.cited_technique_ids:
        if ids.allowed(tid.strip()):
            cited.append(tid.strip().upper())
        else:
            notes.append(f"dropped cited ID {tid}: not in the report or a retrieval")

    def scrub(match: re.Match) -> str:
        if ids.allowed(match.group(0)):
            return match.group(0)
        notes.append(f"removed {match.group(0)} from the answer: not in the report or a retrieval")
        return REMOVED

    text = _MITIGATION_ID.sub(scrub, _TECHNIQUE_ID.sub(scrub, answer.answer))
    return FollowupAnswer(answer=text, cited_technique_ids=list(dict.fromkeys(cited))), notes


def _report_block(report: FinalReport) -> str:
    lines = []
    for e in report.entries:
        lines.append(f"{e.technique_id} {e.technique_name} | tactics: {', '.join(e.tactics) or 'none'} | quote: \"{e.evidence_quote}\"")
        for mitigation in e.mitigations:
            lines.append(f"    Mitigation: {_cut(mitigation, MITIGATION_CHARS)}")
        if e.detection_hint:
            lines.append(f"    Detection: {e.detection_hint}")
    iocs = ", ".join(f"{k}={len(v)}" for k, v in report.iocs.items() if v) or "none"
    lines.append(f"Summary: {report.summary}")
    lines.append(f"Unmapped behaviors: {len(report.unmapped_behaviors)}. IOCs: {iocs}.")
    return "<report>\n" + "\n".join(lines) + "\n</report>"


def _history_block(turns: list[BaseMessage]) -> str:
    if not turns:
        return "<history>\n(no earlier questions)\n</history>"
    lines = [f"{'Q' if m.additional_kwargs[TURN_KEY] == 'question' else 'A'}: {m.content}" for m in turns]
    return "<history>\n" + "\n".join(lines) + "\n</history>"


def report_status(report: FinalReport) -> Status:
    """Status after a successful follow-up, recomputed from the report, so an ERROR left by
    an earlier failed follow-up on the thread does not stick."""
    return Status.COMPLETE_WITH_UNMAPPED if report.unmapped_behaviors else Status.COMPLETE


def _system_prompt() -> str:
    return (app_config.PROMPTS_DIR / "followup.md").read_text(encoding="utf-8")


def followup_node(state: AgentState) -> dict:
    question = state.follow_up_question or ""
    report = state.final_report
    if report is None:
        answer = FollowupAnswer(answer=NO_REPORT_ANSWER)
        return {"followup_answer": answer, "follow_up_question": None, "messages": turn_messages(question, answer.answer)}

    context = f"{_report_block(report)}\n\n{_history_block(history(state.messages))}\n\n<question>\n{question}\n</question>"
    ids = IdLog(report)
    llm = get_llm()
    system = _system_prompt()
    messages: list[BaseMessage] = []
    try:
        messages = run_tool_agent(
            llm, ids.make_tools(), system,
            "Answer the question below from the report and the earlier questions. Search only for "
            f"ATT&CK facts the report does not contain.\n\n{context}",
            max_steps=3, agent_name=AGENT,
        )
        raw = structured_call(
            llm, FollowupAnswer, system,
            "Return a FollowupAnswer: a short answer and the technique IDs it relies on. Use only IDs "
            f"from the report or the tool results.\n\n{context}\n\n<tool_results>\n{build_transcript(messages)}\n</tool_results>",
            agent_name=AGENT, log=messages,
        )
    except StructuredOutputError as exc:
        messages = getattr(exc, "messages", messages)  # ToolLoopError carries the partial loop
        return {
            "followup_answer": None,
            "follow_up_question": None,
            "status": Status.ERROR,
            "messages": messages + [AIMessage(content=f"Follow-up failed: {exc}", name=AGENT)],
            "error": f"{AGENT}: {exc}",
        }

    answer, notes = check_answer(raw, ids)
    if notes:
        messages.append(AIMessage(content="Notes: " + "; ".join(notes), name=AGENT))
    asked, answered = turn_messages(question, answer.answer)
    # The marked question opens this follow-up's log and the marked answer closes it.
    return {
        "followup_answer": answer,
        "follow_up_question": None,
        "status": report_status(report),
        "messages": [asked, *messages, answered],
    }
