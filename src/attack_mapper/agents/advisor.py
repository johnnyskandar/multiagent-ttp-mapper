"""Advisor agent node.

OWNER: P2. Replace the body, keep the signature and the returned keys.

Spec: AGENTS.md 6.2, 8.4, prompt in prompts/advisor.md, tools retrieve_mitigations and
retrieve_techniques (rag/retrievers.py, both REAL). Status is COMPLETE or
COMPLETE_WITH_UNMAPPED.
Returns: {"final_report", "status", "messages"}
"""

from langchain_core.messages import AIMessage

from attack_mapper.state import AgentState, FinalReport, ReportEntry, Status


def advisor_node(state: AgentState) -> dict:
    """PLACEHOLDER: copies accepted mappings into report entries without mitigations."""
    entries = [
        ReportEntry(
            technique_id=m.technique_id,
            technique_name=m.technique_name,
            evidence_quote=m.evidence_quote,
            confidence=m.confidence,
        )
        for m in state.accepted_mappings
    ]
    return {
        "final_report": FinalReport(entries=entries, iocs=state.iocs, summary="placeholder summary"),
        "status": Status.COMPLETE,
        "messages": [
            AIMessage(content=f"[placeholder] final report with {len(entries)} entries", name="advisor")
        ],
    }
