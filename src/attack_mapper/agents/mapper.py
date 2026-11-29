"""Mapper agent node.

OWNER: P1. Replace the body, keep the signature and the returned keys.

Spec: AGENTS.md 6.2, 8.4, prompt in prompts/mapper.md, tool retrieve_techniques.
Returns: {"proposals", "messages"}

Demo hook: run.run_report(..., force_bad_mapping=True) sets
config["configurable"]["force_bad_mapping"] = True. LangGraph injects `config` because the
parameter is typed RunnableConfig. The owner implements the effect (for example, replace one
proposal with a fake ID or a fabricated quote on the first pass only, so the Validator
rejects it and the retry succeeds).
"""

from langchain_core.messages import AIMessage
from langchain_core.runnables import RunnableConfig

from attack_mapper.state import AgentState, Mapping


def force_bad_mapping_enabled(config: RunnableConfig | None) -> bool:
    """True when the caller asked for a planted bad mapping (demo scenario 2)."""
    return bool(((config or {}).get("configurable") or {}).get("force_bad_mapping", False))


def mapper_node(state: AgentState, config: RunnableConfig) -> dict:
    """PLACEHOLDER: maps every behavior to T1566.001 with confidence 0.5."""
    proposals = [
        Mapping(
            behavior_index=b.index,
            technique_id="T1566.001",
            technique_name="Spearphishing Attachment",
            evidence_quote=b.sentence,
            confidence=0.5,
            reasoning="placeholder mapping",
        )
        for b in state.behaviors
    ]
    note = " (force_bad_mapping requested, not implemented yet)" if force_bad_mapping_enabled(config) else ""
    return {
        "proposals": proposals,
        "messages": [
            AIMessage(content=f"[placeholder] proposed {len(proposals)} mapping(s){note}", name="mapper")
        ],
    }
