"""Extractor agent node.

OWNER: P3. Replace the body, keep the signature and the returned keys.

Spec: AGENTS.md 6.2, 8.4, prompt in prompts/extractor.md, tool extract_iocs.
Returns: {"behaviors", "iocs", "messages"}
"""

from langchain_core.messages import AIMessage

from attack_mapper.state import AgentState, Behavior


def extractor_node(state: AgentState) -> dict:
    """PLACEHOLDER: returns the first 200 chars of the report as a single behavior."""
    text = state.report_text.strip()
    behaviors = [Behavior(index=0, sentence=text[:200])] if text else []
    return {
        "behaviors": behaviors,
        "iocs": {},
        "messages": [
            AIMessage(content=f"[placeholder] extracted {len(behaviors)} behavior(s)", name="extractor")
        ],
    }
