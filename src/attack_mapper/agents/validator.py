"""Validator agent node.

OWNER: P3. Replace the body, keep the signature and the returned keys.

Spec: AGENTS.md 6.2, 8.4, prompt in prompts/validator.md, tools validate_technique_id and
check_evidence_quote. accepted_mappings is the FULL accumulated list, rejections is THIS
pass only, retry_count increments only when there are rejections.
Returns: {"accepted_mappings", "rejections", "retry_count", "messages"}
"""

from langchain_core.messages import AIMessage

from attack_mapper.state import AgentState


def validator_node(state: AgentState) -> dict:
    """PLACEHOLDER: accepts every proposal."""
    return {
        "accepted_mappings": list(state.accepted_mappings) + list(state.proposals),
        "rejections": [],
        "retry_count": state.retry_count,
        "messages": [
            AIMessage(content=f"[placeholder] accepted {len(state.proposals)} mapping(s)", name="validator")
        ],
    }
