"""No-results node (deterministic, no LLM). Reached when the Extractor finds no behaviors.

OWNER: P1. Replace the body, keep the signature and the returned keys.
Returns: {"status", "messages"}
"""

from langchain_core.messages import AIMessage

from attack_mapper.state import AgentState, Status


def no_results_node(state: AgentState) -> dict:
    """Mark the run as having no attacker behaviors and say so in the audit log."""
    return {
        "status": Status.NO_BEHAVIORS,
        "messages": [
            AIMessage(
                content="No attacker behaviors were found in this report, so no ATT&CK mapping was produced.",
                name="no_results",
            )
        ],
    }
