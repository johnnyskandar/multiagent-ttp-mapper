"""No-results node (deterministic, no LLM). Reached when the Extractor returns no behaviors,
either because the report has none or because the Extractor failed and set state.error.

OWNER: P1. Keep the signature and the returned keys.
Returns: {"status", "messages"}
"""

from langchain_core.messages import AIMessage

from attack_mapper.state import AgentState, Status


def no_results_node(state: AgentState) -> dict:
    """End the run: ERROR if an earlier node set state.error, else NO_BEHAVIORS."""
    if state.error:
        return {
            "status": Status.ERROR,
            "messages": [
                AIMessage(
                    content=f"The run ended because of an error: {state.error}. No ATT&CK mapping was produced.",
                    name="no_results",
                )
            ],
        }
    return {
        "status": Status.NO_BEHAVIORS,
        "messages": [
            AIMessage(
                content="No attacker behaviors were found in this report, so no ATT&CK mapping was produced.",
                name="no_results",
            )
        ],
    }
