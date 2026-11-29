"""Follow-up agent node.

OWNER: P2. Replace the body, keep the signature and the returned keys.

Spec: AGENTS.md 8.4. Answer from state.final_report and retrieval, then reset
follow_up_question to None.
Returns: {"followup_answer", "follow_up_question": None, "messages"}
"""

from langchain_core.messages import AIMessage

from attack_mapper.state import AgentState, FollowupAnswer


def followup_node(state: AgentState) -> dict:
    """PLACEHOLDER: echoes the question."""
    return {
        "followup_answer": FollowupAnswer(answer=f"[placeholder] answer to: {state.follow_up_question}"),
        "follow_up_question": None,
        "messages": [AIMessage(content="[placeholder] answered follow-up question", name="followup")],
    }
