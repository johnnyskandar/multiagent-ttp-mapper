from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from attack_mapper.utils.messages import format_message, print_messages


def test_each_message_type_has_a_distinct_label(capsys):
    call = {"name": "retrieve_techniques", "args": {"query": "macro"}, "id": "call_1"}
    messages = [
        SystemMessage(content="role", name="mapper"),
        HumanMessage(content="task", name="mapper"),
        AIMessage(content="", tool_calls=[call], name="mapper"),
        ToolMessage(content="[]", name="retrieve_techniques", tool_call_id="call_1"),
        AIMessage(content="done", name="mapper"),
    ]
    print_messages(messages)
    out = capsys.readouterr().out
    assert "[SystemMessage] (agent: mapper)" in out
    assert "[HumanMessage] (agent: mapper)" in out
    assert "[AIMessage (tool call request)] (agent: mapper)" in out
    assert '-> tool retrieve_techniques id=call_1 args={"query": "macro"}' in out
    assert "[ToolMessage (result of retrieve_techniques)] call_id=call_1 status=success" in out
    assert "[AIMessage (response)] (agent: mapper)\ndone" in out


def test_long_content_is_truncated():
    assert "more chars]" in format_message(HumanMessage(content="x" * 5000))
