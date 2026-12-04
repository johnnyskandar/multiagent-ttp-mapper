"""Offline tests for agents/common.py. No LLM: plain Python stubs stand in for the model."""

import json
import logging
from types import SimpleNamespace

import pytest
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import tool
from pydantic import ValidationError
from tenacity import wait_none

from attack_mapper import config
from attack_mapper.agents import common
from attack_mapper.agents.common import (
    StructuredOutputError,
    build_transcript,
    execute_tool_call,
    run_tool_agent,
    structured_call,
    with_backoff,
)
from attack_mapper.llm import is_transient_error
from attack_mapper.state import Mapping, MappingBatch


@tool
def echo(text: str) -> dict:
    """Return the text."""
    return {"echo": text}


@tool
def boom(text: str) -> dict:
    """Always raises."""
    raise ValueError("kaboom")


def _call(name: str, args: dict, call_id: str) -> dict:
    return {"name": name, "args": args, "id": call_id, "type": "tool_call"}


class ScriptedRunnable:
    """Returns the scripted outputs in order and records every input."""

    def __init__(self, outputs: list):
        self.outputs = list(outputs)
        self.inputs: list = []

    def invoke(self, messages):
        self.inputs.append(list(messages))
        out = self.outputs.pop(0)
        if isinstance(out, Exception):
            raise out
        return out


class StubLLM:
    def __init__(self, tool_outputs: list | None = None, structured_outputs: list | None = None):
        self.bound = ScriptedRunnable(tool_outputs or [])
        self.structured = ScriptedRunnable(structured_outputs or [])
        self.bound_tools: list = []
        self.structured_kwargs: dict = {}

    def bind_tools(self, tools):
        self.bound_tools = tools
        return self.bound

    def with_structured_output(self, schema, **kwargs):
        self.structured_kwargs = kwargs
        return self.structured


class Transient(Exception):
    status_code = 429


class BadRequest(Exception):
    status_code = 400


# execute_tool_call


def test_tool_that_raises_becomes_error_tool_message():
    msg = execute_tool_call(_call("boom", {"text": "x"}, "c1"), {"boom": boom})
    assert isinstance(msg, ToolMessage)
    assert msg.tool_call_id == "c1" and msg.name == "boom" and msg.status == "error"
    assert json.loads(msg.content) == {"error": "boom failed: ValueError: kaboom"}


def test_unknown_tool_becomes_error_tool_message():
    msg = execute_tool_call(_call("nope", {}, "c2"), {"echo": echo})
    assert msg.status == "error" and msg.name == "nope" and msg.tool_call_id == "c2"
    assert "unknown tool 'nope'" in json.loads(msg.content)["error"]


def test_bad_arguments_become_error_tool_message():
    msg = execute_tool_call(_call("echo", {"wrong": 1}, "c3"), {"echo": echo})
    assert msg.status == "error" and "echo failed" in json.loads(msg.content)["error"]


def test_tool_error_dict_is_flagged():
    @tool
    def soft_fail(text: str) -> dict:
        """Returns an error dict like our real tools do."""
        return {"error": "no index"}

    msg = execute_tool_call(_call("soft_fail", {"text": "x"}, "c4"), {"soft_fail": soft_fail})
    assert msg.status == "error" and json.loads(msg.content) == {"error": "no index"}


# run_tool_agent


def test_tool_loop_returns_every_message_in_order():
    llm = StubLLM(
        tool_outputs=[
            AIMessage(content="", tool_calls=[_call("echo", {"text": "hi"}, "c1"), _call("boom", {"text": "x"}, "c2")]),
            AIMessage(content="done"),
        ]
    )
    msgs = run_tool_agent(llm, [echo, boom], "sys", "task", agent_name="mapper")
    assert [type(m) for m in msgs] == [SystemMessage, HumanMessage, AIMessage, ToolMessage, ToolMessage, AIMessage]
    assert [m.name for m in msgs] == ["mapper", "mapper", "mapper", "echo", "boom", "mapper"]
    assert [m.tool_call_id for m in msgs[3:5]] == ["c1", "c2"]
    assert json.loads(msgs[3].content) == {"echo": "hi"}
    assert msgs[4].status == "error"
    # the second LLM call saw the tool results
    assert isinstance(llm.bound.inputs[1][-1], ToolMessage)
    assert [t.name for t in llm.bound_tools] == ["echo", "boom"]


def test_tool_loop_stops_at_max_steps_with_warning(caplog):
    looping = [AIMessage(content="", tool_calls=[_call("echo", {"text": str(i)}, f"c{i}")]) for i in range(5)]
    llm = StubLLM(tool_outputs=looping)
    with caplog.at_level(logging.WARNING, logger="attack_mapper.agents.common"):
        msgs = run_tool_agent(llm, [echo], "sys", "task", max_steps=2, agent_name="mapper")
    assert len(llm.bound.inputs) == 2
    assert [type(m).__name__ for m in msgs] == [
        "SystemMessage", "HumanMessage", "AIMessage", "ToolMessage", "AIMessage", "ToolMessage",
    ]
    assert "max_steps=2" in caplog.text


# build_transcript


def test_build_transcript_lists_calls_and_results_only():
    msgs = [
        SystemMessage(content="secret system prompt"),
        HumanMessage(content="the task"),
        AIMessage(content="", tool_calls=[_call("echo", {"text": "hi"}, "c1")]),
        ToolMessage(content='{"echo": "hi"}', name="echo", tool_call_id="c1"),
        ToolMessage(content='{"error": "x"}', name="boom", tool_call_id="c2", status="error"),
        AIMessage(content="final words"),
    ]
    text = build_transcript(msgs)
    assert text.splitlines() == [
        'Tool call echo (call c1): {"text": "hi"}',
        'Result of echo (call c1): {"echo": "hi"}',
        'Result of boom (call c2) ERROR: {"error": "x"}',
        "Assistant: final words",
    ]
    assert "secret system prompt" not in text and "the task" not in text


def test_build_transcript_truncates_and_handles_empty():
    long = ToolMessage(content="x" * 100, name="echo", tool_call_id="c1")
    assert "[truncated 90 chars]" in build_transcript([long], max_result_chars=10)
    assert build_transcript([]) == "(no tool calls were made)"


# structured_call


def _batch() -> MappingBatch:
    m = Mapping(
        behavior_index=0, technique_id="T1566.001", technique_name="Spearphishing Attachment",
        evidence_quote="q", confidence=0.9, reasoning="r",
    )
    return MappingBatch(mappings=[m])


def _parse_error() -> ValidationError:
    try:
        MappingBatch.model_validate({"mappings": "not a list"})
    except ValidationError as exc:
        return exc
    raise AssertionError("expected a ValidationError")


def test_structured_call_returns_parsed_on_first_try():
    raw = AIMessage(content='{"mappings": []}')
    llm = StubLLM(structured_outputs=[{"raw": raw, "parsed": _batch(), "parsing_error": None}])
    log: list = []
    out = structured_call(llm, MappingBatch, "sys", "task", method="json_schema", agent_name="mapper", log=log)
    assert isinstance(out, MappingBatch)
    assert llm.structured_kwargs["method"] == "json_schema" and llm.structured_kwargs["include_raw"] is True
    assert [type(m) for m in log] == [SystemMessage, HumanMessage, AIMessage]
    assert log[2].name == "mapper"


def test_structured_call_retries_once_with_error_appended():
    bad = {"raw": AIMessage(content="oops"), "parsed": None, "parsing_error": _parse_error()}
    good = {"raw": AIMessage(content="{}"), "parsed": _batch(), "parsing_error": None}
    llm = StubLLM(structured_outputs=[bad, good])
    out = structured_call(llm, MappingBatch, "sys", "task")
    assert isinstance(out, MappingBatch)
    first, second = llm.structured.inputs
    assert first[1].content == "task"
    assert second[1].content.startswith("task\n\nYour previous output failed validation: ValidationError")
    assert "matches the MappingBatch schema" in second[1].content


def test_structured_call_treats_api_rejection_as_failed_attempt():
    good = {"raw": AIMessage(content="{}"), "parsed": _batch(), "parsing_error": None}
    llm = StubLLM(structured_outputs=[BadRequest("json_validate_failed"), good])
    assert isinstance(structured_call(llm, MappingBatch, "sys", "task"), MappingBatch)
    assert "BadRequest: json_validate_failed" in llm.structured.inputs[1][1].content


def test_structured_call_raises_after_two_failures():
    bad = {"raw": AIMessage(content="oops"), "parsed": None, "parsing_error": _parse_error()}
    llm = StubLLM(structured_outputs=[bad, dict(bad)])
    with pytest.raises(StructuredOutputError, match="MappingBatch output failed validation twice"):
        structured_call(llm, MappingBatch, "sys", "task")
    assert len(llm.structured.inputs) == 2


TOOL_CALL_400 = "Error code: 400 - {'error': {'message': 'Tool choice is none, but model called a tool', 'code': 'tool_use_failed'}}"


def test_structured_call_retries_tool_call_rejection_with_no_tools_prompt():
    good = {"raw": AIMessage(content="{}"), "parsed": _batch(), "parsing_error": None}
    llm = StubLLM(structured_outputs=[BadRequest(TOOL_CALL_400), good])
    assert isinstance(structured_call(llm, MappingBatch, "sys", "task"), MappingBatch)
    retry = llm.structured.inputs[1][1].content
    assert retry.startswith("task\n\nNo tools are available in this step.")
    assert "Do not call any tool" in retry
    assert "Reply only with the JSON object for the MappingBatch schema." in retry
    assert "failed validation" not in retry


def test_structured_call_stops_after_three_tool_call_rejections():
    llm = StubLLM(structured_outputs=[BadRequest(TOOL_CALL_400) for _ in range(4)])
    with pytest.raises(StructuredOutputError, match="failed after 3 attempts"):
        structured_call(llm, MappingBatch, "sys", "task")
    assert len(llm.structured.inputs) == 3
    assert all("Do not call any tool" in call[1].content for call in llm.structured.inputs[1:])


def test_structured_call_other_failure_after_tool_call_still_stops_at_two():
    bad = {"raw": AIMessage(content="oops"), "parsed": None, "parsing_error": _parse_error()}
    llm = StubLLM(structured_outputs=[BadRequest(TOOL_CALL_400), bad, BadRequest(TOOL_CALL_400)])
    with pytest.raises(StructuredOutputError, match="failed validation twice"):
        structured_call(llm, MappingBatch, "sys", "task")
    assert len(llm.structured.inputs) == 2


def test_structured_call_tool_call_on_second_attempt_allows_a_third():
    bad = {"raw": AIMessage(content="oops"), "parsed": None, "parsing_error": _parse_error()}
    good = {"raw": AIMessage(content="{}"), "parsed": _batch(), "parsing_error": None}
    llm = StubLLM(structured_outputs=[bad, BadRequest(TOOL_CALL_400), good])
    assert isinstance(structured_call(llm, MappingBatch, "sys", "task"), MappingBatch)
    assert len(llm.structured.inputs) == 3
    assert "Do not call any tool" in llm.structured.inputs[2][1].content


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (BadRequest("Tool choice is none, but model called a tool"), True),
        (BadRequest("{'code': 'tool_use_failed'}"), True),
        (BadRequest("json_validate_failed"), False),
        (ValueError("model called a tool"), False),
        (Transient("called a tool"), False),
    ],
)
def test_is_tool_call_rejection(exc, expected):
    assert common._is_tool_call_rejection(exc) is expected


def test_structured_call_does_not_retry_transient_errors_itself(monkeypatch):
    monkeypatch.setattr(common, "_invoke", common._invoke.retry_with(wait=wait_none()))
    attempts = config.LLM_BACKOFF_ATTEMPTS
    llm = StubLLM(structured_outputs=[Transient("429")] * attempts)
    with pytest.raises(Transient):
        structured_call(llm, MappingBatch, "sys", "task")
    assert len(llm.structured.inputs) == attempts  # all are backoff attempts, no validation retry


# with_backoff and is_transient_error


def _flaky(failures: list[Exception]):
    calls = []

    def fn():
        calls.append(1)
        if failures:
            raise failures.pop(0)
        return "ok"

    return with_backoff(fn).retry_with(wait=wait_none()), calls


def test_backoff_retries_rate_limit_then_succeeds():
    fn, calls = _flaky([Transient(), Transient()])
    assert fn() == "ok" and len(calls) == 3


def test_backoff_defaults():
    assert config.LLM_BACKOFF_ATTEMPTS == 6 and config.LLM_BACKOFF_MAX_WAIT == 60
    assert common.BACKOFF_ATTEMPTS == config.LLM_BACKOFF_ATTEMPTS


def test_backoff_gives_up_after_configured_attempts():
    fn, calls = _flaky([Transient() for _ in range(config.LLM_BACKOFF_ATTEMPTS + 1)])
    with pytest.raises(Transient):
        fn()
    assert len(calls) == config.LLM_BACKOFF_ATTEMPTS


class Limited(Exception):
    """A 429 that carries response headers, like groq.RateLimitError."""

    status_code = 429

    def __init__(self, headers: dict):
        super().__init__("rate limited")
        self.response = SimpleNamespace(headers=headers)


def _recorded(failures: list[Exception]):
    """with_backoff with tenacity's sleep replaced by a recorder, so no real waiting happens."""
    calls, waits = [], []

    def fn():
        calls.append(1)
        if failures:
            raise failures.pop(0)
        return "ok"

    return with_backoff(fn).retry_with(sleep=waits.append), calls, waits


@pytest.mark.parametrize(
    ("headers", "expected"),
    [({"retry-after": "7"}, 7.0), ({"retry-after": "2.5"}, 2.5), ({"retry-after-ms": "1500"}, 1.5), ({"retry-after": "60"}, 60.0)],
)
def test_backoff_waits_for_retry_after(headers, expected):
    fn, calls, waits = _recorded([Limited(headers)])
    assert fn() == "ok"
    assert len(calls) == 2 and waits == [expected]


@pytest.mark.parametrize("headers", [{}, {"retry-after": "Wed, 21 Oct 2026 07:28:00 GMT"}, {"retry-after": "soon"}])
def test_backoff_without_usable_retry_after_uses_exponential_wait(headers):
    fn, calls, waits = _recorded([Limited(headers), Limited(headers), Limited(headers)])
    assert fn() == "ok"
    assert len(waits) == 3
    assert all(2 <= w <= config.LLM_BACKOFF_MAX_WAIT for w in waits)


def test_retry_after_longer_than_max_wait_raises_at_once():
    fn, calls, waits = _recorded([Limited({"retry-after": "1200"})])
    with pytest.raises(common.RateLimitWaitTooLong) as info:
        fn()
    assert len(calls) == 1 and waits == []
    message = str(info.value)
    assert "about 1200 seconds" in message and "daily" in message
    assert isinstance(info.value.__cause__, Limited)


def test_structured_call_passes_wait_too_long_straight_up():
    llm = StubLLM(structured_outputs=[Limited({"retry-after": "1200"})])
    with pytest.raises(common.RateLimitWaitTooLong):
        structured_call(llm, MappingBatch, "sys", "task")
    assert len(llm.structured.inputs) == 1  # not counted as a failed validation attempt


def test_backoff_does_not_retry_other_errors():
    fn, calls = _flaky([BadRequest()])
    with pytest.raises(BadRequest):
        fn()
    assert len(calls) == 1


def test_is_transient_error():
    assert is_transient_error(Transient())
    assert not is_transient_error(BadRequest())
    assert not is_transient_error(ValueError())
