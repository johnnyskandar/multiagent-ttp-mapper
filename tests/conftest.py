"""Shared test fixtures. The fake LLM here exists only for offline tests; src/ never uses it."""

import re

import pytest
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

from attack_mapper.state import Behavior, ExtractionResult

_REPORT = re.compile(r"<report>\n(.*?)\n</report>", re.DOTALL)


def report_from(messages) -> str:
    """The report text the agent put between <report> tags in its last HumanMessage."""
    human = [m for m in messages if isinstance(m, HumanMessage)][-1]
    match = _REPORT.search(human.content)
    return match.group(1) if match else ""


class _FakeToolStep:
    def invoke(self, messages):
        if isinstance(messages[-1], ToolMessage):
            return AIMessage(content="IOCs extracted, listing behaviors next.")
        call = {"name": "extract_iocs", "args": {"text": report_from(messages)}, "id": "fake-1", "type": "tool_call"}
        return AIMessage(content="", tool_calls=[call])


class _FakeStructuredStep:
    def invoke(self, messages):
        # Every sentence of the report becomes one behavior, taken from the input as is.
        sentences = [s for s in re.split(r"(?<=\.)\s+", report_from(messages).strip()) if s]
        parsed = ExtractionResult(behaviors=[Behavior(index=i, sentence=s) for i, s in enumerate(sentences)])
        return {"raw": AIMessage(content=parsed.model_dump_json()), "parsed": parsed, "parsing_error": None}


class FakeExtractorLLM:
    """Offline stand-in for the chat model used by the Extractor."""

    def bind_tools(self, tools):
        return _FakeToolStep()

    def with_structured_output(self, schema, **kwargs):
        return _FakeStructuredStep()


@pytest.fixture(autouse=True)
def offline_extractor_llm(request, monkeypatch):
    """Graph tests run offline: the Extractor gets the fake model unless the test is marked llm."""
    if "llm" in request.keywords:
        return
    monkeypatch.setattr("attack_mapper.agents.extractor.get_llm", lambda *a, **k: FakeExtractorLLM())
