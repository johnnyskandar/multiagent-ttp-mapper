"""Question node and the app-mode branch of route_after_extractor, offline (zero Groq calls)."""

import pytest
from langchain_core.messages import AIMessage

from app import assistant
from attack_mapper.agents.question import QUESTION_MAX_CHARS, question_node
from attack_mapper.graph import route_after_extractor
from attack_mapper.run import run_report, stream_report
from attack_mapper.state import AgentState, Behavior, ExtractionResult, Status
import conftest  # the module pytest loaded, whose QUESTION_PROMPTS the fake model fills
from conftest import FakeExtractorLLM

AUTO = {"configurable": {"mode": "auto"}}
REPORT_MODE = {"configurable": {"mode": "report"}}
# Over the 50-character input minimum, under QUESTION_MAX_CHARS, no attacker behavior.
QUESTION = "how do i handle receiving phishing emails that pretend to come from our bank"


class _EmptyExtraction(FakeExtractorLLM):
    def with_structured_output(self, schema, **kwargs):
        class Step:
            def invoke(self, messages):
                parsed = ExtractionResult(behaviors=[])
                return {"raw": AIMessage(content=parsed.model_dump_json()), "parsed": parsed, "parsing_error": None}

        return Step()


@pytest.fixture
def no_behaviors(monkeypatch):
    monkeypatch.setattr("attack_mapper.agents.extractor.get_llm", lambda *a, **k: _EmptyExtraction())


# route_after_extractor -------------------------------------------------------------


def test_auto_mode_sends_a_short_no_behavior_input_to_question():
    assert route_after_extractor(AgentState(report_text=QUESTION), AUTO) == "question"


def test_report_mode_and_no_config_keep_no_results():
    state = AgentState(report_text=QUESTION)
    assert route_after_extractor(state, REPORT_MODE) == "no_results"
    assert route_after_extractor(state) == "no_results"


def test_auto_mode_keeps_mapper_long_text_and_extractor_errors():
    behaviors = [Behavior(index=0, sentence="x")]
    assert route_after_extractor(AgentState(report_text=QUESTION, behaviors=behaviors), AUTO) == "mapper"
    long_text = "a" * QUESTION_MAX_CHARS
    assert route_after_extractor(AgentState(report_text=long_text), AUTO) == "no_results"
    errored = AgentState(report_text=QUESTION, error="extractor: failed twice")
    assert route_after_extractor(errored, AUTO) == "no_results"


# graph runs ------------------------------------------------------------------------


def test_auto_mode_graph_answers_the_question(no_behaviors):
    events = list(stream_report(QUESTION, "q-auto-1", mode="auto"))
    nodes = [e[1] for e in events if e[0] == "node"]
    assert nodes == ["extractor", "question"]
    assert ("route", "route_after_extractor", "question", 0) in events
    state = events[-1][1]
    assert state.status is Status.COMPLETE and state.final_report is None
    assert state.followup_answer.answer.startswith("Defensive answer")
    assert "T9999" not in state.followup_answer.cited_technique_ids  # unknown ID dropped
    assert any(m.name == "question" for m in state.messages)
    assert QUESTION in conftest.QUESTION_PROMPTS[-1]


def test_report_mode_still_ends_at_no_results(no_behaviors):
    state = run_report(QUESTION, "q-report-1")  # CLI, demo and eval default
    assert state.status is Status.NO_BEHAVIORS and state.followup_answer is None
    events = list(stream_report(QUESTION, "q-report-2", mode="report"))
    assert [e[1] for e in events if e[0] == "node"] == ["extractor", "no_results"]


def test_auto_mode_report_with_behaviors_is_unchanged():
    report = "The actor emailed staff a Word file containing a malicious macro to gain initial access."
    events = list(stream_report(report, "q-auto-2", mode="auto"))
    assert [e[1] for e in events if e[0] == "node"] == ["extractor", "mapper", "validator", "advisor"]


def test_no_attack_demo_sample_still_ends_at_no_results_in_the_app():
    # The app runs samples in auto mode; this sample must stay over the question threshold.
    from eval.cisa import demo_input

    text = demo_input("no_attack").text
    assert len(text.strip()) >= QUESTION_MAX_CHARS
    assert route_after_extractor(AgentState(report_text=text), AUTO) == "no_results"


def test_unknown_mode_is_rejected():
    with pytest.raises(ValueError):
        run_report(QUESTION, "q-bad", mode="chat")


def test_question_node_error_becomes_state_error(monkeypatch):
    class Broken:
        def bind_tools(self, tools):
            return self

        def with_structured_output(self, schema, **kwargs):
            return self

        def invoke(self, messages):  # no tool calls, then unparsable structured output twice
            return {"raw": AIMessage(content="bad"), "parsed": None, "parsing_error": ValueError("bad json")}

    monkeypatch.setattr("attack_mapper.agents.question.get_llm", lambda *a, **k: Broken())
    update = question_node(AgentState(report_text="What is zero trust and how do we start with it?"))
    assert update["status"] is Status.ERROR and update["error"].startswith("question:")
    assert update["followup_answer"] is None


# the app's six examples ---------------------------------------------------------------

# Under the 50-character report minimum, so the app never sends them to the graph: the
# classifier routes them to the same answer function the question node uses.
APP_QUESTIONS = [
    "how do i handle receiving phishing emails",
    "how do I handle phishing emails?",
    "what is lateral movement",
    "explain credential dumping",
    "help me secure RDP on our servers",
    "is it safe to open a docx from an unknown sender",
]


@pytest.mark.parametrize("text", APP_QUESTIONS)
def test_app_examples_go_to_the_question_agent(text):
    assert assistant.classify_input(text) is assistant.Intent.SECURITY
    assert assistant._answer.__module__ == "attack_mapper.agents.question"
