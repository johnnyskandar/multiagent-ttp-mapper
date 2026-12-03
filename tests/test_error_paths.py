"""Every node error path through the real graph with fake LLMs: the run must end with
status=ERROR and no exception."""

from langchain_core.messages import AIMessage

from attack_mapper.graph import build_graph
from attack_mapper.run import run_report
from attack_mapper.state import AgentState, Rejection, RejectionReason, Status
from conftest import FakeAdvisorLLM, FakeExtractorLLM, FakeFollowupLLM, FakeMapperLLM, FakeValidatorLLM

REPORT = (
    "The actor emailed staff a Word file containing a malicious macro. "
    "The loader created a scheduled task to run every day."
)


class _FailingStructured:
    def invoke(self, messages):
        return {"raw": AIMessage(content="not valid"), "parsed": None, "parsing_error": ValueError("bad output")}


class FailingLLM:
    """Runs the normal fake tool loop, then fails structured output on every attempt."""

    def __init__(self, base):
        self.base = base

    def bind_tools(self, tools):
        return self.base.bind_tools(tools)

    def with_structured_output(self, schema, **kwargs):
        return _FailingStructured()


def _fail(monkeypatch, module: str, base) -> None:
    monkeypatch.setattr(f"attack_mapper.agents.{module}.get_llm", lambda *a, **k: FailingLLM(base))


def _run(graph, text: str, thread: str) -> tuple[list[str], dict]:
    config = {"configurable": {"thread_id": thread}}
    visited = [node for update in graph.stream({"report_text": text}, config, stream_mode="updates") for node in update]
    return visited, graph.get_state(config).values


def test_extractor_error_ends_in_no_results_with_error_status(monkeypatch):
    _fail(monkeypatch, "extractor", FakeExtractorLLM())
    visited, values = _run(build_graph(), REPORT, "err-extractor")
    assert visited == ["extractor", "no_results"]
    assert values["status"] is Status.ERROR
    assert values["error"].startswith("extractor:")
    last = values["messages"][-1]
    assert last.name == "no_results" and "The run ended because of an error: extractor:" in last.content


def test_mapper_error_on_first_pass_ends_with_error_and_empty_report(monkeypatch):
    _fail(monkeypatch, "mapper", FakeMapperLLM())

    def no_llm(*a, **k):
        raise AssertionError("Advisor must not call the LLM without accepted mappings")

    monkeypatch.setattr("attack_mapper.agents.advisor.get_llm", no_llm)
    visited, values = _run(build_graph(), REPORT, "err-mapper-1")
    assert visited == ["extractor", "mapper", "validator", "advisor"]
    assert values["status"] is Status.ERROR
    assert values["error"].startswith("mapper:")
    assert values["final_report"].entries == []
    assert len(values["final_report"].unmapped_behaviors) == 2


def test_mapper_error_on_retry_keeps_earlier_accepted_mappings(monkeypatch):
    calls = {"validator": 0}

    def validator_rejects_behavior_0_once(state: AgentState) -> dict:
        calls["validator"] += 1
        if calls["validator"] == 1:
            keep = [p for p in state.proposals if p.behavior_index != 0]
            bad = next(p for p in state.proposals if p.behavior_index == 0)
            return {
                "accepted_mappings": list(state.accepted_mappings) + keep,
                "rejections": [Rejection(behavior_index=0, technique_id=bad.technique_id,
                                         reason=RejectionReason.SEMANTIC_MISMATCH, detail="test rejection")],
                "retry_count": state.retry_count + 1,
                "messages": [AIMessage(content="rejected behavior 0", name="validator")],
            }
        return {
            "accepted_mappings": list(state.accepted_mappings) + list(state.proposals),
            "rejections": [],
            "retry_count": state.retry_count,
            "messages": [AIMessage(content="accepted", name="validator")],
        }

    llms = iter([FakeMapperLLM(), FailingLLM(FakeMapperLLM())])
    monkeypatch.setattr("attack_mapper.agents.mapper.get_llm", lambda *a, **k: next(llms))
    monkeypatch.setattr("attack_mapper.graph.validator_node", validator_rejects_behavior_0_once)

    visited, values = _run(build_graph(), REPORT, "err-mapper-retry")
    assert visited == ["extractor", "mapper", "validator", "mapper", "validator", "advisor"]
    assert values["status"] is Status.ERROR
    assert values["error"].startswith("mapper:")
    assert [e.technique_id for e in values["final_report"].entries] == ["T1053.005"]


def test_advisor_error_ends_with_error_and_no_report(monkeypatch):
    _fail(monkeypatch, "advisor", FakeAdvisorLLM())
    visited, values = _run(build_graph(), REPORT, "err-advisor")
    assert visited == ["extractor", "mapper", "validator", "advisor"]
    assert values["status"] is Status.ERROR
    assert values["error"].startswith("advisor:")
    assert values["final_report"] is None


def test_followup_error_then_success_on_the_same_thread(monkeypatch):
    thread = "err-followup"
    first = run_report(REPORT, thread)
    assert first.status is Status.COMPLETE

    _fail(monkeypatch, "followup", FakeFollowupLLM())
    failed = run_report("", thread, follow_up="What mitigates the phishing technique?")
    assert failed.status is Status.ERROR
    assert failed.error.startswith("followup:")
    assert failed.followup_answer is None and failed.follow_up_question is None
    assert failed.final_report == first.final_report

    monkeypatch.setattr("attack_mapper.agents.followup.get_llm", lambda *a, **k: FakeFollowupLLM())
    ok = run_report("", thread, follow_up="And the scheduled task?")
    assert ok.status is Status.COMPLETE
    assert ok.error is None
    assert ok.followup_answer is not None


def test_no_error_still_ends_as_no_behaviors():
    final = build_graph().invoke({"report_text": ""}, {"configurable": {"thread_id": "err-none"}})
    assert final["status"] is Status.NO_BEHAVIORS
    assert final["messages"][-1].content.startswith("No attacker behaviors were found")


def test_validator_structured_failure_ends_with_error_and_no_acceptances(monkeypatch):
    _fail(monkeypatch, "validator", FakeValidatorLLM())
    visited, values = _run(build_graph(), REPORT, "err-validator")
    assert visited == ["extractor", "mapper", "validator", "advisor"]
    assert values["status"] is Status.ERROR
    assert values["error"].startswith("validator:")
    assert not values["accepted_mappings"]
    assert values["final_report"].entries == []
