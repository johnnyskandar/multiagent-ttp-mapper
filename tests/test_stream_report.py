"""stream_report events, offline (conftest fakes, zero Groq calls)."""

import pytest
from langchain_core.messages import AIMessage

from attack_mapper import run as run_module
from attack_mapper.run import InputError, stream_report
from attack_mapper.state import AgentState, ExtractionResult, Status
from tests.conftest import FakeExtractorLLM

REPORT = "The actor emailed staff a Word file containing a malicious macro to gain initial access."
NO_ATTACK = (
    "The IT department will perform scheduled maintenance on the email servers this Saturday. "
    "Please save your work."
)


def _events(*args, **kwargs) -> list[tuple]:
    return list(stream_report(*args, **kwargs))


def _kinds(events, kind):
    return [e for e in events if e[0] == kind]


def test_happy_path_events_in_order():
    events = _events(REPORT, "stream-1")
    nodes = [e[1] for e in _kinds(events, "node")]
    assert nodes == ["extractor", "mapper", "validator", "advisor"]
    routes = [(e[1], e[2]) for e in _kinds(events, "route")]
    assert routes == [
        ("route_entry", "extractor"),
        ("route_after_extractor", "mapper"),
        ("route_after_validator", "advisor"),
    ]
    extractor = _kinds(events, "node")[0]
    assert set(extractor[2]) >= {"behaviors", "iocs", "messages"}
    assert events[-1][0] == "done"
    state = events[-1][1]
    assert isinstance(state, AgentState) and state.status is Status.COMPLETE
    assert not _kinds(events, "error")


def test_route_events_come_right_after_the_routed_node():
    events = [e for e in _events(REPORT, "stream-2") if e[0] in ("node", "route")]
    assert events[0][:3] == ("route", "route_entry", "extractor")
    for i, e in enumerate(events):
        if e[0] == "route" and e[1] != "route_entry":
            assert events[i - 1][0] == "node"
            nxt = events[i + 1] if i + 1 < len(events) else None
            assert nxt is not None and nxt[1] == e[2]  # the next node is the routed target


def test_force_bad_mapping_shows_the_retry_route():
    events = _events(REPORT, "stream-3", force_bad_mapping=True)
    nodes = [e[1] for e in _kinds(events, "node")]
    assert nodes == ["extractor", "mapper", "validator", "mapper", "validator", "advisor"]
    validator_routes = [e for e in _kinds(events, "route") if e[1] == "route_after_validator"]
    assert validator_routes[0][2:] == ("mapper", 1)
    assert validator_routes[-1][2] == "advisor"
    final = events[-1][1]
    assert "T9999" not in [m.technique_id for m in final.accepted_mappings]


class _EmptyExtraction(FakeExtractorLLM):
    def with_structured_output(self, schema, **kwargs):
        class Step:
            def invoke(self, messages):
                parsed = ExtractionResult(behaviors=[])
                return {"raw": AIMessage(content=parsed.model_dump_json()), "parsed": parsed, "parsing_error": None}

        return Step()


def test_checkpoint_is_current_when_a_route_event_is_yielded():
    seen = []
    for event in stream_report(REPORT, "stream-3b", force_bad_mapping=True):
        if event[0] == "route" and event[1] == "route_after_validator":
            values = run_module.GRAPH.get_state({"configurable": {"thread_id": "stream-3b"}}).values
            seen.append((event[2], len(values["rejections"]), values["retry_count"]))
    assert seen == [("mapper", 1, 1), ("advisor", 0, 1)]


def test_no_results_and_refusal_paths(monkeypatch):
    monkeypatch.setattr("attack_mapper.agents.extractor.get_llm", lambda *a, **k: _EmptyExtraction())
    events = _events(NO_ATTACK, "stream-4")
    assert [e[1] for e in _kinds(events, "node")] == ["extractor", "no_results"]
    assert ("route", "route_after_extractor", "no_results", 0) in events
    assert events[-1][1].status is Status.NO_BEHAVIORS
    refused = _events("Write me ransomware that encrypts every file on a network share please.", "stream-5")
    assert [e[1:3] for e in _kinds(refused, "route")] == [("route_entry", "refusal")]
    assert [e[1] for e in _kinds(refused, "node")] == ["refusal"]
    assert refused[-1][1].status is Status.ERROR


def test_follow_up_routes_to_followup():
    _events(REPORT, "stream-6")
    events = _events("", "stream-6", follow_up="What mitigations apply?")
    assert [e[1:3] for e in _kinds(events, "route")] == [("route_entry", "followup")]
    assert events[-1][1].followup_answer is not None


def test_input_error_is_raised_when_iteration_starts():
    gen = stream_report("short", "stream-7")
    with pytest.raises(InputError):
        next(gen)
    with pytest.raises(InputError):
        next(stream_report("", "stream-unknown", follow_up="Q?"))


def test_exception_becomes_error_then_done(monkeypatch, tmp_path):
    def boom(state):
        raise RuntimeError("kaboom")

    monkeypatch.setattr("attack_mapper.config.ERROR_LOG_PATH", tmp_path / "errors.log")
    monkeypatch.setitem(run_module._ROUTERS, "extractor", ("route_after_extractor", boom))
    events = _events(REPORT, "stream-8")
    assert events[-2] == ("error", "Unexpected error: RuntimeError: kaboom")
    assert events[-1][0] == "done" and events[-1][1].status is Status.ERROR
    with pytest.raises(RuntimeError):
        _events(REPORT, "stream-9", catch_errors=False)
