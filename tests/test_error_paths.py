"""Every node error path through the real graph with fake LLMs: the run must end with
status=ERROR and no exception."""

from types import SimpleNamespace

import groq
import httpx
import pytest
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from attack_mapper import cli
from attack_mapper import config as app_config
from attack_mapper.agents.common import RateLimitWaitTooLong, ToolLoopError, run_tool_agent
from attack_mapper.graph import build_graph
from attack_mapper.llm import ConfigError
from attack_mapper.run import InputError, error_line, run_report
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


# Errors raised during graph execution: run_report returns status=ERROR, never raises ----------


def tool_use_failed() -> groq.BadRequestError:
    """The Groq 400 returned when the model writes a malformed tool call."""
    body = {"error": {"message": "Failed to call a function. Please adjust your prompt.",
                      "type": "invalid_request_error", "code": "tool_use_failed"}}
    request = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    response = httpx.Response(400, request=request, json=body)
    return groq.BadRequestError(f"Error code: 400 - {body}", response=response, body=body)


class _Raises:
    def __init__(self, exc):
        self.exc = exc

    def invoke(self, messages):
        raise self.exc


class RaisingToolLoopLLM:
    """Raises `exc` from the first tool loop call; structured output is never reached."""

    def __init__(self, exc, base=None):
        self.exc = exc
        self.base = base

    def bind_tools(self, tools):
        return _Raises(self.exc)

    def with_structured_output(self, schema, **kwargs):
        return self.base.with_structured_output(schema, **kwargs)


@pytest.fixture(autouse=True)
def error_log(tmp_path, monkeypatch):
    path = tmp_path / "errors.log"
    monkeypatch.setattr(app_config, "ERROR_LOG_PATH", path)
    return path


def _raise_in(monkeypatch, module: str, exc) -> None:
    monkeypatch.setattr(f"attack_mapper.agents.{module}.get_llm", lambda *a, **k: RaisingToolLoopLLM(exc))


@pytest.mark.parametrize("stream", [False, True])
def test_rate_limit_wait_too_long_returns_error_state(monkeypatch, error_log, stream, capsys):
    _raise_in(monkeypatch, "mapper", RateLimitWaitTooLong(1200, 60))
    state = run_report(REPORT, f"err-rate-limit-{stream}", stream=stream)
    assert state.status is Status.ERROR
    assert state.error == "Groq rate limit reached, retry in about 1200 seconds or use another key"
    assert len(state.behaviors) == 2  # the Extractor's checkpointed work is kept
    assert "RateLimitWaitTooLong" in error_log.read_text(encoding="utf-8")  # full traceback logged
    out = capsys.readouterr().out
    assert "Traceback" not in out
    if stream:
        assert "[node] extractor" in out


def test_config_error_names_the_missing_env_var(monkeypatch, error_log):
    def missing_key(*a, **k):
        raise ConfigError("GROQ_API_KEY is not set. Add it to your .env (see .env.example).")

    monkeypatch.setattr("attack_mapper.agents.extractor.get_llm", missing_key)
    state = run_report(REPORT, "err-config")
    assert state.status is Status.ERROR
    assert state.error == "Configuration error: GROQ_API_KEY is not set. Add it to your .env (see .env.example)."
    assert "ConfigError" in error_log.read_text(encoding="utf-8")


def test_unexpected_exception_returns_one_line_error(monkeypatch, error_log):
    def boom(*a, **k):
        raise RuntimeError("boom\nsecond line")

    monkeypatch.setattr("attack_mapper.agents.advisor.get_llm", boom)
    state = run_report(REPORT, "err-unexpected")
    assert state.status is Status.ERROR
    assert state.error == "Unexpected error: RuntimeError: boom second line"
    assert state.accepted_mappings  # work before the failing node is still in the result
    assert "Traceback" in error_log.read_text(encoding="utf-8")


def test_catch_errors_false_raises_for_eval_runners(monkeypatch):
    _raise_in(monkeypatch, "mapper", RateLimitWaitTooLong(1200, 60))
    with pytest.raises(RateLimitWaitTooLong):
        run_report(REPORT, "err-raise", catch_errors=False)


def test_input_error_is_still_raised():
    with pytest.raises(InputError):
        run_report("too short", "err-input")


def test_error_line_for_each_kind_of_error():
    limited = SimpleNamespace(status_code=429, response=SimpleNamespace(headers={"retry-after": "42"}))
    no_header = SimpleNamespace(status_code=429)
    assert error_line(limited) == "Groq rate limit reached, retry in about 42 seconds or use another key"
    assert error_line(no_header) == "Groq rate limit reached, retry in about a minute or use another key"
    line = error_line(tool_use_failed())
    assert line.startswith("Groq API error 400: Error code: 400") and "tool_use_failed" in line
    assert "\n" not in error_line(RuntimeError("a\nb"))


# Non-transient provider errors inside a tool loop become state.error in the node ---------------


@pytest.mark.parametrize(
    ("module", "base", "visited"),
    [
        ("extractor", FakeExtractorLLM(), ["extractor", "no_results"]),
        ("mapper", FakeMapperLLM(), ["extractor", "mapper", "validator", "advisor"]),
        ("validator", FakeValidatorLLM(), ["extractor", "mapper", "validator", "advisor"]),
        ("advisor", FakeAdvisorLLM(), ["extractor", "mapper", "validator", "advisor"]),
    ],
)
def test_tool_use_failed_in_tool_loop_sets_node_error(monkeypatch, module, base, visited):
    monkeypatch.setattr(f"attack_mapper.agents.{module}.get_llm",
                        lambda *a, **k: RaisingToolLoopLLM(tool_use_failed(), base))
    seen, values = _run(build_graph(), REPORT, f"err-400-{module}")
    assert seen == visited
    assert values["status"] is Status.ERROR
    assert values["error"].startswith(f"{module}: tool loop step 1 failed: BadRequestError")
    assert "tool_use_failed" in values["error"]
    # The partial tool loop (System and Human prompt) is kept in the audit log.
    assert any(isinstance(m, SystemMessage) and m.name == module for m in values["messages"])


def test_tool_use_failed_in_followup_keeps_the_report(monkeypatch):
    thread = "err-400-followup"
    first = run_report(REPORT, thread)
    monkeypatch.setattr("attack_mapper.agents.followup.get_llm",
                        lambda *a, **k: RaisingToolLoopLLM(tool_use_failed(), FakeFollowupLLM()))
    failed = run_report("", thread, follow_up="What mitigates the phishing technique?")
    assert failed.status is Status.ERROR
    assert failed.error.startswith("followup: tool loop step 1 failed")
    assert failed.final_report == first.final_report


def test_run_tool_agent_wraps_only_non_transient_provider_errors():
    with pytest.raises(ToolLoopError) as info:
        run_tool_agent(RaisingToolLoopLLM(tool_use_failed()), [], "sys", "task", agent_name="x")
    assert [type(m) for m in info.value.messages] == [SystemMessage, HumanMessage]
    assert isinstance(info.value.__cause__, groq.BadRequestError)

    with pytest.raises(RateLimitWaitTooLong):  # rate limits go up to run_report
        run_tool_agent(RaisingToolLoopLLM(RateLimitWaitTooLong(1200, 60)), [], "sys", "task")
    with pytest.raises(KeyError):  # bugs are not provider errors
        run_tool_agent(RaisingToolLoopLLM(KeyError("bug")), [], "sys", "task")


# CLI -------------------------------------------------------------------------------------------


def test_cli_prints_status_and_error_and_exits_1(monkeypatch, tmp_path, capsys):
    _raise_in(monkeypatch, "mapper", RateLimitWaitTooLong(300, 60))
    report = tmp_path / "report.txt"
    report.write_text(REPORT, encoding="utf-8")
    code = cli.main(["--report", str(report), "--thread-id", "err-cli", "--follow-up", "What now?"])
    out, err = capsys.readouterr()
    assert code == 1
    assert "status=error" in err
    assert "error: Groq rate limit reached, retry in about 300 seconds or use another key" in err
    assert "=== follow-up" not in out  # no follow-up after a failed report
    assert "Traceback" not in out + err


def test_cli_last_resort_catches_errors_outside_the_graph(monkeypatch, tmp_path, capsys):
    def broken(*a, **k):
        raise RuntimeError("printer broke")

    monkeypatch.setattr(cli, "print_messages", broken)
    report = tmp_path / "report.txt"
    report.write_text(REPORT, encoding="utf-8")
    code = cli.main(["--report", str(report), "--thread-id", "err-cli-2", "--print-messages"])
    _, err = capsys.readouterr()
    assert code == 1
    assert "error: Unexpected error: RuntimeError: printer broke" in err and "Traceback" not in err
