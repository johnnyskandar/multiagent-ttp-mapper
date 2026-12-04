"""Offline tests for eval/llm_budget.py, eval/baselines.py and eval/run_eval.py."""

import json

import pytest
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.tools import tool

from attack_mapper.state import AgentState, FinalReport, ReportEntry, Status
from eval import llm_budget, run_eval
from eval.baselines import TechniqueList, b1_predict, b2_predict, b3_predict
from eval.llm_budget import BudgetExceeded, count_groq_calls, ledger_total

REPORT = "The actor emailed staff a Word file containing a malicious macro to gain initial access."


@pytest.fixture(autouse=True)
def tmp_ledger(tmp_path, monkeypatch):
    monkeypatch.setattr(llm_budget, "LEDGER_PATH", tmp_path / "runs" / "groq_calls.jsonl")


# llm_budget ---------------------------------------------------------------------


def test_counter_counts_requests_enforces_limit_and_writes_ledger(monkeypatch):
    from groq.resources.chat.completions import Completions

    monkeypatch.setattr(Completions, "create", lambda self, **kw: "response")
    with pytest.raises(BudgetExceeded):
        with count_groq_calls("unit", limit=2) as counter:
            assert Completions.create(None) == "response"
            Completions.create(None)
            Completions.create(None)  # third request is over the limit
    assert counter.calls == 2 and counter.remaining == 0
    assert Completions.create(None) == "response"  # original restored
    with count_groq_calls("unit2"):
        Completions.create(None)
    assert ledger_total() == 3


def test_pacer_waits_until_the_window_has_room():
    from eval.llm_budget import TokenPacer

    now = [0.0]
    slept = []

    def sleep(seconds):
        slept.append(seconds)
        now[0] += seconds

    pacer = TokenPacer(1000, clock=lambda: now[0], sleep=sleep)
    pacer.wait(600)
    pacer.add(600)
    assert slept == []
    now[0] = 10.0
    pacer.wait(600)  # 600 + 600 > 1000: wait until the first request leaves the 60 s window
    assert slept == [50.5] and now[0] == 60.5
    pacer.add(600)
    assert pacer._used() == 600


def test_ledger_total_is_zero_without_a_ledger():
    assert ledger_total() == 0


# baselines ----------------------------------------------------------------------


def test_b1_takes_top1_and_reports_search_errors():
    search = lambda q, k: [{"id": "t1566.001"}, {"id": "T1204.002"}][:k]  # noqa: E731
    assert b1_predict(REPORT, search=search) == {"predicted": ["T1566.001"], "error": None}

    def broken(q, k):
        raise FileNotFoundError("chroma_db missing")

    out = b1_predict(REPORT, search=broken)
    assert out["predicted"] == [] and "chroma_db missing" in out["error"]


@tool("retrieve_techniques")
def fake_retrieve(query: str, k: int = 8) -> list[dict]:
    """Fake retrieval."""
    return [{"id": "T1566.001", "name": "Spearphishing Attachment", "score": 0.9}]


class _ToolStep:
    def invoke(self, messages):
        if isinstance(messages[-1], ToolMessage):
            return AIMessage(content="done")
        return AIMessage(content="", tool_calls=[{"name": "retrieve_techniques", "args": {"query": "x"}, "id": "c1", "type": "tool_call"}])


class _Structured:
    def __init__(self, ids):
        self.ids = ids

    def invoke(self, messages):
        parsed = TechniqueList(technique_ids=self.ids)
        return {"raw": AIMessage(content=parsed.model_dump_json()), "parsed": parsed, "parsing_error": None}


class FakeB2LLM:
    def __init__(self, ids):
        self.ids = ids

    def bind_tools(self, tools):
        return _ToolStep()

    def with_structured_output(self, schema, **kwargs):
        assert schema is TechniqueList
        return _Structured(self.ids)


def test_b2_returns_ids_unchecked_so_hallucinations_show_up():
    out = b2_predict(REPORT, llm=FakeB2LLM(["t1566.001", "T9999", " "]), tools=[fake_retrieve])
    assert out == {"predicted": ["T1566.001", "T9999"], "error": None}


def test_b2_error_is_returned_not_raised():
    class Broken(FakeB2LLM):
        def bind_tools(self, tools):
            raise RuntimeError("provider down")

    out = b2_predict(REPORT, llm=Broken([]), tools=[fake_retrieve])
    assert out["predicted"] == [] and "provider down" in out["error"]


def test_b2_passes_budget_stop_up():
    class OverBudget(FakeB2LLM):
        def bind_tools(self, tools):
            raise BudgetExceeded("limit")

    with pytest.raises(BudgetExceeded):
        b2_predict(REPORT, llm=OverBudget([]), tools=[fake_retrieve])


def test_b3_runs_the_offline_graph_through_run_report():
    out = b3_predict(REPORT)  # conftest replaces every agent's LLM and retrieval with fakes
    assert out["predicted"] == ["T1566.001"]
    assert out["status"] == "complete" and out["error"] is None and out["behaviors"] == 1


def test_b3_uses_final_report_entries_and_handles_errors():
    entry = ReportEntry(technique_id="t1486", technique_name="x", evidence_quote="q", confidence=0.5)
    state = AgentState(status=Status.COMPLETE, final_report=FinalReport(entries=[entry], summary="s"))
    assert b3_predict(REPORT, run=lambda text, thread: state)["predicted"] == ["T1486"]

    def refuse(text, thread):
        raise ValueError("bad input")

    out = b3_predict(REPORT, run=refuse)
    assert out["predicted"] == [] and out["status"] == "exception"


# run_eval -----------------------------------------------------------------------


def _data(tmp_path, n=4):
    path = tmp_path / "labeled.jsonl"
    rows = [{"query": f"Sentence number {i} about phishing.", "gold_ids": ["T1566.001"], "split": "test", "row_id": f"u{i}"} for i in range(n)]
    rows.append({"query": "A dev row.", "gold_ids": ["T1486"], "split": "dev", "row_id": "d0"})
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


def _predictors(b3_limit=None):
    calls = {"b3": 0}

    def b3(text):
        calls["b3"] += 1
        if b3_limit is not None and calls["b3"] > b3_limit:
            raise BudgetExceeded("limit")
        return {"predicted": ["T1566.001"], "error": None}

    return {
        "search": lambda q, k: [{"id": "T1566.001"}, {"id": "T1204.002"}][:k],
        "b1": lambda text: {"predicted": ["T1204.002"], "error": None},
        "b2": lambda text: {"predicted": ["T1566.001", "T9999"], "error": None},
        "b3": b3,
    }


def test_run_eval_saves_all_systems_with_command(tmp_path, capsys):
    data = _data(tmp_path)
    argv = ["--data", str(data), "--rows", "3", "--yes"]
    assert run_eval.main(argv, results_dir=tmp_path / "res", predictors=_predictors(),
                         valid_ids={"T1566.001", "T1204.002"}) == 0
    saved = json.loads(next((tmp_path / "res").glob("eval_*.json")).read_text(encoding="utf-8"))
    assert saved["argv"] == ["python", "-m", "eval.run_eval", *argv]
    res = saved["results"]
    assert res["recall"]["n"] == 4 and res["recall"]["hit_at_k"]["strict"]["1"] == 1.0
    assert res["b1"]["rows_done"] == 3 and res["b1"]["metrics"]["strict"]["micro"]["f1"] == 0.0
    assert res["b2"]["metrics"]["hallucination"]["rate"] == 0.5
    assert res["b3"]["metrics"]["strict"]["micro"]["f1"] == 1.0
    assert all(r["gold"] == ["T1566.001"] for r in res["b3"]["per_row"])
    out = capsys.readouterr().out
    assert "b3" in out and "Saved:" in out


def test_run_eval_budget_stop_records_rows_done(tmp_path):
    data = _data(tmp_path)
    run_eval.main(["--data", str(data), "--rows", "4", "--systems", "b3", "--yes"],
                  results_dir=tmp_path / "res", predictors=_predictors(b3_limit=2), valid_ids={"T1566.001"})
    saved = json.loads(next((tmp_path / "res").glob("eval_*.json")).read_text(encoding="utf-8"))
    b3 = saved["results"]["b3"]
    assert b3["rows_planned"] == 4 and b3["rows_done"] == 2 and "BudgetExceeded" in b3["stopped"]


def test_run_eval_declined_confirmation_skips_llm_systems(tmp_path, monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "test")
    monkeypatch.setattr(run_eval.config, "LLM_MODEL", "openai/gpt-oss-20b")
    data = _data(tmp_path)
    run_eval.main(["--data", str(data), "--systems", "b1", "b2"], results_dir=tmp_path / "res",
                  predictors=_predictors(), valid_ids={"T1566.001"}, confirm=lambda prompt: "n")
    saved = json.loads(next((tmp_path / "res").glob("eval_*.json")).read_text(encoding="utf-8"))
    assert "b1" in saved["results"] and "b2" not in saved["results"] and saved["groq_calls"] == 0


def test_estimate_and_missing_data(tmp_path, capsys):
    assert run_eval.estimate_calls(["b2", "b3"], 10) == 220
    assert run_eval.main(["--data", str(tmp_path / "none.jsonl")], valid_ids=set()) == 2
