"""The demo scenarios run end to end offline (conftest fakes every agent LLM and retrieval)."""

import json

import pytest
from langchain_core.messages import AIMessage

from attack_mapper.state import ExtractionResult
from demo import run_demo
from eval import llm_budget
from tests.conftest import FakeExtractorLLM, report_from


@pytest.fixture(autouse=True)
def tmp_ledger(tmp_path, monkeypatch):
    monkeypatch.setattr(llm_budget, "LEDGER_PATH", tmp_path / "groq_calls.jsonl")


class _NoBehaviorsForNotices:
    """The shared fake turns every sentence into a behavior; a real model finds none in an IT notice."""

    def __init__(self, inner):
        self.inner = inner

    def invoke(self, messages):
        if "scheduled maintenance" in report_from(messages):
            parsed = ExtractionResult(behaviors=[])
            return {"raw": AIMessage(content=parsed.model_dump_json()), "parsed": parsed, "parsing_error": None}
        return self.inner.invoke(messages)


class FakeExtractorWithNoAttack(FakeExtractorLLM):
    def with_structured_output(self, schema, **kwargs):
        return _NoBehaviorsForNotices(super().with_structured_output(schema, **kwargs))


@pytest.fixture(autouse=True)
def no_attack_aware_extractor(monkeypatch):
    monkeypatch.setattr("attack_mapper.agents.extractor.get_llm", lambda *a, **k: FakeExtractorWithNoAttack())


def test_all_scenarios_run_offline(tmp_path, monkeypatch, capsys):
    results = tmp_path / "results"
    results.mkdir()
    (results / "eval_20260101-000000.json").write_text(json.dumps({
        "command": "python -m eval.run_eval --rows 2", "llm_model": "m", "attack_version": "20.1", "groq_calls": 0,
        "results": {
            "recall": {"n": 2, "ks": [1], "hit_at_k": {"strict": {"1": 0.5}}},
            "b1": {"rows_done": 2, "metrics": {
                "strict": {"micro": {"precision": 0.5, "recall": 0.5, "f1": 0.5}},
                "parent": {"micro": {"f1": 1.0}}, "hallucination": {"rate": 0.0}}},
        },
    }), encoding="utf-8")
    monkeypatch.setattr(run_demo.config, "EVAL_RESULTS_DIR", results)

    assert run_demo.main(["--report", "black_basta"]) == 0
    out = capsys.readouterr().out
    for marker in ("1. Happy path", "[node] extractor", "AIMessage (tool call request)", "Advisory lists:",
                   "2. Validator rejects", "unknown_id", "retry_count=1",
                   "3. Text with no attacker activity", "status=no_behaviors",
                   "4. Follow-up", "get_state(thread_id=", "Conversation history kept",
                   "5. Refusal", "refused: defensive use only",
                   "6. Evaluation results", "hit@1=0.500", "Groq requests made by this demo run: 0"):
        assert marker in out, marker
    assert "T9999 in final report: False" in out


def test_force_bad_mapping_flag_reaches_scenarios_1_and_4(capsys):
    assert run_demo.main(["--scenario", "1", "4", "--force-bad-mapping", "--no-messages"]) == 0
    out = capsys.readouterr().out
    scenario_1 = out.split("4. Follow-up")[0]
    # T9999 planted on the first Mapper pass, rejected by the Validator, then the loop back
    assert scenario_1.count("[node] mapper ") == 2
    assert "4. Follow-up" in out and "Conversation history kept" in out


def _result_file(path, command, f1):
    path.write_text(json.dumps({
        "command": command, "groq_calls": 3,
        "results": {"b1": {"rows_done": 2, "metrics": {
            "strict": {"micro": {"precision": f1, "recall": f1, "f1": f1}},
            "parent": {"micro": {"f1": f1}}, "hallucination": {"rate": 0.0}}}},
    }), encoding="utf-8")


def test_results_scenario_prefers_the_newest_merged_file(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(run_demo.config, "EVAL_RESULTS_DIR", tmp_path)
    _result_file(tmp_path / "eval_20261204-084257.json", "python -m eval.run_eval --rows 8", 0.25)
    _result_file(tmp_path / "merged_20261205-100000.json", "python -m eval.merge_results old", 0.4)
    _result_file(tmp_path / "merged_20261205-120000.json", "python -m eval.merge_results a b c d", 0.6)
    run_demo.main(["--scenario", "6"])
    out = capsys.readouterr().out
    assert "merged_20261205-120000.json" in out and "0.600" in out
    assert "eval_20261204-084257.json" not in out and "merged_20261205-100000.json" not in out


def test_results_scenario_falls_back_to_eval_files(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(run_demo.config, "EVAL_RESULTS_DIR", tmp_path)
    _result_file(tmp_path / "eval_20261204-084257.json", "python -m eval.run_eval --rows 8", 0.25)
    run_demo.main(["--scenario", "6"])
    assert "eval_20261204-084257.json" in capsys.readouterr().out


def test_results_scenario_without_files(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(run_demo.config, "EVAL_RESULTS_DIR", tmp_path)
    run_demo.main(["--scenario", "6"])
    assert "No eval results yet" in capsys.readouterr().out
