"""Offline test for eval/run_cisa.py (conftest fakes every agent LLM and retrieval)."""

import json

import pytest

from eval import llm_budget, run_cisa
from eval.llm_budget import BudgetExceeded


@pytest.fixture(autouse=True)
def tmp_ledger(tmp_path, monkeypatch):
    monkeypatch.setattr(llm_budget, "LEDGER_PATH", tmp_path / "groq_calls.jsonl")


def test_runs_every_excerpt_through_run_report_and_saves_scores(tmp_path):
    assert run_cisa.main(["--yes"], results_dir=tmp_path, valid_ids={"T1566", "T1190"}) == 0
    saved = json.loads(next(tmp_path.glob("cisa_*.json")).read_text(encoding="utf-8"))
    assert saved["argv"][:3] == ["python", "-m", "eval.run_cisa"] and saved["reports_done"] == 5
    names = {r["name"] for r in saved["reports"]}
    assert names == {"akira", "bianlian", "black_basta", "blacksuit", "scattered_spider"}
    for r in saved["reports"]:
        assert r["gold"] and set(r["strict"]) == {"tp", "fp", "fn", "precision", "recall", "f1"}
    assert "strict" in saved["summary"] and saved["groq_calls"] == 0


def test_budget_stop_keeps_finished_reports(tmp_path):
    from attack_mapper.run import run_report

    calls = {"n": 0}

    def limited(text, thread):
        calls["n"] += 1
        if calls["n"] > 2:
            raise BudgetExceeded("limit")
        return run_report(text, thread)

    run_cisa.main(["--yes"], run=limited, results_dir=tmp_path, valid_ids=set())
    saved = json.loads(next(tmp_path.glob("cisa_*.json")).read_text(encoding="utf-8"))
    assert saved["reports_done"] == 2 and "BudgetExceeded" in saved["stopped"]
