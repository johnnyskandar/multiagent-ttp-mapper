"""Offline planted-error tests that run the actual Validator with a fake chat model."""

import json

import pytest

from attack_mapper.agents import validator
from attack_mapper.agents.common import RateLimitWaitTooLong
from attack_mapper.state import Rejection, RejectionReason, ValidationReport
from eval import planted_errors as planted
from conftest import FakeValidatorLLM

QUOTE = "The actor emailed a malicious attachment."
ROW = {"query": QUOTE, "gold_ids": ["t1566.001"]}


@pytest.fixture
def catalog(monkeypatch):
    techniques = {
        "T1566.001": ("Spearphishing Attachment", "initial-access", False),
        "T1486": ("Data Encrypted for Impact", "impact", False),
        "T1053.005": ("Scheduled Task", "execution", False),
        "T1066": ("Indicator Removal from Tools", "defense-evasion", True),
        "T1153": ("Source", "persistence", True),
    }
    records = {
        tid: {"id": tid, "name": name, "tactics": [tactic], "deprecated": retired,
              "revoked": tid == "T1066", "parent_id": tid.split(".")[0]}
        for tid, (name, tactic, retired) in techniques.items()
    }
    monkeypatch.setattr(planted, "technique_ids", lambda: tuple(sorted(records)))
    monkeypatch.setattr(planted, "lookup_technique_id", records.__getitem__)
    return records


def _classify(candidates):
    accepted = []
    rejected = []
    for candidate in candidates:
        index = candidate["behavior_index"]
        tid = candidate["technique_id"]
        if tid == "T1566.001":
            accepted.append(index)
        else:
            rejected.append(Rejection(
                behavior_index=index, technique_id=tid, reason=RejectionReason.SEMANTIC_MISMATCH,
                detail="The report describes a malicious email attachment.",
            ))
    return ValidationReport(accepted_indices=accepted, rejections=rejected)


def test_seeded_cases_have_one_intended_error_and_limit_is_by_row(catalog):
    cases = planted.plant_errors([ROW, ROW], seed=7, limit=1)
    assert cases == planted.plant_errors([ROW], seed=7)
    assert cases != planted.plant_errors([ROW], seed=9)
    control, fake, historical, quote, semantic = cases
    assert control.expected_reason is None
    assert fake.expected_reason == RejectionReason.UNKNOWN_ID and fake.proposal.technique_id not in catalog
    assert historical.expected_reason == RejectionReason.DEPRECATED_ID
    assert catalog[historical.proposal.technique_id]["deprecated"]
    assert quote.expected_reason == RejectionReason.QUOTE_NOT_FOUND
    assert quote.proposal.evidence_quote not in quote.report_text
    assert quote.proposal.technique_id == control.proposal.technique_id
    assert semantic.expected_reason == RejectionReason.SEMANTIC_MISMATCH
    assert semantic.semantic_label == "heuristic"
    assert semantic.proposal.evidence_quote == control.proposal.evidence_quote == QUOTE
    assert catalog[semantic.proposal.technique_id]["tactics"] != catalog["T1566.001"]["tactics"]
    assert all(case.report_text == QUOTE for case in cases)
    assert planted.estimate_groq_calls(cases) == 2 * (validator.TOOL_STEPS + 2)


def test_optional_multi_sentence_report_and_curated_negative_are_supported(catalog):
    text = f"The investigation continued. {QUOTE} The logs were retained."
    row = {**ROW, "report_text": text, "evidence_quote": "emailed a malicious attachment",
           "semantic_mismatch_id": "t1486"}
    cases = planted.plant_errors([row])
    assert cases[0].proposal.evidence_quote == row["evidence_quote"]
    assert cases[-1].proposal.technique_id == "T1486" and cases[-1].semantic_label == "provided"
    assert all(case.report_text == text for case in cases)


@pytest.mark.parametrize("override", [
    {"gold_ids": ["T9999"]},
    {"gold_ids": ["T1066"]},
    {"evidence_quote": "Absent from the report."},
    {"semantic_mismatch_id": "T1566.001"},
])
def test_invalid_clean_labels_fail_before_evaluation(catalog, override):
    with pytest.raises(ValueError, match="row 1:"):
        planted.plant_errors([{**ROW, **override}])


def test_actual_validator_measures_all_four_reasons_and_clean_controls(catalog, monkeypatch):
    monkeypatch.setattr(validator, "get_llm", lambda: FakeValidatorLLM(_classify))
    result = planted.evaluate_cases(planted.plant_errors([ROW]))
    assert result["case_errors"] == 0
    assert all(count == {"caught": 1, "evaluated": 1, "catch_rate": 1.0}
               for count in result["by_reason"].values())
    assert result["overall"] == {"caught": 4, "evaluated": 4, "catch_rate": 1.0}
    assert result["clean"] == {"rejected": 0, "evaluated": 1, "false_rejection_rate": 0.0}


def test_false_rejections_and_missed_semantic_errors_are_measured(catalog, monkeypatch):
    def invert(candidates):
        candidate, = candidates
        if candidate["technique_id"] == "T1566.001":
            return ValidationReport(accepted_indices=[], rejections=[Rejection(
                behavior_index=0, technique_id="T1566.001", reason="semantic_mismatch",
                detail="Fixture disagreement.",
            )])
        return ValidationReport(accepted_indices=[0], rejections=[])

    monkeypatch.setattr(validator, "get_llm", lambda: FakeValidatorLLM(invert))
    result = planted.evaluate_cases(planted.plant_errors([ROW]))
    assert result["overall"]["catch_rate"] == 0.75
    assert result["by_reason"]["semantic_mismatch"]["catch_rate"] == 0.0
    assert result["clean"]["false_rejection_rate"] == 1.0


def test_validator_errors_are_reported_outside_metric_denominators(catalog, monkeypatch):
    monkeypatch.setattr(validator, "get_llm", lambda: FakeValidatorLLM(lambda _: None))
    result = planted.evaluate_cases(planted.plant_errors([ROW]))
    assert result["case_errors"] == 2
    assert result["overall"]["evaluated"] == 3
    assert result["by_reason"]["semantic_mismatch"]["catch_rate"] is None
    assert result["clean"]["false_rejection_rate"] is None


def test_long_rate_limit_returns_completed_cases(catalog, monkeypatch):
    def rate_limit():
        raise RateLimitWaitTooLong(120, 60)

    monkeypatch.setattr(validator, "get_llm", rate_limit)
    control, unknown, *_ = planted.plant_errors([ROW])
    result = planted.evaluate_cases([unknown, control])
    assert result["stopped"] and result["cases_attempted"] == 2
    assert result["by_reason"]["unknown_id"]["caught"] == 1
    assert result["clean"]["evaluated"] == 0


def test_cli_prints_estimate_and_needs_explicit_consent(catalog, monkeypatch, tmp_path, capsys):
    source = tmp_path / "labeled rows.jsonl"
    source.write_text(json.dumps(ROW) + "\n", encoding="utf-8")
    monkeypatch.setattr(planted.config, "LLM_MODEL", "fixture")
    monkeypatch.setenv("GROQ_API_KEY", "fixture-only")

    def decline(_):
        assert "up to 10 Groq calls" in capsys.readouterr().out
        return ""

    def unexpected_call():
        pytest.fail("The provider cannot be contacted before confirmation.")

    monkeypatch.setattr("builtins.input", decline)
    monkeypatch.setattr(validator, "get_llm", unexpected_call)
    output = tmp_path / "results"
    assert planted.main(["--data", str(source), "--limit", "1"], results_dir=output) == 0
    assert not output.exists()


def test_cli_writes_reproducible_results_after_consent(catalog, monkeypatch, tmp_path):
    source = tmp_path / "labeled rows.jsonl"
    source.write_text(json.dumps(ROW) + "\n", encoding="utf-8")
    monkeypatch.setattr(planted.config, "LLM_MODEL", "fixture")
    monkeypatch.setenv("GROQ_API_KEY", "fixture-only")
    monkeypatch.setattr("builtins.input", lambda _: "yes")
    monkeypatch.setattr(validator, "get_llm", lambda: FakeValidatorLLM(_classify))
    output = tmp_path / "results"
    args = ["--data", str(source), "--limit", "1", "--seed", "12"]
    assert planted.main(args, results_dir=output) == 0
    path, = output.glob("planted_errors_*.json")
    result = json.loads(path.read_text(encoding="utf-8"))
    assert result["seed"] == 12 and result["limit"] == 1
    assert result["argv"] == ["python", "-m", "eval.planted_errors", *args]
    assert result["command"].startswith("python -m eval.planted_errors ")
    assert result["overall"]["catch_rate"] == 1.0
