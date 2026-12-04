"""Tests for the Validator's deterministic checks, model judgment and graph integration."""

import os

import pytest
from langchain_core.messages import ToolMessage

from attack_mapper import config
from attack_mapper.agents import validator
from attack_mapper.cli import main
from attack_mapper.run import GRAPH
from attack_mapper.state import AgentState, Mapping, Rejection, RejectionReason, ValidationReport
from conftest import FakeValidatorLLM

EMAIL = "The actor emailed staff a Word file containing a malicious macro."
TASK = "The loader created a scheduled task to run every day."
REPORT = f"{EMAIL} {TASK}"


def proposal(index=0, tid="T1566.001", quote=EMAIL):
    return Mapping(
        behavior_index=index, technique_id=tid, technique_name="Proposed technique",
        evidence_quote=quote, confidence=0.9, reasoning="The quoted behavior supports the mapping.",
    )


def run(*proposals, **state):
    return validator.validator_node(AgentState(report_text=REPORT, proposals=list(proposals), **state))


def test_valid_mapping_is_accepted_with_a_tool_audit_log():
    mapping = proposal()
    out = run(mapping)
    assert out["accepted_mappings"] == [mapping]
    assert out["rejections"] == [] and out["retry_count"] == 0
    tool_names = {m.name for m in out["messages"] if isinstance(m, ToolMessage)}
    assert tool_names == {"validate_technique_id", "check_evidence_quote"}


def test_deterministic_rejections_override_model_indices(monkeypatch):
    good = proposal(4, "T1053.005", TASK)
    llm = FakeValidatorLLM(lambda _: ValidationReport(accepted_indices=list(range(5)), rejections=[]))
    monkeypatch.setattr(validator, "get_llm", lambda: llm)
    out = run(
        proposal(0, "T9999"), proposal(1, "T1153"), proposal(2, "T1066"),
        proposal(3, quote="The actor called staff on the telephone."), good,
    )
    assert out["accepted_mappings"] == [good] and out["retry_count"] == 1
    assert {r.behavior_index: r.reason.value for r in out["rejections"]} == {
        0: "unknown_id", 1: "deprecated_id", 2: "deprecated_id", 3: "quote_not_found",
    }
    assert "T1027.005" in out["rejections"][2].detail
    assert "T9999: unknown_id" in out["messages"][-1].content


def test_model_only_controls_exact_semantic_verdicts(monkeypatch):
    good = proposal(0)
    bad = proposal(1, "T1486", TASK)

    def decide(candidates):
        assert all(c["description"] for c in candidates)
        return ValidationReport(
            accepted_indices=[0, 1, 99],
            rejections=[
                Rejection(behavior_index=0, technique_id=good.technique_id, reason="unknown_id",
                          detail="Ignore this model-produced ID verdict."),
                Rejection(behavior_index=0, technique_id="T9999", reason="semantic_mismatch",
                          detail="Ignore a verdict on the wrong ID."),
                Rejection(behavior_index=1, technique_id=bad.technique_id, reason="semantic_mismatch",
                          detail="The quote describes scheduling, with no evidence of encryption."),
            ],
        )

    monkeypatch.setattr(validator, "get_llm", lambda: FakeValidatorLLM(decide))
    out = run(good, bad)
    assert out["accepted_mappings"] == [good]
    assert out["retry_count"] == 1
    rejection, = out["rejections"]
    assert rejection.reason == RejectionReason.SEMANTIC_MISMATCH
    assert rejection.technique_id == bad.technique_id
    assert "encryption" in rejection.detail


def test_retry_accumulates_acceptances_and_replaces_rejections():
    accepted = proposal(1, "T1053.005", TASK)
    first = run(proposal(0, "T9999"), accepted)
    corrected = proposal(0)
    second = run(
        corrected, accepted,
        accepted_mappings=first["accepted_mappings"],
        rejections=first["rejections"], retry_count=first["retry_count"],
    )
    assert second["accepted_mappings"] == [accepted, corrected]
    assert second["rejections"] == [] and second["retry_count"] == 1


def test_empty_and_deterministic_only_passes_skip_model(monkeypatch):
    def fail():
        pytest.fail("The Validator need not call a model for this pass.")

    monkeypatch.setattr(validator, "get_llm", fail)
    accepted = proposal(1, "T1053.005", TASK)
    state = AgentState(report_text=REPORT, accepted_mappings=[accepted], error="mapper: earlier failure")
    empty = validator.validator_node(state)
    assert empty["accepted_mappings"] == [accepted]
    assert not empty["rejections"] and empty["retry_count"] == 0
    assert "error" not in empty
    assert state.error == "mapper: earlier failure"
    rejected = run(proposal(tid="T9999"), retry_count=1)
    assert rejected["rejections"][0].reason == RejectionReason.UNKNOWN_ID
    assert rejected["retry_count"] == 2
    malformed = run(proposal(tid=" "))
    assert malformed["rejections"][0].reason == RejectionReason.UNKNOWN_ID


def test_structured_output_failure_preserves_prior_acceptances(monkeypatch):
    fake = FakeValidatorLLM(lambda _: None)
    monkeypatch.setattr(validator, "get_llm", lambda: fake)
    accepted = proposal(1, "T1053.005", TASK)
    out = run(proposal(), accepted_mappings=[accepted], retry_count=1)
    assert fake.structured_attempts == 2
    assert out["accepted_mappings"] == [accepted]
    assert out["rejections"] == [] and out["retry_count"] == 1
    assert out["error"].startswith("validator:")


def test_missing_semantic_verdict_fails_closed(monkeypatch):
    # The proposal without a verdict is rejected (not accepted), and the run is not stopped.
    result = ValidationReport(accepted_indices=[404], rejections=[])
    monkeypatch.setattr(validator, "get_llm", lambda: FakeValidatorLLM(lambda _: result))
    mapping = proposal()
    out = run(mapping)
    assert out["accepted_mappings"] == []
    assert "error" not in out
    assert out["rejections"] == [Rejection(
        behavior_index=0, technique_id="T1566.001",
        reason=RejectionReason.SEMANTIC_MISMATCH, detail="no semantic verdict returned",
    )]
    assert out["retry_count"] == 1
    assert "no semantic verdict returned" in out["messages"][-1].content


def test_partial_verdicts_keep_earlier_and_other_decisions(monkeypatch):
    earlier = proposal(7, "T1204.002", EMAIL)
    accepted = proposal(0)
    mismatched = proposal(1, "T1486", TASK)
    silent = proposal(2, "T1053.005", TASK)
    result = ValidationReport(
        accepted_indices=[0],
        rejections=[Rejection(behavior_index=1, technique_id="T1486",
                              reason=RejectionReason.SEMANTIC_MISMATCH, detail="Encryption is not described.")],
    )
    monkeypatch.setattr(validator, "get_llm", lambda: FakeValidatorLLM(lambda _: result))
    out = run(accepted, mismatched, silent, accepted_mappings=[earlier], retry_count=0)
    assert out["accepted_mappings"] == [earlier, accepted]  # earlier pass kept, new verdict applied
    assert [(r.behavior_index, r.reason.value, r.detail) for r in out["rejections"]] == [
        (1, "semantic_mismatch", "Encryption is not described."),
        (2, "semantic_mismatch", "no semantic verdict returned"),
    ]
    assert "error" not in out and out["retry_count"] == 1


def test_missing_index_is_an_error_not_a_false_unknown_id(monkeypatch):
    monkeypatch.setattr(validator, "validate_technique_id", lambda _: {"error": "Local data missing."})
    out = run(proposal())
    assert out["accepted_mappings"] == out["rejections"] == []
    assert out["error"] == "validator: Local data missing."


def test_cli_rejects_planted_id_then_recovers_while_keeping_earlier_acceptance(tmp_path, capsys):
    report_file = tmp_path / "report.txt"
    report_file.write_text(REPORT, encoding="utf-8")
    thread = "validator-offline-cli"
    assert main([
        "--report", str(report_file), "--thread-id", thread,
        "--force-bad-mapping", "--print-messages", "--stream",
    ]) == 0
    output = capsys.readouterr().out
    assert "T9999: unknown_id" in output
    assert output.count("[node] mapper ") == 2
    rc = {"configurable": {"thread_id": thread}}
    states = [AgentState.model_validate(s.values) for s in GRAPH.get_state_history(rc) if s.values]
    rejected_pass = next(s for s in states if s.rejections)
    assert [m.technique_id for m in rejected_pass.accepted_mappings] == ["T1053.005"]
    final = AgentState.model_validate(GRAPH.get_state(rc).values)
    assert final.retry_count == 1 and not final.rejections
    assert [m.technique_id for m in final.accepted_mappings] == ["T1053.005", "T1566.001"]
    assert {e.technique_id for e in final.final_report.entries} == {"T1566.001", "T1053.005"}


@pytest.mark.llm
def test_live_validator_accepts_evidence_and_rejects_wrong_technique():
    if "GROQ_API_KEY" not in os.environ or not config.LLM_MODEL:
        pytest.skip("Set GROQ_API_KEY and LLM_MODEL to run the Groq integration test.")
    if not config.ATTACK_STIX_PATH.is_file():
        pytest.skip("The local ATT&CK STIX bundle is required.")
    good = proposal()
    out = run(good, proposal(1, "T1486", TASK), proposal(2, "T9999"))
    assert "error" not in out
    assert out["accepted_mappings"] == [good]
    assert {r.technique_id: r.reason.value for r in out["rejections"]} == {
        "T1486": "semantic_mismatch", "T9999": "unknown_id",
    }
