"""A provider error on one planted-error case is recorded as that case's execution error (P4 test)."""

from attack_mapper.state import Mapping
from eval import planted_errors
from eval.planted_errors import PlantedCase, evaluate_cases


def _case(expected=None):
    mapping = Mapping(behavior_index=0, technique_id="T1566.001", technique_name="x",
                      evidence_quote="The actor sent mail.", confidence=1.0, reasoning="r")
    return PlantedCase(1, "The actor sent mail.", "The actor sent mail.", mapping, expected)


def test_provider_error_is_a_case_error_and_the_run_continues(monkeypatch):
    calls = {"n": 0}

    def validator(state):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("Error code: 400 tool_use_failed")
        return {"rejections": [], "accepted_mappings": [state.proposals[0]]}

    monkeypatch.setattr(planted_errors, "validator_node", validator)
    result = evaluate_cases([_case(), _case()])
    assert result["case_errors"] == 1 and "tool_use_failed" in result["outcomes"][0]["error"]
    assert result["clean"] == {"rejected": 0, "evaluated": 1, "false_rejection_rate": 0.0}
    assert result["cases_attempted"] == 2 and result["stopped"] is None
