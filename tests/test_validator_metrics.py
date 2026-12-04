"""Hallucination before/after the Validator and evidence validity, on hand-computed toy cases."""

import json

from eval import run_eval
from eval.baselines import b3_predict
from eval.metrics import NA, annotate_mappings, hallucination_from_rows, quote_found, validator_metrics

VALID = {"T1566.001", "T1059.001", "T1105"}
TEXT = "The actor emailed staff a  Word file.\nThen PowerShell downloaded a loader."


def m(tid, quote, index=0):
    return {"behavior_index": index, "technique_id": tid, "evidence_quote": quote}


def test_quote_found_uses_the_quote_tool_normalization():
    assert quote_found("emailed staff a Word file.", TEXT)  # whitespace folded
    assert quote_found("file. Then PowerShell", TEXT)  # across the line break
    assert not quote_found("emailed staff a word file.", TEXT)  # case-sensitive, like tools/quote.py
    assert not quote_found("", TEXT) and not quote_found(None, TEXT)


def test_annotate_mappings_flags_inactive_ids_and_missing_quotes():
    recs = annotate_mappings([m("t1566.001", "emailed staff a Word file."), m("T9999", "invented text", 1)],
                             TEXT, VALID, quotes=True)
    assert [(r["technique_id"], r["active"], r["quote_found"]) for r in recs] == [
        ("T1566.001", True, True), ("T9999", False, False),
    ]
    assert "quote_found" not in annotate_mappings([m("T1105", "x")], TEXT, VALID, quotes=False)[0]


def test_b3_validator_metrics_toy_case():
    # Row 1: first pass T1566.001 + T9999 (bad), accepted T1566.001 with a real quote.
    # Row 2: first pass T1105 + T1036.099 (bad) + T1059.001, accepted T1105 (real) + T1059.001 (bad quote).
    rows = [
        {"first_pass": annotate_mappings([m("T1566.001", "emailed staff a Word file."), m("T9999", "q", 1)], TEXT, VALID, False),
         "accepted": annotate_mappings([m("T1566.001", "emailed staff a Word file.")], TEXT, VALID, True)},
        {"first_pass": annotate_mappings([m("T1105", "downloaded a loader."), m("T1036.099", "q", 1), m("T1059.001", "q", 2)], TEXT, VALID, False),
         "accepted": annotate_mappings([m("T1105", "downloaded a loader."), m("T1059.001", "ran a script", 2)], TEXT, VALID, True)},
    ]
    v = validator_metrics("b3", rows)
    assert v["hallucination_before_validator"] == {"hallucinated": 2, "proposals": 5, "rate": 0.4}
    assert v["hallucination_after_validator"] == {"hallucinated": 0, "accepted": 3, "rate": 0.0}
    assert v["evidence_validity"] == {"found": 2, "quotes": 3, "rate": 2 / 3}


def test_b2_and_b1_validator_metrics():
    rows = [{"predicted": ["T1566.001", "T9999"], "hallucinated": ["T9999"]}, {"predicted": ["T1105"], "hallucinated": []}]
    v = validator_metrics("b2", rows)
    assert v["hallucination_before_validator"] == {"hallucinated": 1, "proposals": 3, "rate": 1 / 3}
    assert v["hallucination_after_validator"] == NA and v["evidence_validity"] == NA
    assert set(validator_metrics("b1", rows).values()) == {NA}
    assert hallucination_from_rows(rows) == {"hallucinated": 1, "predicted": 3, "rate": 1 / 3}


def test_empty_rows_give_zero_rates_not_errors():
    v = validator_metrics("b3", [{"first_pass": [], "accepted": []}])
    assert v["hallucination_before_validator"]["rate"] == 0.0 and v["evidence_validity"]["quotes"] == 0


def test_b3_predict_returns_first_pass_and_accepted_from_the_offline_graph():
    report = "The actor emailed staff a Word file containing a malicious macro to gain initial access."
    out = b3_predict(report, force_bad_mapping=True)  # conftest fakes; the Mapper plants T9999 first
    assert [p["technique_id"] for p in out["first_pass"]] == ["T9999"]
    assert out["accepted"] and all(a["technique_id"] != "T9999" for a in out["accepted"])
    assert all(a["evidence_quote"] for a in out["accepted"])
    rec = run_eval.annotate_row({"query": report, "gold": ["T1566.001"], **out}, VALID | {"T1204.002"})
    v = validator_metrics("b3", [rec])
    assert v["hallucination_before_validator"]["rate"] == 1.0
    assert v["hallucination_after_validator"]["rate"] == 0.0
    assert v["evidence_validity"]["rate"] == 1.0


def test_run_eval_saves_per_row_first_pass_accepted_and_text(tmp_path):
    data = tmp_path / "labeled.jsonl"
    rows = [{"row_id": f"r{i}", "query": f"Row {i}: the actor emailed staff a Word file.", "gold_ids": ["T1566.001"], "split": "test"}
            for i in range(4)]
    data.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")

    def b3(text):
        return {"predicted": ["T1566.001"], "status": "complete", "error": None,
                "first_pass": [m("T1566.001", "emailed staff a Word file."), m("T9999", "made up", 1)],
                "accepted": [m("T1566.001", "emailed staff a Word file.")]}

    run_eval.main(["--data", str(data), "--rows", "2", "--offset", "1", "--systems", "b3", "--yes"],
                  results_dir=tmp_path / "res", predictors={"b3": b3}, valid_ids={"T1566.001"})
    saved = json.loads(next((tmp_path / "res").glob("eval_*.json")).read_text(encoding="utf-8"))
    assert saved["offset"] == 1 and saved["row_range"] == [1, 2]
    per_row = saved["results"]["b3"]["per_row"]
    assert [r["position"] for r in per_row] == [1, 2] and [r["row_id"] for r in per_row] == ["r1", "r2"]
    assert per_row[0]["query"].startswith("Row 1:")
    assert per_row[0]["first_pass"][1] == {"behavior_index": 1, "technique_id": "T9999",
                                          "evidence_quote": "made up", "active": False}
    assert per_row[0]["accepted"][0]["quote_found"] is True
    v = saved["results"]["b3"]["metrics"]["validator"]
    assert v["hallucination_before_validator"]["rate"] == 0.5 and v["hallucination_after_validator"]["rate"] == 0.0
