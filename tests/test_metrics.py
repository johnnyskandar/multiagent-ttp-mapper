import pytest

from eval.metrics import aggregate, hallucinated_ids, normalize_ids, prf, round_metrics


def test_normalize_upper_strip_dedupe_and_skip_junk():
    assert normalize_ids([" t1566.001", "T1566.001", "", None, 5]) == {"T1566.001"}
    assert normalize_ids(None) == set()


def test_strict_exact_match_only():
    out = prf(["T1566.001", "T1059.001"], ["T1566.001", "T1486"])
    assert (out["tp"], out["fp"], out["fn"]) == (1, 1, 1)
    assert out["precision"] == 0.5 and out["recall"] == 0.5 and out["f1"] == 0.5


def test_parent_level_accepts_parent_and_sibling():
    assert prf(["T1566"], ["T1566.001"], "strict")["tp"] == 0
    assert prf(["T1566"], ["T1566.001"], "parent")["tp"] == 1
    assert prf(["T1566.002"], ["T1566.001"], "parent")["f1"] == 1.0


def test_parent_level_collapses_duplicates():
    out = prf(["T1003.001", "T1003.002"], ["T1003"], "parent")
    assert (out["tp"], out["fp"], out["fn"]) == (1, 0, 0)


def test_empty_prediction_and_empty_gold():
    assert prf([], ["T1486"]) == {"tp": 0, "fp": 0, "fn": 1, "precision": 0.0, "recall": 0.0, "f1": 0.0}
    assert prf([], [])["f1"] == 0.0


def test_bad_level_raises():
    with pytest.raises(ValueError):
        prf(["T1"], ["T1"], "family")


def test_hallucinated_ids_are_not_in_the_active_catalog():
    assert hallucinated_ids(["T9999", "t1566", "bad", "T1066"], ["T1566", "T1486"]) == ["BAD", "T1066", "T9999"]


def test_aggregate_micro_macro_and_hallucination():
    rows = [
        {"predicted": ["T1566.001"], "gold": ["T1566.001"]},          # perfect
        {"predicted": ["T9999", "T1059.001"], "gold": ["T1059"]},     # parent hit, one fake ID
    ]
    out = aggregate(rows, valid_ids=["T1566.001", "T1059", "T1059.001"])
    assert out["n"] == 2
    assert out["strict"]["tp"] == 1 and out["strict"]["fp"] == 2 and out["strict"]["fn"] == 1
    assert out["strict"]["micro"]["precision"] == pytest.approx(1 / 3)
    assert out["strict"]["macro"]["recall"] == pytest.approx(0.5)
    assert out["parent"]["micro"]["recall"] == 1.0
    assert out["hallucination"] == {"hallucinated": 1, "predicted": 3, "rate": pytest.approx(1 / 3)}


def test_aggregate_without_catalog_has_no_hallucination_and_handles_no_rows():
    out = aggregate([])
    assert out["n"] == 0 and "hallucination" not in out
    assert out["strict"]["micro"] == {"precision": 0.0, "recall": 0.0, "f1": 0.0}


def test_round_metrics_nested():
    assert round_metrics({"a": [1 / 3, {"b": 2 / 3}], "c": "x"}) == {"a": [0.3333, {"b": 0.6667}], "c": "x"}
