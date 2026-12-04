"""eval/merge_results.py: shards merged give the same metrics as one run (offline)."""

import json

import pytest

from eval import merge_results, run_eval

VALID = {"T1566.001", "T1105"}


def _data(tmp_path, n=6):
    path = tmp_path / "labeled.jsonl"
    rows = [{"row_id": f"r{i}", "query": f"Row {i}: the actor emailed staff a Word file.",
             "gold_ids": ["T1566.001" if i % 2 == 0 else "T1105"], "split": "test"} for i in range(n)]
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


def _predictors():
    def b1(text):  # always T1566.001: right on even rows only
        return {"predicted": ["T1566.001"], "error": None}

    def b3(text):
        n = int(text.split()[1].rstrip(":"))
        bad = [{"behavior_index": 1, "technique_id": "T9999", "evidence_quote": "invented"}] if n % 3 == 0 else []
        good = {"behavior_index": 0, "technique_id": "T1566.001", "evidence_quote": "emailed staff a Word file."}
        return {"predicted": ["T1566.001"], "status": "complete", "error": None,
                "first_pass": [good, *bad], "accepted": [good]}

    return {"b1": b1, "b3": b3}


def _run(tmp_path, data, *args):
    out_dir = tmp_path / "res"
    before = set(out_dir.glob("eval_*.json")) if out_dir.exists() else set()
    run_eval.main(["--data", str(data), "--systems", "b1", "b3", "--yes", *args],
                  results_dir=out_dir, predictors=_predictors(), valid_ids=VALID)
    (new,) = set(out_dir.glob("eval_*.json")) - before
    renamed = new.with_name(f"shard_{'_'.join(args)}.json")  # same-second runs would collide
    new.rename(renamed)
    return renamed


def test_merged_shards_equal_a_single_run(tmp_path):
    data = _data(tmp_path)
    full = json.loads(_run(tmp_path, data, "--rows", "6").read_text(encoding="utf-8"))
    shards = [_run(tmp_path, data, "--rows", "2", "--offset", str(o)) for o in (4, 0, 2)]  # any order
    out = tmp_path / "merged.json"
    assert merge_results.main([str(p) for p in shards] + ["--out", str(out)]) == 0
    merged = json.loads(out.read_text(encoding="utf-8"))
    for name in ("b1", "b3"):
        assert merged["results"][name]["metrics"] == full["results"][name]["metrics"], name
        assert [r["position"] for r in merged["results"][name]["per_row"]] == list(range(6))
    v = merged["results"]["b3"]["metrics"]["validator"]
    assert v["hallucination_before_validator"]["hallucinated"] == 2  # rows 0 and 3
    assert merged["coverage"] == {"rows": 6, "first": 0, "last": 5, "gaps": [], "duplicates": {}}
    assert [s["row_range"] for s in merged["sources"]] == [[0, 1], [2, 3], [4, 5]]
    assert all("eval.run_eval" in s["command"] and "--offset" in s["command"] for s in merged["sources"])
    assert "eval.merge_results" in merged["command"]


def test_gaps_overlaps_and_mismatched_settings_are_reported(tmp_path, capsys):
    data = _data(tmp_path)
    a = _run(tmp_path, data, "--rows", "3", "--offset", "0")
    b = _run(tmp_path, data, "--rows", "2", "--offset", "2")  # overlaps row 2
    c = _run(tmp_path, data, "--rows", "1", "--offset", "5")  # row 4 missing
    payload = json.loads(c.read_text(encoding="utf-8"))
    payload["llm_model"] = "other-model"
    c.write_text(json.dumps(payload), encoding="utf-8")
    out = tmp_path / "merged.json"
    merge_results.main([str(a), str(b), str(c), "--out", str(out)])
    merged = json.loads(out.read_text(encoding="utf-8"))
    assert merged["coverage"]["gaps"] == [4]
    assert merged["coverage"]["duplicates"]["b3"][0]["row"] == 2
    assert merged["results"]["b3"]["rows_done"] == 5
    assert any("llm_model differs" in w for w in merged["warnings"])
    printed = capsys.readouterr().out
    assert "missing rows (gaps): [4]" in printed and "more than one shard" in printed


def test_refuses_merged_inputs_and_missing_files(tmp_path):
    merged = tmp_path / "m.json"
    merged.write_text(json.dumps({"merged": True}), encoding="utf-8")
    assert merge_results.main([str(merged)]) == 2
    assert merge_results.main([str(tmp_path / "nope.json")]) == 2
    with pytest.raises(ValueError):
        merge_results.merge([])
