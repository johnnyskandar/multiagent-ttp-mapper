import json

from eval.per_technique import main, per_technique

ROWS = [
    {"gold": ["T1059"], "predicted": ["T1059"]},
    {"gold": ["T1059"], "predicted": []},
    {"gold": ["T1105", "T1059"], "predicted": ["T1105"]},
    {"gold": ["T1486"], "predicted": ["T1486"]},
]


def test_recall_per_gold_technique_sorted_worst_first_with_min_support():
    table = per_technique(ROWS, min_support=1)
    assert table[0] == {"technique_id": "T1059", "support": 3, "hits": 1, "recall": 0.3333}
    assert {r["technique_id"] for r in table} == {"T1059", "T1105", "T1486"}
    assert [r["technique_id"] for r in per_technique(ROWS, min_support=2)] == ["T1059"]


def test_cli_saves_worst_table_with_command(tmp_path, capsys):
    src = tmp_path / "eval_x.json"
    src.write_text(json.dumps({"results": {"b1": {"per_row": ROWS}}}), encoding="utf-8")
    assert main([str(src), "--min-support", "1", "--top", "2"], results_dir=tmp_path, names={"T1059": "Command"}) == 0
    saved = json.loads(next(tmp_path.glob("per_technique_*.json")).read_text(encoding="utf-8"))
    assert saved["command"].startswith("python -m eval.per_technique")
    assert saved["results"]["b1"]["worst"][0]["name"] == "Command" and len(saved["results"]["b1"]["worst"]) == 2
    assert "T1059" in capsys.readouterr().out
