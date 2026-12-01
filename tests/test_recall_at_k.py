"""Tests for eval/recall_at_k.py. Offline with a fake search, plus one real-index test that
skips when chroma_db is missing (no Groq call)."""

import json

import pytest

from attack_mapper import config
from eval.recall_at_k import load_rows, main, recall_at_k, validate_rows

# Ranked IDs the fake search returns per query.
RANKINGS = {
    "first": ["T1566.001", "T1204.002", "T1105"],
    "fifth": ["T1105", "T1204.002", "T1059", "T1053", "T1486", "T1003"],
    "tenth": ["T1001", "T1002", "T1003", "T1005", "T1006", "T1007", "T1008", "T1010", "T1011", "T1486"],
    "parent only": ["T1566", "T1204.002"],
    "sibling": ["T1566.002", "T1204.002"],
    "two gold": ["T1053.005", "T1105", "T1003.001"],
}


def fake_search(query: str, k: int) -> list[dict]:
    if query == "boom":
        raise RuntimeError("index down")
    return [{"id": tid} for tid in RANKINGS.get(query, [])[:k]]


def _run(rows, ks=(1, 5, 10)):
    return recall_at_k(rows, ks, search=fake_search)


def test_strict_hits_at_rank_1_5_10_and_miss_beyond_cutoff():
    rows = [
        {"query": "first", "gold_ids": ["T1566.001"]},
        {"query": "fifth", "gold_ids": ["T1486"]},
        {"query": "tenth", "gold_ids": ["T1486"]},
        {"query": "first", "gold_ids": ["T1190"]},
    ]
    r = _run(rows)
    assert r["n"] == 4 and r["ks"] == [1, 5, 10]
    assert r["hit_at_k"]["strict"] == {1: 0.25, 5: 0.5, 10: 0.75}
    assert [q["strict_rank"] for q in r["per_query"]] == [1, 5, 10, None]


def test_parent_level_accepts_parent_but_not_sibling():
    rows = [{"query": "parent only", "gold_ids": ["T1566.001"]}, {"query": "sibling", "gold_ids": ["T1566.001"]}]
    r = _run(rows)
    assert r["hit_at_k"]["strict"][10] == 0.0
    assert r["hit_at_k"]["parent"] == {1: 0.5, 5: 0.5, 10: 0.5}
    assert [q["parent_rank"] for q in r["per_query"]] == [1, None]


def test_recall_is_fraction_of_gold_found_and_hit_is_any_gold():
    rows = [{"query": "two gold", "gold_ids": ["T1053.005", "T1003.001", "T1059.001"]}]
    r = _run(rows, ks=(1, 3))
    assert r["hit_at_k"]["strict"] == {1: 1.0, 3: 1.0}
    assert r["recall_at_k"]["strict"] == {1: round(1 / 3, 4), 3: round(2 / 3, 4)}
    assert r["recall_at_k"]["parent"] == r["recall_at_k"]["strict"]


def test_recall_averages_over_rows():
    rows = [
        {"query": "two gold", "gold_ids": ["T1053.005", "T1105"]},  # 1/2 at k=1, 2/2 at k=2
        {"query": "first", "gold_ids": ["T1566.001"]},  # 1/1
    ]
    assert _run(rows, ks=(1, 2))["recall_at_k"]["strict"] == {1: 0.75, 2: 1.0}


def test_ids_are_case_insensitive_and_deduplicated():
    r = _run([{"query": "first", "gold_ids": ["t1566.001", "T1566.001"]}], ks=(1,))
    assert r["per_query"][0]["gold_ids"] == ["T1566.001"]
    assert r["recall_at_k"]["strict"] == {1: 1.0}


def test_search_error_is_a_miss_and_listed():
    r = _run([{"query": "boom", "gold_ids": ["T1486"]}, {"query": "first", "gold_ids": ["T1566.001"]}], ks=(1,))
    assert r["hit_at_k"]["strict"] == {1: 0.5}
    assert r["errors"] == [{"query": "boom", "error": "RuntimeError: index down"}]


@pytest.mark.parametrize(
    "row",
    [{"gold_ids": ["T1486"]}, {"query": " ", "gold_ids": ["T1486"]}, {"query": "q", "gold_ids": []},
     {"query": "q", "gold_ids": ["M1017"]}, {"query": "q", "gold_ids": "T1486"}, "not an object"],
)
def test_invalid_rows_raise_with_row_number(row):
    with pytest.raises(ValueError, match="row 2"):
        validate_rows([{"query": "ok", "gold_ids": ["T1486"]}, row])


def test_bad_ks_raise():
    with pytest.raises(ValueError):
        _run([{"query": "first", "gold_ids": ["T1566.001"]}], ks=(0, 5))


def test_load_rows_skips_blank_lines_and_reports_bad_json(tmp_path):
    good = tmp_path / "good.jsonl"
    good.write_text('{"query": "first", "gold_ids": ["T1566.001"], "report_id": "aa23"}\n\n', encoding="utf-8")
    assert load_rows(good) == [{"query": "first", "gold_ids": ["T1566.001"], "report_id": "aa23"}]
    bad = tmp_path / "bad.jsonl"
    bad.write_text('{"query": "first", "gold_ids": ["T1566.001"]}\n{oops\n', encoding="utf-8")
    with pytest.raises(ValueError, match="bad.jsonl:2"):
        load_rows(bad)


def test_cli_missing_data_exits_cleanly(tmp_path, capsys):
    missing = tmp_path / "labeled.jsonl"
    assert main(["--data", str(missing)], results_dir=tmp_path / "results") == 0
    assert f"No labeled data at {missing}" in capsys.readouterr().out
    assert not (tmp_path / "results").exists()


def test_cli_prints_and_saves_results_with_command(tmp_path, capsys):
    data = tmp_path / "labeled.jsonl"
    data.write_text(
        '{"query": "first", "gold_ids": ["T1566.001"]}\n{"query": "parent only", "gold_ids": ["T1566.001"]}\n',
        encoding="utf-8",
    )
    argv = ["--data", str(data), "--ks", "1", "5"]
    assert main(argv, search=fake_search, results_dir=tmp_path / "results") == 0

    out = capsys.readouterr().out
    assert "hit strict" in out and "recall parent" in out
    saved = list((tmp_path / "results").glob("recall_at_k_*.json"))
    assert len(saved) == 1
    payload = json.loads(saved[0].read_text(encoding="utf-8"))
    assert payload["command"] == "python -m eval.recall_at_k " + " ".join(argv)
    assert payload["attack_version"] == config.ATTACK_VERSION and payload["embedding_model"] == config.EMBEDDING_MODEL
    assert payload["hit_at_k"]["strict"] == {"1": 0.5, "5": 0.5}
    assert payload["hit_at_k"]["parent"] == {"1": 1.0, "5": 1.0}


@pytest.mark.skipif(not config.CHROMA_DIR.exists(), reason="chroma_db missing; run python -m attack_mapper.rag.build_index")
def test_real_index_hand_picked_queries():
    rows = [
        {"query": "The actor dumped credentials from LSASS process memory.", "gold_ids": ["T1003.001"]},
        {"query": "The attackers encrypted files on the victim's systems and demanded a ransom.", "gold_ids": ["T1486"]},
    ]
    r = recall_at_k(rows, (1, 5))
    assert r["errors"] == []
    assert r["hit_at_k"]["strict"] == {1: 1.0, 5: 1.0}
    for metric in ("hit_at_k", "recall_at_k"):
        for k in (1, 5):
            assert r[metric]["parent"][k] >= r[metric]["strict"][k]
