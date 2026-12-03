"""Offline tests for eval/build_dataset.py on a tiny hand-made STIX bundle."""

import json

import pytest

from eval import recall_at_k
from eval.build_dataset import build_rows, load_split, main

LONG = " used a scheduled task to run its payload every day after the first login of the user."


def _technique(stix_id, tid, deprecated=False):
    obj = {
        "type": "attack-pattern", "id": stix_id, "name": f"Name {tid}",
        "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
        "x_mitre_is_subtechnique": "." in tid,
    }
    if deprecated:
        obj["x_mitre_deprecated"] = True
    return obj


def _source(stix_id, kind, name, deprecated=False):
    obj = {"type": kind, "id": stix_id, "name": name}
    if deprecated:
        obj["revoked"] = True
    return obj


def _uses(n, source, target, text):
    return {"type": "relationship", "id": f"relationship--{n}", "relationship_type": "uses",
            "source_ref": source, "target_ref": target, "description": text}


@pytest.fixture()
def bundle():
    objs = [
        _technique("attack-pattern--a", "T1053.005"),
        _technique("attack-pattern--b", "T1059.001"),
        _technique("attack-pattern--old", "T1086", deprecated=True),
        _source("intrusion-set--g", "intrusion-set", "Group A"),
        _source("malware--m", "malware", "Malware B"),
        _source("intrusion-set--dead", "intrusion-set", "Old Group", deprecated=True),
        _source("identity--x", "identity", "Some Org"),
    ]
    rels = [
        _uses(1, "intrusion-set--g", "attack-pattern--a", "Group A" + LONG),
        _uses(2, "malware--m", "attack-pattern--b", "Group A" + LONG),          # same text, second ID
        _uses(3, "intrusion-set--g", "attack-pattern--old", "Group A ran PowerShell with an old technique id here."),
        _uses(4, "intrusion-set--dead", "attack-pattern--a", "Old Group" + LONG),
        _uses(5, "identity--x", "attack-pattern--a", "Some Org" + LONG),
        _uses(6, "intrusion-set--g", "attack-pattern--b", "Too short."),
        _uses(7, "intrusion-set--g", "attack-pattern--b", "Group A used T1059.001 PowerShell (Citation: x) to run discovery scripts on many hosts."),
    ]
    rels += [_uses(100 + i, "malware--m", "attack-pattern--b", f"Malware B variant {i} executed PowerShell commands to collect host data.") for i in range(10)]
    return {"type": "bundle", "objects": objs + rels}


def test_filters_and_merges_identical_sentences(bundle):
    rows, counts = build_rows(bundle, seed=1, test_fraction=0.25)
    merged = next(r for r in rows if r["query"].startswith("Group A used a scheduled task"))
    assert merged["gold_ids"] == ["T1053.005", "T1059.001"]
    assert merged["source_names"] == ["Group A", "Malware B"]
    queries = " ".join(r["query"] for r in rows)
    assert "Old Group" not in queries and "Some Org" not in queries and "Too short" not in queries
    assert "T1059.001" not in queries
    assert counts["rows"] == 11 and counts["multi_label_rows"] == 1
    assert counts["dropped"] == {
        "deprecated_technique_or_source": 2, "length": 1, "other_source_type": 1, "technique_id_in_text": 1,
    }


def test_split_is_seeded_and_fraction_is_respected(bundle):
    a, counts = build_rows(bundle, seed=7, test_fraction=0.25)
    b, _ = build_rows(bundle, seed=7, test_fraction=0.25)
    c, _ = build_rows(bundle, seed=8, test_fraction=0.25)
    assert a == b
    assert [r["query"] for r in a] != [r["query"] for r in c]
    assert counts["test"] == round(11 * 0.25) == sum(r["split"] == "test" for r in a)
    assert [r["row_id"] for r in a] == [f"u{n:05d}" for n in range(11)]


def test_bad_fraction_raises(bundle):
    with pytest.raises(ValueError):
        build_rows(bundle, test_fraction=1.0)


def test_cli_writes_format_read_by_recall_at_k_and_a_manifest(bundle, tmp_path, capsys):
    out = tmp_path / "labeled.jsonl"
    assert main(["--out", str(out), "--seed", "3"], bundle=bundle, results_dir=tmp_path / "results") == 0
    rows = recall_at_k.load_rows(out)
    assert recall_at_k.validate_rows(rows)  # same format the existing evaluators read
    manifest = json.loads(next((tmp_path / "results").glob("dataset_*.json")).read_text(encoding="utf-8"))
    assert manifest["command"] == f"python -m eval.build_dataset --out {out} --seed 3"
    assert manifest["rows"] == len(rows)
    test_rows = load_split(out, "test", limit=2)
    assert len(test_rows) == 2 and all(r["split"] == "test" for r in test_rows)
    assert "Wrote 11 rows" in capsys.readouterr().out
