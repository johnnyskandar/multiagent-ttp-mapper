"""Build eval/data/labeled.jsonl from ATT&CK procedure examples (`uses` relationships).

OWNER: P4. Uses rag/stix_loader.py only (the STIX bundle is not parsed again here).

Row format (docs/report_notes.md, "Labeled eval data format"), one JSON object per line:
    {"query": "<procedure sentence>", "gold_ids": ["T1566.001"], "split": "test",
     "row_id": "u00042", "source_names": ["APT29"]}
`query` and `gold_ids` are what eval/recall_at_k.py and eval/planted_errors.py read; the other
keys are extra and ignored by them.

Filters, in order:
1. The target technique and the source object (group, malware, tool, campaign) are active.
2. The technique ID is an active technique in the bundle (no revoked or deprecated ID).
3. The cleaned text is between --min-chars and --max-chars (default 60 to 400) and does not
   contain a technique ID itself (that would give the answer away).
4. Identical sentences (whitespace-insensitive) are merged into one row and their technique
   IDs become one gold set.
Split: rows are sorted by text, shuffled with random.Random(--seed), and the first
--test-fraction of them are "test", the rest "dev". Same bundle + same arguments = same file.

Leakage: these sentences are never indexed (rag/build_index.py indexes only technique and
mitigation text; tests/test_retrievers.py checks it).

Usage (from the repo root):
    python -m eval.build_dataset [--seed 548] [--test-fraction 0.2] [--out eval/data/labeled.jsonl]
"""

import argparse
import json
import random
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

from attack_mapper import config
from attack_mapper.rag import stix_loader as sl

DEFAULT_OUT = config.EVAL_DATA_DIR / "labeled.jsonl"
DEFAULT_SEED = 548
DEFAULT_TEST_FRACTION = 0.2
MIN_CHARS = 60
MAX_CHARS = 400
SOURCE_TYPES = {"intrusion-set", "malware", "tool", "campaign"}
_ID_IN_TEXT = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def _key(text: str) -> str:
    return " ".join(text.split())


def build_rows(
    bundle: dict,
    *,
    seed: int = DEFAULT_SEED,
    test_fraction: float = DEFAULT_TEST_FRACTION,
    min_chars: int = MIN_CHARS,
    max_chars: int = MAX_CHARS,
) -> tuple[list[dict], dict]:
    """Return (rows in output order, counts of what each filter removed)."""
    if not 0 < test_fraction < 1:
        raise ValueError("test_fraction must be between 0 and 1")
    active = {t["id"] for t in sl.build_technique_records(bundle) if not t["deprecated"]}
    dropped: Counter = Counter()
    merged: dict[str, dict] = {}
    for rel in sl.iter_uses_relationships(bundle):
        text = _key(rel["text"])
        if rel["technique_deprecated"] or rel["source_deprecated"]:
            dropped["deprecated_technique_or_source"] += 1
            continue
        if rel["source_type"] not in SOURCE_TYPES:
            dropped["other_source_type"] += 1
            continue
        if rel["technique_id"] not in active:
            dropped["inactive_technique_id"] += 1
            continue
        if not min_chars <= len(text) <= max_chars:
            dropped["length"] += 1
            continue
        if _ID_IN_TEXT.search(text):
            dropped["technique_id_in_text"] += 1
            continue
        row = merged.setdefault(text, {"query": text, "gold_ids": set(), "source_names": set()})
        row["gold_ids"].add(rel["technique_id"])
        if rel["source_name"]:
            row["source_names"].add(rel["source_name"])

    rows = [
        {"query": r["query"], "gold_ids": sorted(r["gold_ids"]), "source_names": sorted(r["source_names"])}
        for r in sorted(merged.values(), key=lambda r: r["query"])
    ]
    random.Random(seed).shuffle(rows)
    n_test = round(len(rows) * test_fraction)
    out = []
    for n, row in enumerate(rows):
        out.append({
            "query": row["query"],
            "gold_ids": row["gold_ids"],
            "split": "test" if n < n_test else "dev",
            "row_id": f"u{n:05d}",
            "source_names": row["source_names"],
        })
    counts = {
        "rows": len(out),
        "test": n_test,
        "dev": len(out) - n_test,
        "multi_label_rows": sum(1 for r in out if len(r["gold_ids"]) > 1),
        "distinct_gold_ids": len({g for r in out for g in r["gold_ids"]}),
        "dropped": dict(sorted(dropped.items())),
    }
    return out, counts


def write_rows(rows: list[dict], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def load_split(path: Path, split: str | None = None, limit: int | None = None) -> list[dict]:
    """Rows of the JSONL file in file order, optionally one split and the first `limit` rows."""
    rows = []
    with Path(path).open(encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            row = json.loads(line)
            if split is None or row.get("split") == split:
                rows.append(row)
                if limit is not None and len(rows) >= limit:
                    break
    return rows


def main(argv: list[str] | None = None, *, bundle: dict | None = None, results_dir: Path | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the labeled procedure-example dataset.")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--test-fraction", type=float, default=DEFAULT_TEST_FRACTION)
    parser.add_argument("--min-chars", type=int, default=MIN_CHARS)
    parser.add_argument("--max-chars", type=int, default=MAX_CHARS)
    args = parser.parse_args(argv)

    bundle = bundle if bundle is not None else sl.load_bundle()
    rows, counts = build_rows(
        bundle, seed=args.seed, test_fraction=args.test_fraction,
        min_chars=args.min_chars, max_chars=args.max_chars,
    )
    write_rows(rows, args.out)

    command = "python -m eval.build_dataset" + "".join(f" {a}" for a in (argv if argv is not None else sys.argv[1:]))
    stamp = datetime.now()
    out_dir = Path(results_dir or config.EVAL_RESULTS_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = out_dir / f"dataset_{stamp:%Y%m%d-%H%M%S}.json"
    payload = {
        "command": command, "date": stamp.isoformat(timespec="seconds"), "out": str(args.out),
        "attack_version": config.ATTACK_VERSION, "seed": args.seed, "test_fraction": args.test_fraction,
        "min_chars": args.min_chars, "max_chars": args.max_chars, **counts,
    }
    manifest.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Command: {command}")
    print(f"Wrote {counts['rows']} rows ({counts['test']} test, {counts['dev']} dev) to {args.out}")
    print(f"Dropped: {counts['dropped']}")
    print(f"Saved: {manifest}")
    return 0


if __name__ == "__main__":
    from attack_mapper.utils.console import use_utf8_console

    use_utf8_console()
    raise SystemExit(main())
