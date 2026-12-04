"""Retrieval evaluation for the technique index: hit@k and recall@k, strict and parent-level.

OWNER: P2. P4's run_eval.py calls recall_at_k(); the CLI runs it on eval/data/labeled.jsonl.

Input rows: {"query": str, "gold_ids": list[str]}, extra keys ignored (format in
docs/report_notes.md, "Labeled eval data format").

Per row, with top = the first k retrieved technique IDs:
- hit@k: 1 if any gold ID is in top, else 0.
- recall@k: the fraction of the row's gold IDs that are in top.
Strict compares IDs exactly. Parent-level also accepts the parent of a gold sub-technique
(gold T1566.001 matches T1566.001 or T1566). Each metric is averaged over rows.

Usage (from the repo root):
    python -m eval.recall_at_k [--data eval/data/labeled.jsonl] [--ks 1 5 10]
"""

import argparse
import json
import re
import sys
from collections.abc import Callable, Iterable
from datetime import datetime
from pathlib import Path

from attack_mapper import config

DEFAULT_KS = (1, 5, 10)
DEFAULT_DATA = config.EVAL_DATA_DIR / "labeled.jsonl"
_TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")

SearchFn = Callable[[str, int], list[dict]]


def _parent(tid: str) -> str:
    return tid.split(".")[0]


def validate_rows(rows: Iterable[dict]) -> list[dict]:
    """Rows with upper-cased, de-duplicated gold IDs. Raises ValueError naming the bad row (1-based)."""
    clean = []
    for n, row in enumerate(rows, start=1):
        if not isinstance(row, dict):
            raise ValueError(f"row {n}: expected an object, got {type(row).__name__}")
        query = row.get("query")
        gold = row.get("gold_ids")
        if not isinstance(query, str) or not query.strip():
            raise ValueError(f"row {n}: 'query' must be a non-empty string")
        if not isinstance(gold, list) or not gold:
            raise ValueError(f"row {n}: 'gold_ids' must be a non-empty list")
        ids = [g.strip().upper() if isinstance(g, str) else g for g in gold]
        bad = [g for g in ids if not isinstance(g, str) or not _TECHNIQUE_ID.match(g)]
        if bad:
            raise ValueError(f"row {n}: not ATT&CK technique IDs: {bad}")
        clean.append({"query": query, "gold_ids": list(dict.fromkeys(ids))})
    return clean


def load_rows(path: Path) -> list[dict]:
    """Read a JSONL file of rows. Blank lines are skipped; bad JSON raises ValueError with its line number."""
    rows = []
    with Path(path).open(encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_no}: invalid JSON: {exc.msg}") from exc
    return rows


def _first_rank(top: list[str], targets: set[str]) -> int | None:
    return next((i for i, tid in enumerate(top, start=1) if tid in targets), None)


def _found(gold: list[str], top: list[str], parent_level: bool) -> int:
    hits = set(top)
    return sum(1 for g in gold if g in hits or (parent_level and _parent(g) in hits))


def recall_at_k(rows: Iterable[dict], ks: Iterable[int] = DEFAULT_KS, *, search: SearchFn | None = None) -> dict:
    """hit@k and recall@k, strict and parent-level, over rows of {"query", "gold_ids"}.

    One search per row with k = max(ks). A search that raises counts as a miss and is listed
    in "errors". `search` defaults to rag.retrievers.search_techniques (needs chroma_db).
    """
    if search is None:
        from attack_mapper.rag.retrievers import search_techniques as search
    ks = sorted({int(k) for k in ks})
    if not ks or ks[0] < 1:
        raise ValueError("ks must be positive integers")
    rows = validate_rows(rows)

    per_query, errors = [], []
    sums = {name: {k: 0.0 for k in ks} for name in ("hit_strict", "hit_parent", "recall_strict", "recall_parent")}
    for row in rows:
        gold = row["gold_ids"]
        try:
            top = [str(r["id"]).upper() for r in search(row["query"], max(ks))]
        except Exception as exc:
            errors.append({"query": row["query"], "error": f"{type(exc).__name__}: {exc}"})
            top = []
        for k in ks:
            head = top[:k]
            strict = _found(gold, head, parent_level=False)
            parent = _found(gold, head, parent_level=True)
            sums["hit_strict"][k] += strict > 0
            sums["hit_parent"][k] += parent > 0
            sums["recall_strict"][k] += strict / len(gold)
            sums["recall_parent"][k] += parent / len(gold)
        per_query.append({
            "query": row["query"],
            "gold_ids": gold,
            "top_ids": top,
            "strict_rank": _first_rank(top, set(gold)),
            "parent_rank": _first_rank(top, set(gold) | {_parent(g) for g in gold}),
        })

    n = len(rows)
    metrics = {name: {k: round(total / n, 4) if n else 0.0 for k, total in by_k.items()} for name, by_k in sums.items()}
    return {
        "n": n,
        "ks": ks,
        "hit_at_k": {"strict": metrics["hit_strict"], "parent": metrics["hit_parent"]},
        "recall_at_k": {"strict": metrics["recall_strict"], "parent": metrics["recall_parent"]},
        "per_query": per_query,
        "errors": errors,
    }


def format_table(result: dict) -> str:
    lines = [f"n = {result['n']} queries, {len(result['errors'])} search error(s)",
             f"{'k':>4}  {'hit strict':>10}  {'hit parent':>10}  {'recall strict':>13}  {'recall parent':>13}"]
    for k in result["ks"]:
        lines.append(
            f"{k:>4}  {result['hit_at_k']['strict'][k]:>10.4f}  {result['hit_at_k']['parent'][k]:>10.4f}  "
            f"{result['recall_at_k']['strict'][k]:>13.4f}  {result['recall_at_k']['parent'][k]:>13.4f}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None, *, search: SearchFn | None = None, results_dir: Path | None = None) -> int:
    parser = argparse.ArgumentParser(description="Retrieval hit@k and recall@k on labeled behavior sentences.")
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA, help="JSONL file of {query, gold_ids} rows")
    parser.add_argument("--ks", type=int, nargs="+", default=list(DEFAULT_KS), help="cutoffs, default 1 5 10")
    args = parser.parse_args(argv)

    if not args.data.exists():
        print(f"No labeled data at {args.data}; nothing to evaluate.")
        return 0

    result = recall_at_k(load_rows(args.data), args.ks, search=search)
    command = "python -m eval.recall_at_k" + ("".join(f" {a}" for a in (argv if argv is not None else sys.argv[1:])))
    stamp = datetime.now()
    out_dir = Path(results_dir or config.EVAL_RESULTS_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"recall_at_k_{stamp:%Y%m%d-%H%M%S}.json"
    payload = {
        "command": command,
        "date": stamp.isoformat(timespec="seconds"),
        "data_path": str(args.data),
        "attack_version": config.ATTACK_VERSION,
        "embedding_model": config.EMBEDDING_MODEL,
        **result,
    }
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"Command: {command}")
    print(format_table(result))
    print(f"Saved: {out_path}")
    return 0


if __name__ == "__main__":
    from attack_mapper.utils.console import use_utf8_console

    use_utf8_console()
    raise SystemExit(main())
