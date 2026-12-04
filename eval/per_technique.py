"""Per-technique recall from a saved eval/results/eval_*.json file (no model, no index).

OWNER: P4. For the "worst techniques" table in the report.

For every gold technique ID with at least --min-support rows, recall = rows where that ID was
predicted / rows where it is gold (strict). The worst --top techniques per system are saved
with the command to eval/results/per_technique_<timestamp>.json.

Usage (from the repo root):
    python -m eval.per_technique eval/results/eval_<timestamp>.json [--min-support 10] [--top 5]
"""

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from attack_mapper import config


def per_technique(per_row: list[dict], min_support: int = 10) -> list[dict]:
    support: dict[str, int] = defaultdict(int)
    hits: dict[str, int] = defaultdict(int)
    for row in per_row:
        predicted = {p.upper() for p in row.get("predicted", [])}
        for gold in {g.upper() for g in row.get("gold", [])}:
            support[gold] += 1
            hits[gold] += gold in predicted
    table = [
        {"technique_id": tid, "support": n, "hits": hits[tid], "recall": round(hits[tid] / n, 4)}
        for tid, n in support.items() if n >= min_support
    ]
    return sorted(table, key=lambda r: (r["recall"], -r["support"], r["technique_id"]))


def main(argv: list[str] | None = None, *, results_dir: Path | None = None, names: dict | None = None) -> int:
    parser = argparse.ArgumentParser(description="Worst techniques by recall from a saved eval run.")
    parser.add_argument("eval_file", type=Path)
    parser.add_argument("--min-support", type=int, default=10)
    parser.add_argument("--top", type=int, default=5)
    args = parser.parse_args(argv)

    saved = json.loads(args.eval_file.read_text(encoding="utf-8"))
    if names is None:
        from attack_mapper.tools.attack_index import lookup_technique_id

        names = {}
        lookup = lambda tid: names.setdefault(tid, lookup_technique_id(tid).get("name"))  # noqa: E731
    else:
        lookup = names.get
    out = {}
    for system in ("b1", "b2", "b3"):
        rows = saved.get("results", {}).get(system, {}).get("per_row")
        if not rows:
            continue
        table = per_technique(rows, args.min_support)
        out[system] = {
            "rows": len(rows), "techniques_with_support": len(table),
            "worst": [{**r, "name": lookup(r["technique_id"])} for r in table[: args.top]],
        }
    command = "python -m eval.per_technique" + "".join(f" {a}" for a in (argv if argv is not None else sys.argv[1:]))
    stamp = datetime.now()
    out_dir = Path(results_dir or config.EVAL_RESULTS_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"per_technique_{stamp:%Y%m%d-%H%M%S}.json"
    payload = {"command": command, "date": stamp.isoformat(timespec="seconds"), "source_file": str(args.eval_file),
               "min_support": args.min_support, "results": out}
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Command: {command}")
    for system, res in out.items():
        print(f"{system}: {res['techniques_with_support']} techniques with >= {args.min_support} rows (of {res['rows']} rows)")
        for r in res["worst"]:
            print(f"  {r['technique_id']:<10} {str(r['name'])[:40]:<40} recall {r['recall']:.3f} ({r['hits']}/{r['support']})")
    print(f"Saved: {path}")
    return 0


if __name__ == "__main__":
    from attack_mapper.utils.console import use_utf8_console

    use_utf8_console()
    raise SystemExit(main())
