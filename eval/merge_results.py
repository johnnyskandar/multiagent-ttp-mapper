"""Merge sharded eval/run_eval.py result files into one result with combined metrics.

OWNER: P4.

Each shard is one `python -m eval.run_eval --offset N --rows M ...` run, usually on a different
person's Groq key. This script joins the per-row records of each system (B1, B2, B3), drops rows
that appear in more than one shard (same position in the split), and recomputes every metric
from the joined rows with the same code as a single run (run_eval.score_rows). No model call and
no ATT&CK data are needed: the hallucination and evidence flags were stored per row by the shard.

The merged file lists every source file with its command, row range and Groq request count,
and the coverage of the split (rows covered, gaps, duplicates).

Usage (from the repo root):
    python -m eval.merge_results eval/results/eval_A.json eval/results/eval_B.json [--out FILE]
"""

import argparse
import json
import os
import shlex
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from attack_mapper import config
from eval.run_eval import format_table, score_rows

SYSTEMS = ("b1", "b2", "b3")
# Settings that must match across shards for the merged numbers to mean anything.
MUST_MATCH = ("data_path", "split", "attack_version", "embedding_model", "llm_model")


def _command(argv: list[str] | None) -> str:
    args = ["python", "-m", "eval.merge_results", *(sys.argv[1:] if argv is None else argv)]
    return subprocess.list2cmdline(args) if os.name == "nt" else shlex.join(args)


def _row_key(row: dict, fallback: int):
    if row.get("position") is not None:
        return ("position", row["position"])
    if row.get("row_id") is not None:
        return ("row_id", row["row_id"])
    return ("index", fallback)


def merge(shards: list[tuple[str, dict]]) -> dict:
    """Merge loaded shard payloads [(file name, payload)] into one result payload."""
    if not shards:
        raise ValueError("no shard files given")
    warnings = []
    for key in MUST_MATCH:
        values = {str(p.get(key)) for _, p in shards}
        if len(values) > 1:
            warnings.append(f"{key} differs between shards: {sorted(values)}")

    results: dict = {}
    duplicates: dict[str, list] = {}
    for name in SYSTEMS:
        parts = [(f, p["results"][name]) for f, p in shards if name in p.get("results", {})]
        if not parts:
            continue
        seen: dict = {}
        dup = []
        for file, part in parts:
            for i, row in enumerate(part.get("per_row", [])):
                key = _row_key(row, i)
                if key in seen:
                    dup.append({"row": key[1], "kept_from": seen[key][0], "dropped_from": file})
                    continue
                seen[key] = (file, row)
        per_row = [row for _, row in seen.values()]
        per_row.sort(key=lambda r: (r.get("position") is None, r.get("position") or 0))
        if dup:
            duplicates[name] = dup
        results[name] = {
            "system": name,
            "rows_planned": sum(part.get("rows_planned", 0) for _, part in parts),
            "rows_done": len(per_row),
            "row_errors": sum(1 for r in per_row if r.get("error")),
            "stopped": [{"file": f, "stopped": part["stopped"]} for f, part in parts if part.get("stopped")],
            "metrics": score_rows(name, per_row),
            "per_row": per_row,
        }

    positions = sorted({r["position"] for res in results.values() for r in res["per_row"] if r.get("position") is not None})
    gaps = sorted(set(range(positions[0], positions[-1] + 1)) - set(positions)) if positions else []
    recall_source = next(((f, p["results"]["recall"]) for f, p in shards if "recall" in p.get("results", {})), None)
    if recall_source:
        results["recall"] = {**recall_source[1], "source_file": recall_source[0]}
    first = shards[0][1]
    return {
        "merged": True,
        "sources": [
            {"file": f, "command": p.get("command"), "date": p.get("date"), "row_range": p.get("row_range"),
             "offset": p.get("offset"), "groq_calls": p.get("groq_calls", 0), "llm_model": p.get("llm_model")}
            for f, p in shards
        ],
        "coverage": {"rows": len(positions), "first": positions[0] if positions else None,
                     "last": positions[-1] if positions else None, "gaps": gaps, "duplicates": duplicates},
        "warnings": warnings,
        **{key: first.get(key) for key in MUST_MATCH},
        "llm_cache": first.get("llm_cache"),
        "groq_calls": sum(p.get("groq_calls", 0) for _, p in shards),
        "rate_limited_429": sum(p.get("rate_limited_429", 0) for _, p in shards),
        "results": results,
    }


def main(argv: list[str] | None = None, *, results_dir: Path | None = None) -> int:
    parser = argparse.ArgumentParser(description="Merge sharded eval/run_eval.py result files.")
    parser.add_argument("files", nargs="+", type=Path, help="eval_*.json shard files")
    parser.add_argument("--out", type=Path, default=None, help="output file (default eval/results/merged_<time>.json)")
    args = parser.parse_args(argv)

    shards = []
    for path in args.files:
        if not path.exists():
            print(f"No such file: {path}", file=sys.stderr)
            return 2
        payload = json.loads(path.read_text(encoding="utf-8"))
        if payload.get("merged"):
            print(f"{path} is already a merged file; pass the shard files instead.", file=sys.stderr)
            return 2
        shards.append((path.name, payload))
    shards.sort(key=lambda s: (s[1].get("offset") or 0, s[0]))

    stamp = datetime.now().astimezone()
    merged = merge(shards)
    merged = {"command": _command(argv), "date": stamp.isoformat(timespec="seconds"), **merged}
    out = args.out or Path(results_dir or config.EVAL_RESULTS_DIR) / f"merged_{stamp:%Y%m%d-%H%M%S}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(merged, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    cov = merged["coverage"]
    print(f"Merged {len(shards)} shard(s): rows {cov['first']} to {cov['last']}, {cov['rows']} rows")
    for warning in merged["warnings"]:
        print(f"WARNING: {warning}")
    if cov["gaps"]:
        print(f"WARNING: missing rows (gaps): {cov['gaps'][:20]}{' ...' if len(cov['gaps']) > 20 else ''}")
    for name, dup in cov["duplicates"].items():
        print(f"WARNING: {name}: {len(dup)} row(s) in more than one shard, kept the first")
    print(format_table(merged["results"]))
    print(f"Groq requests across shards: {merged['groq_calls']}")
    print(f"Saved: {out}")
    return 0


if __name__ == "__main__":
    from attack_mapper.utils.console import use_utf8_console

    use_utf8_console()
    raise SystemExit(main())
