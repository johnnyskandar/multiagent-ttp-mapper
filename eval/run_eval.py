"""One command for the whole evaluation: recall@k, B1, B2 and B3 on the labeled test split.

OWNER: P4.

Order: the free parts run first (recall@k and B1, no LLM), then B2 and B3, which call Groq.
Before any Groq call the runner prints an estimate and asks for confirmation (skip with
--yes). Real Groq requests are counted (eval/llm_budget.py); --max-calls stops the LLM part
when that many requests were made, and the rows actually finished are recorded. The LLM disk
cache (LLM_CACHE=1, the default) makes a repeated run free.

Results, with the exact command and argument list, go to eval/results/eval_<timestamp>.json.

Usage (from the repo root):
    python -m eval.run_eval [--rows 20] [--offset 0] [--systems recall b1 b2 b3] [--max-calls 300] [--yes]

Sharding: --offset N --rows M takes test rows N to N+M-1 in the fixed file order of
eval/data/labeled.jsonl, so several people can each run one shard on their own Groq key.
Merge the shard files with: python -m eval.merge_results eval/results/eval_*.json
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
from eval import recall_at_k
from eval.baselines import STOP_ERRORS, b1_predict, b2_predict, b3_predict
from eval.build_dataset import DEFAULT_OUT, load_split
from eval.llm_budget import count_groq_calls, ledger_total
from eval.metrics import (
    NA,
    aggregate,
    annotate_mappings,
    hallucinated_ids,
    hallucination_from_rows,
    round_metrics,
    validator_metrics,
)

SYSTEMS = ("recall", "b1", "b2", "b3")
LLM_SYSTEMS = ("b3", "b2")  # B3 first: if the call cap stops the run, B2 is the one cut short
# Upper estimates of Groq requests per row before cache hits and backoff retries.
# B2: 2 tool-loop steps + up to 2 structured attempts. B3: Extractor 3, Mapper 3,
# Validator 3, Advisor 3, plus one Mapper/Validator retry pass of 6.
CALLS_PER_ROW = {"b2": 4, "b3": 18}


def active_ids() -> set[str]:
    from attack_mapper.tools.attack_index import lookup_technique_id, technique_ids

    ids = technique_ids()
    if isinstance(ids, dict):
        raise RuntimeError(ids["error"])
    return {tid for tid in ids if not (r := lookup_technique_id(tid))["deprecated"] and not r["revoked"]}


def estimate_calls(systems, rows: int) -> int:
    return sum(CALLS_PER_ROW[s] * rows for s in systems if s in CALLS_PER_ROW)


def _command(argv: list[str] | None) -> tuple[str, list[str]]:
    args = ["python", "-m", "eval.run_eval", *(sys.argv[1:] if argv is None else argv)]
    return (subprocess.list2cmdline(args) if os.name == "nt" else shlex.join(args)), args


def annotate_row(record: dict, valid: set[str]) -> dict:
    """Add the per-row flags the summary metrics are counted from (merge-friendly)."""
    record["hallucinated"] = hallucinated_ids(record.get("predicted"), valid)
    for key in ("first_pass", "accepted"):
        if key in record:
            record[key] = annotate_mappings(record[key], record["query"], valid, quotes=key == "accepted")
    return record


def score_rows(name: str, per_row: list[dict], valid: set[str] | None = None) -> dict:
    """aggregate() plus the Validator metrics. Without valid IDs (merging shards), the
    hallucination block is recomputed from the per-row "hallucinated" lists."""
    scored = aggregate([{"predicted": r["predicted"], "gold": r["gold"]} for r in per_row], valid)
    if valid is None:
        scored["hallucination"] = hallucination_from_rows(per_row)
    scored["validator"] = validator_metrics(name, per_row)
    return round_metrics(scored)


def run_system(name: str, rows: list[dict], predict, valid: set[str], offset: int = 0) -> dict:
    """Predict every row (stopping early on budget or long rate limit) and score them.
    Each row records its position in the split, so shards can be merged and checked."""
    per_row, stopped = [], None
    for position, row in enumerate(rows, start=offset):
        try:
            out = predict(row["query"])
        except STOP_ERRORS as exc:
            stopped = f"{type(exc).__name__}: {exc}"
            break
        record = {"position": position, "row_id": row.get("row_id"), "query": row["query"],
                  "gold": row["gold_ids"], **out}
        per_row.append(annotate_row(record, valid))
    return {
        "system": name, "rows_planned": len(rows), "rows_done": len(per_row),
        "row_errors": sum(1 for r in per_row if r.get("error")), "stopped": stopped,
        "metrics": score_rows(name, per_row, valid), "per_row": per_row,
    }


def _rate(block) -> str:
    return f"{block['rate']:.3f}" if isinstance(block, dict) else NA


def format_table(results: dict) -> str:
    lines = [
        f"{'system':<7} {'rows':>5} {'P strict':>9} {'R strict':>9} {'F1 strict':>10} "
        f"{'F1 parent':>10} {'halluc.':>8} {'h.before':>9} {'h.after':>8} {'evidence':>9}",
    ]
    for name in ("b1", "b2", "b3"):
        r = results.get(name)
        if not r:
            continue
        if not r["rows_done"]:
            lines.append(f"{name:<7} {0:>5}  not run: {(r.get('stopped') or 'no rows finished')[:90]}")
            continue
        m = r["metrics"]
        v = m.get("validator", {})
        lines.append(
            f"{name:<7} {r['rows_done']:>5} {m['strict']['micro']['precision']:>9.3f} "
            f"{m['strict']['micro']['recall']:>9.3f} {m['strict']['micro']['f1']:>10.3f} "
            f"{m['parent']['micro']['f1']:>10.3f} {m['hallucination']['rate']:>8.3f} "
            f"{_rate(v.get('hallucination_before_validator')):>9} {_rate(v.get('hallucination_after_validator')):>8} "
            f"{_rate(v.get('evidence_validity')):>9}"
        )
    rec = results.get("recall")
    if rec:
        hits = ", ".join(f"hit@{k}={rec['hit_at_k']['strict'][k]:.3f}" for k in rec["ks"])
        lines.append(f"recall@k on {rec['n']} rows (strict): {hits}")
    return "\n".join(lines)


def main(argv: list[str] | None = None, *, results_dir: Path | None = None,
         predictors: dict | None = None, valid_ids: set[str] | None = None, confirm=input) -> int:
    parser = argparse.ArgumentParser(description="Run recall@k, B1, B2 and B3 on the labeled test split.")
    parser.add_argument("--data", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--split", default="test")
    parser.add_argument("--rows", type=int, default=20, help="test rows for B1, B2 and B3 (default 20)")
    parser.add_argument("--offset", type=int, default=0,
                        help="skip this many rows of the split first, for sharding (default 0)")
    parser.add_argument("--recall-rows", type=int, default=None, help="rows for recall@k (default: whole split)")
    parser.add_argument("--systems", nargs="+", choices=SYSTEMS, default=list(SYSTEMS))
    parser.add_argument("--ks", type=int, nargs="+", default=[1, 5, 10])
    parser.add_argument("--max-calls", type=int, default=None, help="stop B2/B3 after this many Groq requests")
    parser.add_argument("--yes", action="store_true", help="do not ask before using Groq quota")
    args = parser.parse_args(argv)

    if not args.data.exists():
        print(f"No labeled data at {args.data}. Run: python -m eval.build_dataset", file=sys.stderr)
        return 2
    if args.rows < 1:
        parser.error("--rows must be positive")
    if args.offset < 0:
        parser.error("--offset must not be negative")
    command, arguments = _command(argv)
    rows = load_split(args.data, args.split, limit=args.offset + args.rows)[args.offset:]
    if not rows:
        print(f"No rows at offset {args.offset} of split {args.split!r}.", file=sys.stderr)
        return 2
    print(f"Rows {args.offset} to {args.offset + len(rows) - 1} of split {args.split!r}")
    preds = predictors or {"b1": b1_predict, "b2": b2_predict, "b3": b3_predict}
    valid = valid_ids if valid_ids is not None else active_ids()
    results: dict = {}
    groq_calls = rate_limited = 0
    print(f"Command: {command}")

    if "recall" in args.systems:
        recall_rows = load_split(args.data, args.split, limit=args.recall_rows)
        rec = recall_at_k.recall_at_k(recall_rows, args.ks, search=(predictors or {}).get("search"))
        results["recall"] = {k: v for k, v in rec.items() if k != "per_query"}
        print(f"recall@k done on {rec['n']} rows")
    if "b1" in args.systems:
        results["b1"] = run_system("b1", rows, preds["b1"], valid, args.offset)
        print(f"B1 done on {results['b1']['rows_done']} rows")

    llm_systems = [s for s in LLM_SYSTEMS if s in args.systems]
    if llm_systems:
        estimate = estimate_calls(llm_systems, len(rows))
        cap = f", capped at {args.max_calls}" if args.max_calls else ""
        print(f"{'/'.join(llm_systems).upper()} on {len(rows)} rows: up to about {estimate} Groq requests "
              f"before cache hits{cap}. Groq requests in the ledger so far: {ledger_total()}.")
        go = args.yes
        if not go:
            if not config.LLM_MODEL or not os.getenv("GROQ_API_KEY"):
                print("Set LLM_MODEL and GROQ_API_KEY before running B2/B3.", file=sys.stderr)
                return 2
            try:
                go = confirm("Run B2/B3 using Groq quota? [y/N] ").strip().lower() in {"y", "yes"}
            except (EOFError, KeyboardInterrupt):
                go = False
        if go:
            with count_groq_calls("eval.run_eval", limit=args.max_calls) as counter:
                for name in llm_systems:
                    results[name] = run_system(name, rows, preds[name], valid, args.offset)
                    print(f"{name.upper()} done on {results[name]['rows_done']} rows, Groq requests so far {counter.calls}")
            groq_calls, rate_limited = counter.calls, counter.rate_limited
        else:
            print("Skipped B2/B3.")

    stamp = datetime.now().astimezone()
    out_dir = Path(results_dir or config.EVAL_RESULTS_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"eval_{stamp:%Y%m%d-%H%M%S}.json"
    payload = {
        "command": command, "argv": arguments, "date": stamp.isoformat(timespec="seconds"),
        "data_path": str(args.data), "split": args.split, "rows_requested": args.rows,
        "offset": args.offset, "row_range": [args.offset, args.offset + len(rows) - 1],
        "attack_version": config.ATTACK_VERSION, "embedding_model": config.EMBEDDING_MODEL,
        "llm_model": config.LLM_MODEL, "llm_cache": config.LLM_CACHE, "groq_calls": groq_calls,
        "rate_limited_429": rate_limited,
        "results": results,
    }
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(format_table(results))
    print(f"Groq requests in this run: {groq_calls}")
    print(f"Saved: {path}")
    return 0


if __name__ == "__main__":
    from attack_mapper.utils.console import use_utf8_console

    use_utf8_console()
    raise SystemExit(main())
