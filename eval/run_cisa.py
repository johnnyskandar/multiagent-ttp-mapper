"""Run the full graph (B3) on the CISA demo excerpts and score each against its truth file.

OWNER: P4.

Each data/cisa/<name>.txt goes through run.run_report() on a fresh thread. The predicted IDs
(final_report.entries) are compared with <name>.truth.json, the IDs the advisory itself lists,
with eval/metrics.py. Groq requests are counted and capped like eval/run_eval.py. Results and
the exact command go to eval/results/cisa_<timestamp>.json.

Usage (from the repo root):
    python -m eval.run_cisa [--names akira bianlian] [--max-calls 130] [--yes]
"""

import argparse
import json
import os
import sys
import uuid
from datetime import datetime
from pathlib import Path

from attack_mapper import config
from eval.baselines import STOP_ERRORS
from eval.cisa import cisa_reports
from eval.llm_budget import count_groq_calls
from eval.metrics import aggregate, prf, round_metrics
from eval.run_eval import _command


def run_one(report, run) -> dict:
    state = run(report.text, f"eval-cisa-{report.name}-{uuid.uuid4().hex[:6]}")
    entries = state.final_report.entries if state.final_report else []
    predicted = sorted({e.technique_id.upper() for e in entries})
    return {
        "name": report.name, "source": report.source, "gold": report.gold_ids, "predicted": predicted,
        "status": state.status.value, "error": state.error, "behaviors": len(state.behaviors),
        "unmapped_behaviors": len(state.final_report.unmapped_behaviors) if state.final_report else None,
        "retry_count": state.retry_count,
        "strict": round_metrics(prf(predicted, report.gold_ids, "strict")),
        "parent": round_metrics(prf(predicted, report.gold_ids, "parent")),
        "final_report": state.final_report.model_dump() if state.final_report else None,
    }


def main(argv: list[str] | None = None, *, run=None, results_dir: Path | None = None,
         valid_ids: set[str] | None = None, confirm=input) -> int:
    parser = argparse.ArgumentParser(description="Full graph on the CISA demo excerpts, scored against truth files.")
    parser.add_argument("--names", nargs="+", default=None, help="excerpt names (default: all)")
    parser.add_argument("--max-calls", type=int, default=None)
    parser.add_argument("--yes", action="store_true")
    args = parser.parse_args(argv)

    reports = [r for r in cisa_reports() if args.names is None or r.name in args.names]
    if run is None:
        from attack_mapper.run import run_report

        def run(text, thread):  # raise, so STOP_ERRORS still stop the run
            return run_report(text, thread, catch_errors=False)
    if valid_ids is None:
        from eval.run_eval import active_ids

        valid_ids = active_ids()
    command, arguments = _command(argv)
    command = command.replace("eval.run_eval", "eval.run_cisa")
    arguments[2] = "eval.run_cisa"
    print(f"Command: {command}\n{len(reports)} excerpts, about 16 to 25 Groq requests each before cache hits.")
    if not args.yes:
        if not os.getenv("GROQ_API_KEY"):
            print("Set GROQ_API_KEY first.", file=sys.stderr)
            return 2
        try:
            if confirm("Run using Groq quota? [y/N] ").strip().lower() not in {"y", "yes"}:
                print("Cancelled.")
                return 0
        except (EOFError, KeyboardInterrupt):
            return 0

    rows, stopped = [], None
    with count_groq_calls("eval.run_cisa", limit=args.max_calls) as counter:
        for report in reports:
            try:
                rows.append(run_one(report, run))
            except STOP_ERRORS as exc:
                stopped = f"{type(exc).__name__}: {exc} (before {report.name})"
                break
            except Exception as exc:  # e.g. Groq 400 tool_use_failed raised out of the graph
                rows.append({"name": report.name, "source": report.source, "gold": report.gold_ids, "predicted": [],
                             "status": "exception", "error": f"{type(exc).__name__}: {exc}"[:300],
                             "strict": round_metrics(prf([], report.gold_ids, "strict")),
                             "parent": round_metrics(prf([], report.gold_ids, "parent"))})
            r = rows[-1]
            print(f"{r['name']:<17} status={r['status']:<22} strict F1={r['strict']['f1']:.2f} "
                  f"parent F1={r['parent']['f1']:.2f} predicted={r['predicted']} (Groq requests so far {counter.calls})")

    summary = round_metrics(aggregate([{"predicted": r["predicted"], "gold": r["gold"]} for r in rows], valid_ids))
    stamp = datetime.now().astimezone()
    out_dir = Path(results_dir or config.EVAL_RESULTS_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"cisa_{stamp:%Y%m%d-%H%M%S}.json"
    payload = {
        "command": command, "argv": arguments, "date": stamp.isoformat(timespec="seconds"),
        "attack_version": config.ATTACK_VERSION, "llm_model": config.LLM_MODEL, "llm_cache": config.LLM_CACHE,
        "groq_calls": counter.calls, "rate_limited_429": counter.rate_limited,
        "reports_planned": len(reports), "reports_done": len(rows), "stopped": stopped,
        "summary": summary, "reports": rows,
    }
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    s = summary["strict"]["micro"]
    print(f"Micro over {len(rows)} excerpts: strict P/R/F1 {s['precision']:.3f}/{s['recall']:.3f}/{s['f1']:.3f}, "
          f"parent F1 {summary['parent']['micro']['f1']:.3f}")
    if stopped:
        print(f"Stopped: {stopped}")
    print(f"Groq requests in this run: {counter.calls} (429 retries {counter.rate_limited})\nSaved: {path}")
    return 0


if __name__ == "__main__":
    from attack_mapper.utils.console import use_utf8_console

    use_utf8_console()
    raise SystemExit(main())
