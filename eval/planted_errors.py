"""Measure Validator catch rates on seeded corruptions of correct mappings."""

import argparse
import json
import os
import random
import shlex
import subprocess
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from itertools import islice
from pathlib import Path

from attack_mapper import config
from attack_mapper.agents.common import RateLimitWaitTooLong
from attack_mapper.agents.validator import TOOL_STEPS, validator_node
from attack_mapper.state import AgentState, Behavior, Mapping, RejectionReason
from attack_mapper.tools.attack_index import lookup_technique_id, technique_ids
from attack_mapper.tools.quote import make_quote_checker

DEFAULT_DATA = config.EVAL_DATA_DIR / "labeled.jsonl"
DEFAULT_SEED = 0


@dataclass(frozen=True)
class PlantedCase:
    row: int
    behavior: str
    report_text: str
    proposal: Mapping
    expected_reason: RejectionReason | None = None
    semantic_label: str | None = None


def _catalog() -> dict[str, dict]:
    ids = technique_ids()
    if isinstance(ids, dict):
        raise ValueError(ids["error"])
    return {tid: lookup_technique_id(tid) for tid in ids}


def _text(row: dict, key: str, default: str | None = None) -> str:
    value = row.get(key, default)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} must be a non-empty string")
    return value


def _clean_case(row: dict, number: int, active: dict[str, dict]) -> tuple[PlantedCase, set[str]]:
    if not isinstance(row, dict):
        raise ValueError("expected a JSON object")
    sentence = _text(row, "query")
    report = _text(row, "report_text", sentence)
    quote = _text(row, "evidence_quote", sentence)
    labels = row.get("gold_ids")
    if not isinstance(labels, list) or not labels or not all(isinstance(label, str) for label in labels):
        raise ValueError("gold_ids must contain at least one active ATT&CK ID")
    gold_ids = [tid.upper() for tid in labels]
    if any(tid not in active for tid in gold_ids):
        raise ValueError("all gold_ids must be active exact ATT&CK technique IDs")
    if not make_quote_checker(report).invoke({"quote": quote})["found"]:
        raise ValueError("the correct evidence_quote must occur in report_text")
    primary = active[gold_ids[0]]
    mapping = Mapping(
        behavior_index=0, technique_id=primary["id"], technique_name=primary["name"],
        evidence_quote=quote, confidence=1.0, reasoning="Labeled evaluation example.",
    )
    return PlantedCase(number, sentence, report, mapping), set(gold_ids)


def _semantic_negative(row: dict, gold: set[str], active: dict[str, dict], rng: random.Random) -> tuple[dict, str]:
    if "semantic_mismatch_id" in row:
        tid = _text(row, "semantic_mismatch_id").upper()
        if tid not in active or tid in gold:
            raise ValueError("semantic_mismatch_id must be an active technique outside gold_ids")
        return active[tid], "provided"

    parents = {active[tid]["parent_id"] for tid in gold}
    tactics = {tactic for tid in gold for tactic in active[tid]["tactics"]}
    choices = [
        record for record in active.values()
        if record["parent_id"] not in parents
        and record["tactics"] and tactics.isdisjoint(record["tactics"])
    ]
    if not choices:
        raise ValueError("no active technique has a distinct parent and disjoint tactics")
    return rng.choice(choices), "heuristic"


def _variant(
    clean: PlantedCase, reason: RejectionReason, changes: dict, semantic_label: str | None = None,
) -> PlantedCase:
    return PlantedCase(
        clean.row, clean.behavior, clean.report_text, clean.proposal.model_copy(update=changes),
        reason, semantic_label,
    )


def plant_errors(rows: Iterable[dict], *, seed: int = DEFAULT_SEED, limit: int | None = None) -> list[PlantedCase]:
    """Return a clean control and one variant per rejection reason for each selected row."""
    if limit is not None and limit < 1:
        raise ValueError("limit must be positive")
    selected = list(rows if limit is None else islice(rows, limit))
    if not selected:
        return []
    records = _catalog()
    historical = [record for record in records.values() if record["deprecated"] or record["revoked"]]
    active = {tid: record for tid, record in records.items() if not (record["deprecated"] or record["revoked"])}
    absent = [f"T{n:04d}" for n in range(9000, 10000) if f"T{n:04d}" not in records]
    if not active or not historical or not absent:
        raise ValueError("ATT&CK catalog must have active, historical and unused technique IDs")

    rng = random.Random(seed)
    cases = []
    for number, row in enumerate(selected, start=1):
        try:
            clean, gold = _clean_case(row, number, active)
            wrong, label = _semantic_negative(row, gold, active, rng)
        except ValueError as exc:
            raise ValueError(f"row {number}: {exc}") from exc
        retired = rng.choice(historical)
        checker = make_quote_checker(clean.report_text)
        fabricated = f"Fabricated evaluation evidence {rng.getrandbits(64):016x}."
        while checker.invoke({"quote": fabricated})["found"]:
            fabricated = f"Fabricated evaluation evidence {rng.getrandbits(64):016x}."
        cases.extend([
            clean,
            _variant(clean, RejectionReason.UNKNOWN_ID, {
                "technique_id": rng.choice(absent), "technique_name": "Unknown technique",
            }),
            _variant(clean, RejectionReason.DEPRECATED_ID, {
                "technique_id": retired["id"], "technique_name": retired["name"],
            }),
            _variant(clean, RejectionReason.QUOTE_NOT_FOUND, {"evidence_quote": fabricated}),
            _variant(clean, RejectionReason.SEMANTIC_MISMATCH, {
                "technique_id": wrong["id"], "technique_name": wrong["name"],
            }, label),
        ])
    return cases


def estimate_groq_calls(cases: Iterable[PlantedCase]) -> int:
    """Upper bound on logical calls before caching and provider retries."""
    semantic_passes = sum(
        case.expected_reason in {None, RejectionReason.SEMANTIC_MISMATCH} for case in cases
    )
    return semantic_passes * (TOOL_STEPS + 2)


def _rate(hits: int, total: int) -> float | None:
    return hits / total if total else None


def evaluate_cases(cases: list[PlantedCase]) -> dict:
    """Run the real Validator and count observed reasons separately from failures."""
    counts = {reason.value: {"caught": 0, "evaluated": 0} for reason in RejectionReason}
    clean = {"rejected": 0, "evaluated": 0}
    outcomes = []
    stopped = None
    for case in cases:
        try:
            update = validator_node(AgentState(
                report_text=case.report_text, behaviors=[Behavior(index=0, sentence=case.behavior)],
                proposals=[case.proposal],
            ))
        except RateLimitWaitTooLong:
            stopped = "Groq Retry-After exceeded the configured wait cap."
            break
        except Exception as exc:  # a provider error on one case is that case's execution error
            update = {"rejections": [], "accepted_mappings": [], "error": f"{type(exc).__name__}: {exc}"[:300]}
        rejection = next(iter(update["rejections"]), None)
        actual = rejection.reason.value if rejection else None
        error = update.get("error")
        if not error and not (rejection or update["accepted_mappings"]):
            error = "Validator returned no verdict."
        expected = case.expected_reason.value if case.expected_reason else None
        if not error:
            if expected is None:
                clean["evaluated"] += 1
                clean["rejected"] += int(actual is not None)
            else:
                counts[expected]["evaluated"] += 1
                counts[expected]["caught"] += int(actual == expected)
        outcomes.append({
            "row": case.row, "technique_id": case.proposal.technique_id,
            "expected_reason": expected, "actual_reason": actual,
            "semantic_label": case.semantic_label, "error": error,
        })

    for count in counts.values():
        count["catch_rate"] = _rate(count["caught"], count["evaluated"])
    caught = sum(count["caught"] for count in counts.values())
    evaluated = sum(count["evaluated"] for count in counts.values())
    return {
        "cases_planned": len(cases),
        "cases_attempted": len(outcomes) + int(stopped is not None),
        "case_errors": sum(outcome["error"] is not None for outcome in outcomes),
        "stopped": stopped,
        "by_reason": counts,
        "overall": {"caught": caught, "evaluated": evaluated, "catch_rate": _rate(caught, evaluated)},
        "clean": {**clean, "false_rejection_rate": _rate(clean["rejected"], clean["evaluated"])},
        "outcomes": outcomes,
    }


def _rows(path: Path) -> Iterable[dict]:
    with path.open(encoding="utf-8-sig") as fd:
        for number, line in enumerate(fd, start=1):
            if line.strip():
                try:
                    yield json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"invalid JSON on line {number}: {exc.msg}") from exc


def main(argv: list[str] | None = None, *, results_dir: Path | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA, help="labeled JSONL input")
    parser.add_argument("--limit", type=int, help="number of input rows before planting errors")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="seed for deterministic corruptions")
    args = parser.parse_args(argv)
    try:
        cases = plant_errors(_rows(args.data), seed=args.seed, limit=args.limit)
    except (OSError, ValueError) as exc:
        print(f"Cannot prepare evaluation: {exc}", file=sys.stderr)
        return 2
    if not cases:
        print("No labeled rows to evaluate.")
        return 0

    estimated_calls = estimate_groq_calls(cases)
    print(f"{len(cases)} cases, up to {estimated_calls} Groq calls before caching and provider retries.", flush=True)
    if not config.LLM_MODEL or "GROQ_API_KEY" not in os.environ:
        print("Set LLM_MODEL and GROQ_API_KEY before running the evaluation.", file=sys.stderr)
        return 2
    try:
        confirmed = input("Run the evaluation using Groq quota? [y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        confirmed = ""
    if confirmed not in {"y", "yes"}:
        print("Evaluation cancelled.")
        return 0

    result = evaluate_cases(cases)
    arguments = ["python", "-m", "eval.planted_errors", *(sys.argv[1:] if argv is None else argv)]
    command = subprocess.list2cmdline(arguments) if os.name == "nt" else shlex.join(arguments)
    stamp = datetime.now().astimezone()
    output = results_dir or config.EVAL_RESULTS_DIR
    output.mkdir(parents=True, exist_ok=True)
    path = output / f"planted_errors_{stamp:%Y%m%d-%H%M%S-%f}.json"
    payload = {
        "command": command, "argv": arguments, "date": stamp.isoformat(timespec="seconds"),
        "data_path": str(args.data), "attack_version": config.ATTACK_VERSION,
        "model": config.LLM_MODEL, "seed": args.seed, "limit": args.limit,
        "estimated_groq_calls": estimated_calls, **result,
    }
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for reason, metrics in result["by_reason"].items():
        print(f"{reason}: {metrics['caught']}/{metrics['evaluated']} caught")
    print(f"Overall catch rate: {result['overall']['catch_rate']}")
    print(f"False rejection rate: {result['clean']['false_rejection_rate']}")
    if result["stopped"]:
        print(result["stopped"])
    print(f"Saved: {path}")
    return int(bool(result["stopped"] or result["case_errors"]))


if __name__ == "__main__":
    from attack_mapper.utils.console import use_utf8_console

    use_utf8_console()
    raise SystemExit(main())
