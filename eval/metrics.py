"""Mapping metrics: precision, recall, F1 (strict and parent level) and hallucinated-ID rate.

OWNER: P4. Used by eval/run_eval.py and demo/run_demo.py. Pure Python, no model, no data files.

Definitions, per row (one report or one sentence):
- predicted and gold are sets of technique IDs, normalized to upper case, duplicates removed.
- Strict: IDs must match exactly (T1566.001 != T1566).
- Parent: every ID is reduced to its parent technique first (T1566.001 -> T1566), then the
  sets are compared. A sibling sub-technique (T1566.002 for gold T1566.001) counts as a
  parent-level hit.
- tp = |predicted & gold|, fp = |predicted - gold|, fn = |gold - predicted|.
- precision = tp / (tp + fp), recall = tp / (tp + fn), F1 = harmonic mean. A ratio with a
  zero denominator is reported as 0.0 for one row; micro averages use summed counts.
- Hallucinated ID: a predicted ID that is not an active ATT&CK technique ID (unknown,
  malformed, revoked or deprecated). Rate = hallucinated predictions / all predictions.
"""

from collections.abc import Iterable, Mapping

LEVELS = ("strict", "parent")


def normalize_ids(ids: Iterable[str] | None) -> set[str]:
    """Upper-cased, stripped, de-duplicated IDs; empty strings and non-strings are skipped."""
    return {i.strip().upper() for i in (ids or []) if isinstance(i, str) and i.strip()}


def parent_id(tid: str) -> str:
    return tid.split(".")[0]


def _at_level(ids: set[str], level: str) -> set[str]:
    if level not in LEVELS:
        raise ValueError(f"level must be one of {LEVELS}, got {level!r}")
    return {parent_id(i) for i in ids} if level == "parent" else set(ids)


def _ratio(num: float, den: float) -> float:
    return num / den if den else 0.0


def _f1(precision: float, recall: float) -> float:
    return _ratio(2 * precision * recall, precision + recall)


def prf(predicted: Iterable[str] | None, gold: Iterable[str] | None, level: str = "strict") -> dict:
    """Counts and precision/recall/F1 for one row at the given level."""
    pred = _at_level(normalize_ids(predicted), level)
    ref = _at_level(normalize_ids(gold), level)
    tp, fp, fn = len(pred & ref), len(pred - ref), len(ref - pred)
    precision, recall = _ratio(tp, tp + fp), _ratio(tp, tp + fn)
    return {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": _f1(precision, recall)}


def hallucinated_ids(predicted: Iterable[str] | None, valid_ids: Iterable[str]) -> list[str]:
    """Predicted IDs (sorted) that are not in valid_ids (the active ATT&CK technique IDs)."""
    valid = normalize_ids(valid_ids)
    return sorted(i for i in normalize_ids(predicted) if i not in valid)


def aggregate(rows: Iterable[Mapping], valid_ids: Iterable[str] | None = None) -> dict:
    """Micro and macro P/R/F1 at both levels over rows of {"predicted": [...], "gold": [...]}.

    Micro sums tp/fp/fn over rows; macro averages the per-row values. When valid_ids is
    given, the hallucinated-ID rate is added: hallucinated predictions / all predictions.
    """
    rows = list(rows)
    out: dict = {"n": len(rows)}
    for level in LEVELS:
        per_row = [prf(r.get("predicted"), r.get("gold"), level) for r in rows]
        tp, fp, fn = (sum(p[k] for p in per_row) for k in ("tp", "fp", "fn"))
        micro_p, micro_r = _ratio(tp, tp + fp), _ratio(tp, tp + fn)
        n = len(per_row)
        out[level] = {
            "tp": tp, "fp": fp, "fn": fn,
            "micro": {"precision": micro_p, "recall": micro_r, "f1": _f1(micro_p, micro_r)},
            "macro": {k: _ratio(sum(p[k] for p in per_row), n) for k in ("precision", "recall", "f1")},
        }
    if valid_ids is not None:
        valid = normalize_ids(valid_ids)
        total = sum(len(normalize_ids(r.get("predicted"))) for r in rows)
        bad = sum(len(hallucinated_ids(r.get("predicted"), valid)) for r in rows)
        out["hallucination"] = {"hallucinated": bad, "predicted": total, "rate": _ratio(bad, total)}
    return out


def round_metrics(value, digits: int = 4):
    """Round every float inside a nested dict/list, for printing and saving."""
    if isinstance(value, float):
        return round(value, digits)
    if isinstance(value, dict):
        return {k: round_metrics(v, digits) for k, v in value.items()}
    if isinstance(value, list):
        return [round_metrics(v, digits) for v in value]
    return value
