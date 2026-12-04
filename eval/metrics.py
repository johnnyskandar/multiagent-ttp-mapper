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

Validator metrics (B3, and B2 where they apply), counted per mapping, not per unique ID:
- Hallucinated-ID rate before the Validator: Mapper first-pass proposals whose ID is not an
  active technique / all first-pass proposals.
- Hallucinated-ID rate after the Validator: the same over accepted mappings.
- Evidence validity: accepted mappings whose evidence quote occurs in the row text / all
  accepted mappings. Same check as tools/quote.py: whitespace folded, case-sensitive.
B2 has no Validator and no quotes: "before" is its raw ID list, "after" and evidence are "n/a".
"""

from collections.abc import Iterable, Mapping

from attack_mapper.tools.quote import normalize_whitespace

LEVELS = ("strict", "parent")
NA = "n/a"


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


def quote_found(quote: str | None, text: str | None) -> bool:
    """tools/quote.py's check: the whitespace-folded quote occurs in the whitespace-folded text."""
    if not isinstance(quote, str) or not isinstance(text, str):
        return False
    folded = normalize_whitespace(quote)
    return bool(folded) and folded in normalize_whitespace(text)


def annotate_mappings(mappings: Iterable[Mapping], text: str, valid_ids: Iterable[str], quotes: bool) -> list[dict]:
    """Per-mapping records {behavior_index, technique_id, evidence_quote, active[, quote_found]}."""
    valid = normalize_ids(valid_ids)
    out = []
    for m in mappings:
        tid = str(m.get("technique_id", "")).strip().upper()
        rec = {"behavior_index": m.get("behavior_index"), "technique_id": tid,
               "evidence_quote": m.get("evidence_quote"), "active": tid in valid}
        if quotes:
            rec["quote_found"] = quote_found(m.get("evidence_quote"), text)
        out.append(rec)
    return out


def _flag_rate(records: list[dict], flag: str, bad_when: bool) -> dict:
    total = len(records)
    count = sum(1 for r in records if bool(r.get(flag)) is bad_when)
    return {"count": count, "total": total, "rate": _ratio(count, total)}


def validator_metrics(system: str, per_row: Iterable[Mapping]) -> dict:
    """Hallucination before and after the Validator and evidence validity, from annotated rows.

    Uses only the per-row records (first_pass, accepted, predicted, hallucinated), so shards can
    be merged and re-scored without the ATT&CK index.
    """
    rows = list(per_row)
    if system == "b3":
        first = [m for r in rows for m in r.get("first_pass") or []]
        accepted = [m for r in rows for m in r.get("accepted") or []]
        before = _flag_rate(first, "active", False)
        after = _flag_rate(accepted, "active", False)
        evidence = _flag_rate(accepted, "quote_found", True)
        return {
            "hallucination_before_validator": {"hallucinated": before["count"], "proposals": before["total"], "rate": before["rate"]},
            "hallucination_after_validator": {"hallucinated": after["count"], "accepted": after["total"], "rate": after["rate"]},
            "evidence_validity": {"found": evidence["count"], "quotes": evidence["total"], "rate": evidence["rate"]},
        }
    if system == "b2":
        bad = sum(len(r.get("hallucinated") or []) for r in rows)
        total = sum(len(normalize_ids(r.get("predicted"))) for r in rows)
        return {
            "hallucination_before_validator": {"hallucinated": bad, "proposals": total, "rate": _ratio(bad, total)},
            "hallucination_after_validator": NA,  # no Validator
            "evidence_validity": NA,  # B2 returns IDs only, no quotes
        }
    return {"hallucination_before_validator": NA, "hallucination_after_validator": NA, "evidence_validity": NA}


def hallucination_from_rows(per_row: Iterable[Mapping]) -> dict:
    """The aggregate() hallucination block, recomputed from per-row "hallucinated" lists."""
    rows = list(per_row)
    bad = sum(len(r.get("hallucinated") or []) for r in rows)
    total = sum(len(normalize_ids(r.get("predicted"))) for r in rows)
    return {"hallucinated": bad, "predicted": total, "rate": _ratio(bad, total)}


def round_metrics(value, digits: int = 4):
    """Round every float inside a nested dict/list, for printing and saving."""
    if isinstance(value, float):
        return round(value, digits)
    if isinstance(value, dict):
        return {k: round_metrics(v, digits) for k, v in value.items()}
    if isinstance(value, list):
        return [round_metrics(v, digits) for v in value]
    return value
