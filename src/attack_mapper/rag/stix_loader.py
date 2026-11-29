"""Parse the MITRE ATT&CK Enterprise STIX bundle into plain records.

Shared by the index builder (rag/build_index.py), the offline ID index (tools/), and the
evaluation dataset builder (eval/). Pure Python, no LLM, no network.

Verified against ATT&CK Enterprise 20.1 (see docs/report_notes.md). Differences from the
original AGENTS.md section 9.2 notes:
  - attack-pattern objects no longer carry `x_mitre_detection` (0 of 867 in 20.1). Detection
    text now lives in `x-mitre-detection-strategy` objects linked by `detects` relationships
    (strategy -> technique); each strategy lists `x_mitre_analytic_refs` pointing to
    `x-mitre-analytic` objects whose descriptions are the detection guidance. We build the
    `detection` field from those analytics.
  - Most `course-of-action` objects (224 of 268) are deprecated legacy mitigations with
    `T####` external ids. Only the 44 active ones have `M####` ids. Deprecated ones are skipped.
Run `python -m attack_mapper.rag.stix_loader` to print counts.
"""

import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from attack_mapper import config

Bundle = dict[str, Any]


def load_bundle(path: Path | str | None = None) -> Bundle:
    """Load the STIX bundle (a dict with an `objects` list). Defaults to the pinned file."""
    path = Path(path) if path else config.ATTACK_STIX_PATH
    if not path.exists():
        raise FileNotFoundError(
            f"{path} not found. Run: python scripts/fetch_attack_data.py"
        )
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def clean_stix_text(s: str) -> str:
    """Remove citation markers, markdown links, inline tags and extra whitespace (9.4 step 2)."""
    if not s:
        return ""
    s = re.sub(r"\(Citation:[^)]*\)", "", s)        # citation markers
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)  # markdown links -> link text
    s = re.sub(r"</?code>|<br\s*/?>", " ", s)       # inline tags
    s = re.sub(r"\s+", " ", s).strip()              # whitespace and newlines
    return s


def _clean_paragraphs(s: str) -> list[str]:
    """Clean each blank-line separated paragraph on its own (used for chunking)."""
    return [p for p in (clean_stix_text(part) for part in re.split(r"\n\s*\n", s or "")) if p]


def attack_id(obj: dict) -> str | None:
    """ATT&CK id (T1566.001, M1017, ...) from external_references source 'mitre-attack'."""
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def is_deprecated(obj: dict) -> bool:
    """True when the object is revoked or deprecated."""
    return bool(obj.get("revoked") or obj.get("x_mitre_deprecated"))


def _index_by_stix_id(bundle: Bundle) -> dict[str, dict]:
    return {o["id"]: o for o in bundle.get("objects", [])}


def _relationships(bundle: Bundle, rel_type: str) -> Iterator[dict]:
    for o in bundle.get("objects", []):
        if o.get("type") == "relationship" and o.get("relationship_type") == rel_type:
            yield o


def _detection_by_technique(bundle: Bundle, by_id: dict[str, dict]) -> dict[str, list[str]]:
    """technique STIX id -> list of '[Platform] analytic description' lines."""
    out: dict[str, list[str]] = {}
    for rel in _relationships(bundle, "detects"):
        strategy = by_id.get(rel.get("source_ref", ""))
        if not strategy or is_deprecated(strategy):
            continue
        lines = out.setdefault(rel.get("target_ref", ""), [])
        for ref in strategy.get("x_mitre_analytic_refs", []):
            analytic = by_id.get(ref)
            if not analytic or is_deprecated(analytic):
                continue
            text = clean_stix_text(analytic.get("description", ""))
            if text:
                platforms = ", ".join(analytic.get("x_mitre_platforms", []))
                lines.append(f"[{platforms}] {text}" if platforms else text)
    return out


def build_technique_records(bundle: Bundle) -> list[dict]:
    """One record per attack-pattern, deprecated and revoked included (flagged).

    Fields: id, name, description, description_paragraphs, tactics, platforms, detection,
    is_subtechnique, parent_id, deprecated, revoked, revoked_by, stix_id.
    """
    by_id = _index_by_stix_id(bundle)
    detection = _detection_by_technique(bundle, by_id)
    revoked_by = {
        r["source_ref"]: attack_id(by_id.get(r.get("target_ref", ""), {}))
        for r in _relationships(bundle, "revoked-by")
    }
    records = []
    for o in bundle.get("objects", []):
        if o.get("type") != "attack-pattern":
            continue
        tid = attack_id(o)
        if not tid:
            continue
        records.append(
            {
                "id": tid,
                "name": o.get("name", ""),
                "description": clean_stix_text(o.get("description", "")),
                "description_paragraphs": _clean_paragraphs(o.get("description", "")),
                "tactics": [
                    k.get("phase_name", "")
                    for k in o.get("kill_chain_phases", [])
                    if k.get("kill_chain_name") == "mitre-attack"
                ],
                "platforms": list(o.get("x_mitre_platforms", [])),
                "detection": " ".join(detection.get(o["id"], [])),
                "detection_lines": detection.get(o["id"], []),
                "is_subtechnique": bool(o.get("x_mitre_is_subtechnique", False)),
                "parent_id": tid.split(".")[0],
                "deprecated": is_deprecated(o),
                "revoked": bool(o.get("revoked", False)),
                "revoked_by": revoked_by.get(o["id"]),
                "stix_id": o["id"],
            }
        )
    return records


def build_mitigation_records(bundle: Bundle) -> list[dict]:
    """One record per (mitigation, technique) `mitigates` pair, skipping deprecated sides.

    Fields: mitigation_id, mitigation_name, technique_id, text, how_it_applies,
    mitigation_description. `text` is "{mitigation name}: {relationship description}",
    falling back to the mitigation description when the relationship has none.
    """
    by_id = _index_by_stix_id(bundle)
    records = []
    for rel in _relationships(bundle, "mitigates"):
        mit = by_id.get(rel.get("source_ref", ""))
        tech = by_id.get(rel.get("target_ref", ""))
        if not mit or not tech or is_deprecated(mit) or is_deprecated(tech) or is_deprecated(rel):
            continue
        mid, tid = attack_id(mit), attack_id(tech)
        if not mid or not tid:
            continue
        mit_desc = clean_stix_text(mit.get("description", ""))
        how = clean_stix_text(rel.get("description", "")) or mit_desc
        records.append(
            {
                "mitigation_id": mid,
                "mitigation_name": mit.get("name", ""),
                "technique_id": tid,
                "text": f"{mit.get('name', '')}: {how}",
                "how_it_applies": how,
                "mitigation_description": mit_desc,
            }
        )
    return records


def iter_uses_relationships(bundle: Bundle) -> Iterator[dict]:
    """Yield every `uses` relationship that targets a technique (procedure examples).

    No filtering besides needing a technique target: eval/build_dataset.py applies the
    9.4 step 5 filters. Fields: text (cleaned), technique_id, parent_id, source_name,
    source_type, technique_deprecated, source_deprecated.
    """
    by_id = _index_by_stix_id(bundle)
    for rel in _relationships(bundle, "uses"):
        tech = by_id.get(rel.get("target_ref", ""))
        if not tech or tech.get("type") != "attack-pattern":
            continue
        tid = attack_id(tech)
        if not tid:
            continue
        source = by_id.get(rel.get("source_ref", ""), {})
        yield {
            "text": clean_stix_text(rel.get("description", "")),
            "technique_id": tid,
            "parent_id": tid.split(".")[0],
            "source_name": source.get("name", ""),
            "source_type": source.get("type", ""),
            "technique_deprecated": is_deprecated(tech),
            "source_deprecated": is_deprecated(source) if source else True,
        }


def compute_counts(bundle: Bundle) -> dict[str, int]:
    """Counts used for docs/report_notes.md and the data sanity tests."""
    techs = build_technique_records(bundle)
    active = [t for t in techs if not t["deprecated"]]
    mitigations = {
        attack_id(o)
        for o in bundle.get("objects", [])
        if o.get("type") == "course-of-action" and not is_deprecated(o)
    }
    return {
        "techniques_total": len(techs),
        "techniques_active": sum(1 for t in active if not t["is_subtechnique"]),
        "subtechniques_active": sum(1 for t in active if t["is_subtechnique"]),
        "deprecated_or_revoked": sum(1 for t in techs if t["deprecated"]),
        "revoked": sum(1 for t in techs if t["revoked"]),
        "active_with_detection": sum(1 for t in active if t["detection"]),
        "mitigations_active": len(mitigations),
        "mitigates_pairs": len(build_mitigation_records(bundle)),
        "uses_relationships": sum(1 for _ in iter_uses_relationships(bundle)),
    }


def main() -> None:
    bundle = load_bundle()
    for key, value in compute_counts(bundle).items():
        print(f"{key:24s} {value}")


if __name__ == "__main__":
    main()
