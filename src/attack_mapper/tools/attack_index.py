"""Exact ATT&CK technique lookups against the local STIX bundle."""

import re
from functools import cache
from threading import Lock

from attack_mapper.rag import stix_loader

_ID_FORMAT = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
_DESCRIPTION_CHARS = 500
_load_lock = Lock()


@cache
def _load() -> tuple[dict[str, dict], str | None]:
    try:
        records = stix_loader.build_technique_records(stix_loader.load_bundle())
        if not records:
            return {}, "The local ATT&CK bundle contains no technique records."
        return {record["id"].upper(): record for record in records}, None
    except FileNotFoundError:
        return {}, "Local ATT&CK data is missing. Run python scripts/fetch_attack_data.py."
    except Exception as exc:
        return {}, f"Could not load local ATT&CK data ({type(exc).__name__})."


def _index() -> tuple[dict[str, dict], str | None]:
    with _load_lock:
        return _load()


def technique_ids() -> tuple[str, ...] | dict:
    """Return all indexed IDs in sorted order, or an error if the data is unavailable."""
    records, error = _index()
    return {"error": error} if error else tuple(sorted(records))


def lookup_technique_id(technique_id: str) -> dict:
    """Return an independent result for an exact ID, with no network or model call."""
    if not isinstance(technique_id, str) or not _ID_FORMAT.fullmatch(technique_id.upper()):
        return {
            "exists": False,
            "error": "technique_id must be an ATT&CK ID such as T1566 or T1566.001.",
        }
    tid = technique_id.upper()
    records, error = _index()
    if error:
        return {"error": error}
    record = records.get(tid)
    if record is None:
        return {"id": tid, "exists": False}
    return {
        "id": tid,
        "exists": True,
        "name": record["name"],
        "tactics": list(record["tactics"]),
        "description": record["description"][:_DESCRIPTION_CHARS],
        "detection": record["detection"],
        "is_subtechnique": record["is_subtechnique"],
        "parent_id": record["parent_id"],
        "deprecated": record["deprecated"],
        "revoked": record["revoked"],
        "revoked_by": record["revoked_by"],
    }
