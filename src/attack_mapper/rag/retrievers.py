"""Vector RAG tools over the Chroma index built by rag/build_index.py (AGENTS.md section 7).

Both tools never raise: on any problem they return {"error": "..."} so the agent can react.
"""

from functools import lru_cache
from typing import Any

from langchain_core.tools import tool

from attack_mapper import config
from attack_mapper.llm import get_embeddings

MAX_K = 20
SNIPPET_CHARS = 300
DETECTION_CHARS = 400


def get_chroma_client(path: str | None = None):
    """Persistent Chroma client at config.CHROMA_DIR, telemetry off."""
    import chromadb
    from chromadb.config import Settings

    return chromadb.PersistentClient(
        path=str(path or config.CHROMA_DIR),
        settings=Settings(anonymized_telemetry=False),
    )


@lru_cache(maxsize=1)
def _collections() -> tuple[Any, Any]:
    if not config.CHROMA_DIR.exists():
        raise FileNotFoundError(
            f"{config.CHROMA_DIR} not found. Run: python -m attack_mapper.rag.build_index"
        )
    client = get_chroma_client()
    return (
        client.get_collection(config.TECHNIQUES_COLLECTION),
        client.get_collection(config.MITIGATIONS_COLLECTION),
    )


def _clamp_k(k: Any, default: int) -> int:
    try:
        return max(1, min(int(k), MAX_K))
    except (TypeError, ValueError):
        return default


def search_techniques(query: str, k: int = 8) -> list[dict]:
    """Plain function behind the retrieve_techniques tool (also used by baselines and tests).

    Chunks are grouped by technique id, keeping each technique's best chunk score.
    """
    techniques, _ = _collections()
    k = _clamp_k(k, 8)
    n = min(k * 5, techniques.count())
    res = techniques.query(
        query_embeddings=[get_embeddings().embed_query(query)],
        n_results=n,
        include=["metadatas", "distances"],
    )
    best: dict[str, dict] = {}
    for meta, dist in zip(res["metadatas"][0], res["distances"][0]):
        score = round(1.0 - float(dist), 4)  # cosine distance -> cosine similarity
        tid = meta["id"]
        if tid not in best or score > best[tid]["score"]:
            best[tid] = {
                "id": tid,
                "name": meta["name"],
                "tactics": [t for t in meta["tactics"].split(", ") if t],
                "snippet": meta["snippet"],
                "detection": meta["detection"],
                "score": score,
            }
    return sorted(best.values(), key=lambda r: r["score"], reverse=True)[:k]


def search_mitigations(technique_id: str, k: int = 3) -> list[dict]:
    """Plain function behind the retrieve_mitigations tool.

    Filters on technique_id metadata, ranks by similarity to the technique's own text.
    A sub-technique with no linked mitigations falls back to its parent technique.
    """
    techniques, mitigations = _collections()
    k = _clamp_k(k, 3)
    tid = technique_id.strip().upper()
    for candidate in dict.fromkeys([tid, tid.split(".")[0]]):
        total = len(mitigations.get(where={"technique_id": candidate}, include=[])["ids"])
        if not total:
            continue
        tech = techniques.get(where={"id": candidate}, limit=1, include=["metadatas"])
        query = f"{candidate} {tech['metadatas'][0]['name']}" if tech["ids"] else candidate
        res = mitigations.query(
            query_embeddings=[get_embeddings().embed_query(query)],
            n_results=min(k, total),
            where={"technique_id": candidate},
            include=["metadatas"],
        )
        return [
            {
                "mitigation_id": m["mitigation_id"],
                "name": m["mitigation_name"],
                "how_it_applies": m["how_it_applies"],
                "technique_id": m["technique_id"],
            }
            for m in res["metadatas"][0]
        ]
    return []


@tool
def retrieve_techniques(query: str, k: int = 8) -> list[dict] | dict:
    """Search the MITRE ATT&CK technique knowledge base for techniques matching a behavior.

    Args:
        query: a short description of one attacker behavior, ideally the verbatim sentence.
        k: how many distinct techniques to return (1 to 20, default 8).

    Returns a list of candidates, best first, each with: id (for example T1566.001), name,
    tactics, snippet (start of the official description), detection (start of the
    detection guidance), score (cosine similarity, higher is better). Only choose technique
    IDs that appear in these results.
    """
    try:
        if not isinstance(query, str) or not query.strip():
            return {"error": "query must be a non-empty string"}
        return search_techniques(query, k)
    except Exception as exc:  # tools never raise to the LLM
        return {"error": f"retrieve_techniques failed: {type(exc).__name__}: {exc}"}


@tool
def retrieve_mitigations(technique_id: str, k: int = 3) -> list[dict] | dict:
    """Look up MITRE ATT&CK mitigations linked to one technique ID.

    Args:
        technique_id: an ATT&CK technique or sub-technique ID such as T1566 or T1566.001.
        k: how many mitigations to return (1 to 20, default 3).

    Returns a list of mitigations, each with: mitigation_id (for example M1017), name,
    how_it_applies (official text on how it applies to this technique), technique_id (the
    technique the text is linked to; a sub-technique with no mitigations of its own falls
    back to its parent). An empty list means ATT&CK lists no mitigation for it.
    """
    try:
        if not isinstance(technique_id, str) or not technique_id.strip():
            return {"error": "technique_id must be a non-empty string such as T1566.001"}
        return search_mitigations(technique_id, k)
    except Exception as exc:  # tools never raise to the LLM
        return {"error": f"retrieve_mitigations failed: {type(exc).__name__}: {exc}"}
