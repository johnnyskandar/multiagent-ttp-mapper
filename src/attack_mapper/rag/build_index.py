"""Build the Chroma vector index (AGENTS.md 9.3). Idempotent: both collections are rebuilt.

    python -m attack_mapper.rag.build_index

Collections (cosine space, embeddings from llm.get_embeddings()):
  attack_techniques   one or more chunks per active technique. Every chunk starts with
                      "{id} {name} | Tactics: ... | Platforms: ...". Body: description
                      paragraphs, then detection lines, packed under the embedding model's
                      token limit.
  attack_mitigations  one document per active (mitigation, technique) pair:
                      "{mitigation name}: {how it applies}".
LEAKAGE RULE: procedure example (`uses`) sentences are evaluation labels and are never indexed.
"""

import re
import time
from collections.abc import Callable

from attack_mapper import config
from attack_mapper.llm import get_embedding_token_counter, get_embeddings
from attack_mapper.rag import stix_loader as sl
from attack_mapper.rag.retrievers import DETECTION_CHARS, SNIPPET_CHARS, get_chroma_client

BATCH = 128


def _header(t: dict) -> str:
    return (
        f"{t['id']} {t['name']} | Tactics: {', '.join(t['tactics'])}"
        f" | Platforms: {', '.join(t['platforms'])}"
    )


def _split_long(unit: str, budget: int, count: Callable[[str], int]) -> list[str]:
    """Split one over-long paragraph by sentences; hard-cut a sentence that is still too long."""
    pieces, current = [], ""
    for sentence in re.split(r"(?<=[.!?])\s+", unit):
        candidate = f"{current} {sentence}".strip()
        if count(candidate) <= budget:
            current = candidate
            continue
        if current:
            pieces.append(current)
        while count(sentence) > budget:  # rare: one huge sentence
            cut = len(sentence) * budget // count(sentence)
            pieces.append(sentence[:cut])
            sentence = sentence[cut:]
        current = sentence
    if current:
        pieces.append(current)
    return pieces


def technique_chunks(t: dict, count: Callable[[str], int], max_tokens: int) -> list[str]:
    """Pack description paragraphs and detection lines into chunks that fit the model."""
    header = _header(t)
    budget = max_tokens - count(header + " | ")
    units = [f"Description: {p}" if i == 0 else p for i, p in enumerate(t["description_paragraphs"])]
    units += [f"Detection: {d}" if i == 0 else d for i, d in enumerate(t["detection_lines"])]
    chunks, current = [], ""
    for unit in units:
        for piece in _split_long(unit, budget, count) if count(unit) > budget else [unit]:
            candidate = f"{current} {piece}".strip()
            if current and count(candidate) > budget:
                chunks.append(current)
                current = piece
            else:
                current = candidate
    if current:
        chunks.append(current)
    return [f"{header} | {c}" for c in chunks] or [header]


def _rebuild(client, name: str):
    if name in [c.name for c in client.list_collections()]:
        client.delete_collection(name)
    return client.create_collection(name, configuration={"hnsw": {"space": "cosine"}})


def _add(collection, ids: list[str], docs: list[str], metas: list[dict], label: str) -> None:
    emb = get_embeddings()
    for i in range(0, len(docs), BATCH):
        collection.add(
            ids=ids[i : i + BATCH],
            documents=docs[i : i + BATCH],
            metadatas=metas[i : i + BATCH],
            embeddings=emb.embed_documents(docs[i : i + BATCH]),
        )
        print(f"\r  {label}: {min(i + BATCH, len(docs))}/{len(docs)}", end="", flush=True)
    print()


def build() -> dict[str, int]:
    start = time.time()
    bundle = sl.load_bundle()
    active = [t for t in sl.build_technique_records(bundle) if not t["deprecated"]]
    mitigations = sl.build_mitigation_records(bundle)
    count, max_tokens = get_embedding_token_counter()
    print(f"ATT&CK {config.ATTACK_VERSION}: {len(active)} active techniques, {len(mitigations)} mitigation pairs")
    print(f"Embedding model {config.EMBEDDING_MODEL} (max {max_tokens} tokens), Chroma at {config.CHROMA_DIR}")

    ids, docs, metas = [], [], []
    for t in active:
        for n, chunk in enumerate(technique_chunks(t, count, max_tokens)):
            ids.append(f"{t['id']}#{n}")
            docs.append(chunk)
            metas.append(
                {
                    "id": t["id"],
                    "name": t["name"],
                    "tactics": ", ".join(t["tactics"]),
                    "is_subtechnique": t["is_subtechnique"],
                    "parent_id": t["parent_id"],
                    "chunk": n,
                    "snippet": t["description"][:SNIPPET_CHARS],
                    "detection": t["detection"][:DETECTION_CHARS],
                }
            )
    over = sum(1 for d in docs if count(d) > max_tokens)
    assert over == 0, f"{over} technique chunks exceed {max_tokens} tokens"

    client = get_chroma_client()
    tech_col = _rebuild(client, config.TECHNIQUES_COLLECTION)
    _add(tech_col, ids, docs, metas, config.TECHNIQUES_COLLECTION)

    mit_docs = [m["text"] for m in mitigations]
    mit_ids = [f"{m['mitigation_id']}__{m['technique_id']}" for m in mitigations]
    mit_metas = [
        {k: m[k] for k in ("mitigation_id", "mitigation_name", "technique_id", "how_it_applies")}
        for m in mitigations
    ]
    mit_col = _rebuild(client, config.MITIGATIONS_COLLECTION)
    _add(mit_col, mit_ids, mit_docs, mit_metas, config.MITIGATIONS_COLLECTION)

    counts = {
        "techniques_indexed": len(active),
        "technique_chunks": tech_col.count(),
        "techniques_split": sum(1 for i in ids if i.endswith("#1")),
        "mitigation_docs": mit_col.count(),
        "mitigation_docs_over_token_limit": sum(1 for d in mit_docs if count(d) > max_tokens),
    }
    for key, value in counts.items():
        print(f"{key:34s} {value}")
    print(f"Done in {time.time() - start:.0f}s")
    return counts


if __name__ == "__main__":
    build()
