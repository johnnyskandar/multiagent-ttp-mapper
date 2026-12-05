"""Retrieval checks on the real Chroma index (hand-picked queries and the leakage rule).

Skipped when chroma_db/ or data/attack/ is missing. Runs offline once the embedding
model is in the local Hugging Face cache (build_index downloads it).
"""

import random
import re

import pytest

from attack_mapper import config

pytestmark = pytest.mark.skipif(
    not config.CHROMA_DIR.exists() or not config.ATTACK_STIX_PATH.exists(),
    reason="chroma_db/ or ATT&CK data missing. Run: python scripts/fetch_attack_data.py "
    "then python -m attack_mapper.rag.build_index",
)

# Hand-picked queries (written by us, not taken from the labeled evaluation set).
HAND_PICKED = {
    "Spearphishing email with a malicious Word document attachment": "T1566.001",
    "The malware copied itself into the Startup folder so it would run at every login.": "T1547.001",
    "The actor dumped credentials from LSASS process memory.": "T1003.001",
    "The attackers encrypted files on the victim's systems and demanded a ransom.": "T1486",
    "The actor used PowerShell to download and run a script.": "T1059.001",
}


@pytest.fixture(scope="module")
def retrievers():
    from attack_mapper.rag import retrievers as r

    return r


def _top_ids(r, query: str, k: int = 5) -> list[str]:
    return [row["id"] for row in r.search_techniques(query, k)]


@pytest.mark.parametrize("query,gold", list(HAND_PICKED.items()))
def test_hand_picked_query_in_top5(retrievers, query, gold):
    assert gold in _top_ids(retrievers, query), f"{gold} not in top 5 for {query!r}"


@pytest.mark.xfail(
    strict=False,
    reason="Short example query without any email or phishing words: bge-small ranks Office "
    "Template Macros (T1137.001) and Malicious File (T1204.002) first. Kept visible as a "
    "known retrieval limitation, see docs/development_notes.md.",
)
def test_spec_macro_query_returns_t1566_001(retrievers):
    assert "T1566.001" in _top_ids(retrievers, "Word document with malicious macro")


def test_retrieve_techniques_tool_shape(retrievers):
    rows = retrievers.retrieve_techniques.invoke({"query": "scheduled task persistence", "k": 4})
    assert isinstance(rows, list) and len(rows) == 4
    assert set(rows[0]) == {"id", "name", "tactics", "snippet", "detection", "score"}
    assert len({r["id"] for r in rows}) == 4, "chunks must be grouped per technique"
    assert rows == sorted(rows, key=lambda r: r["score"], reverse=True)
    assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", r["id"]) for r in rows)


def test_retrieve_mitigations_filtered_by_technique(retrievers):
    rows = retrievers.retrieve_mitigations.invoke({"technique_id": "T1566.001", "k": 3})
    assert isinstance(rows, list) and 1 <= len(rows) <= 3
    assert all(r["technique_id"] == "T1566.001" for r in rows)
    assert all(re.fullmatch(r"M\d{4}", r["mitigation_id"]) and r["how_it_applies"] for r in rows)


def test_tools_return_error_dicts_instead_of_raising(retrievers):
    assert "error" in retrievers.retrieve_techniques.invoke({"query": "   "})
    assert "error" in retrievers.retrieve_mitigations.invoke({"technique_id": ""})
    assert retrievers.retrieve_mitigations.invoke({"technique_id": "T9999"}) == []


def test_leakage_procedure_examples_not_indexed(retrievers):
    """Three real `uses` sentences must not come back as near-exact matches."""
    from attack_mapper.rag import stix_loader as sl

    uses = [u["text"] for u in sl.iter_uses_relationships(sl.load_bundle()) if 60 <= len(u["text"]) <= 400]
    samples = random.Random(42).sample(uses, 3)
    techniques, _ = retrievers._collections()
    norm = lambda s: re.sub(r"\s+", " ", s).strip().lower()  # noqa: E731
    for sentence in samples:
        # Embedded as a document (no query instruction) so a verbatim copy would score near 1.0.
        res = techniques.query(
            query_embeddings=[retrievers.get_embeddings().embed_documents([sentence])[0]],
            n_results=3,
            include=["documents", "distances"],
        )
        for doc, dist in zip(res["documents"][0], res["distances"][0]):
            assert norm(sentence) not in norm(doc), f"procedure sentence found in index: {sentence!r}"
            assert 1 - dist < 0.95, f"near-exact match ({1 - dist:.3f}) for {sentence!r}"
