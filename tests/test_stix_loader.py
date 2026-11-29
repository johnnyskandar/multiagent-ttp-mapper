"""Data sanity checks on the real ATT&CK bundle (AGENTS.md 9.4 step 8).

The data tests skip when data/attack/ has not been fetched. clean_stix_text unit tests always run.
"""

import re
from collections import Counter

import pytest

from attack_mapper import config
from attack_mapper.rag import stix_loader as sl

needs_data = pytest.mark.skipif(
    not config.ATTACK_STIX_PATH.exists(),
    reason=f"{config.ATTACK_STIX_PATH} missing. Run: python scripts/fetch_attack_data.py",
)
BAD_MARKUP = ("Citation:", "](http", "<code>")


# clean_stix_text (no data needed) ------------------------------------------------


def test_clean_removes_citations_links_tags_and_whitespace():
    raw = (
        "[APT29](https://attack.mitre.org/groups/G0016) used <code>cmd.exe</code>\n\n"
        "to run  scripts.(Citation: Foo 2020)<br>Done.(Citation: Bar)"
    )
    assert sl.clean_stix_text(raw) == "APT29 used cmd.exe to run scripts. Done."


def test_clean_handles_empty_and_none():
    assert sl.clean_stix_text("") == ""
    assert sl.clean_stix_text(None) == ""


# real bundle -----------------------------------------------------------------------


@pytest.fixture(scope="module")
def bundle():
    return sl.load_bundle()


@pytest.fixture(scope="module")
def techniques(bundle):
    return sl.build_technique_records(bundle)


@pytest.fixture(scope="module")
def mitigations(bundle):
    return sl.build_mitigation_records(bundle)


@pytest.fixture(scope="module")
def uses(bundle):
    return list(sl.iter_uses_relationships(bundle))


@needs_data
def test_counts_above_zero(bundle):
    counts = sl.compute_counts(bundle)
    for key in ("techniques_active", "subtechniques_active", "deprecated_or_revoked",
                "mitigations_active", "mitigates_pairs", "uses_relationships"):
        assert counts[key] > 0, key
    assert counts["techniques_active"] + counts["subtechniques_active"] >= 300
    assert counts["uses_relationships"] >= 1000


@needs_data
def test_no_markup_left_in_cleaned_text(techniques, mitigations, uses):
    texts = (
        [t["description"] for t in techniques]
        + [p for t in techniques for p in t["description_paragraphs"]]
        + [t["detection"] for t in techniques]
        + [m["text"] for m in mitigations]
        + [u["text"] for u in uses]
    )
    for marker in BAD_MARKUP:
        offenders = [t[:80] for t in texts if marker in t]
        assert not offenders, f"{marker!r} left in {len(offenders)} texts, e.g. {offenders[:2]}"


@needs_data
def test_technique_ids_unique_and_well_formed(techniques):
    ids = [t["id"] for t in techniques]
    assert not [i for i, c in Counter(ids).items() if c > 1]
    assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", i) for i in ids)


@needs_data
def test_parent_id_and_subtechnique_flag(techniques):
    by_id = {t["id"]: t for t in techniques}
    assert by_id["T1566.001"]["parent_id"] == "T1566"
    assert by_id["T1566.001"]["is_subtechnique"] is True
    assert by_id["T1566"]["parent_id"] == "T1566"
    assert by_id["T1566"]["is_subtechnique"] is False
    for t in techniques:
        assert t["is_subtechnique"] == ("." in t["id"])
        assert t["parent_id"] == t["id"].split(".")[0]


@needs_data
def test_deprecated_and_revoked_are_kept_and_flagged(techniques):
    deprecated = [t for t in techniques if t["deprecated"]]
    assert deprecated, "offline index must keep deprecated/revoked records"
    assert any(t["revoked"] for t in deprecated)
    # T1066 (Indicator Removal from Tools) was revoked in favor of T1027.005
    t1066 = next(t for t in techniques if t["id"] == "T1066")
    assert t1066["deprecated"] and t1066["revoked"] and t1066["revoked_by"] == "T1027.005"
    assert not next(t for t in techniques if t["id"] == "T1566.001")["deprecated"]


@needs_data
def test_active_techniques_have_tactics_and_detection(techniques):
    active = [t for t in techniques if not t["deprecated"]]
    assert all(t["tactics"] for t in active)
    assert all(t["detection"] for t in active)


@needs_data
def test_mitigation_records_link_active_ids(techniques, mitigations):
    active_ids = {t["id"] for t in techniques if not t["deprecated"]}
    assert all(re.fullmatch(r"M\d{4}", m["mitigation_id"]) for m in mitigations)
    assert all(m["technique_id"] in active_ids for m in mitigations)
    assert all(m["text"].startswith(m["mitigation_name"] + ": ") for m in mitigations)
    assert any(m["mitigation_id"] == "M1017" and m["technique_id"].startswith("T1566") for m in mitigations)


@needs_data
def test_uses_relationship_fields(uses):
    row = uses[0]
    assert set(row) == {"text", "technique_id", "parent_id", "source_name", "source_type",
                        "technique_deprecated", "source_deprecated"}
    assert {u["source_type"] for u in uses} <= {"intrusion-set", "malware", "tool", "campaign"}
    assert all(u["parent_id"] == u["technique_id"].split(".")[0] for u in uses)
