"""Checks on the demo inputs in data/cisa/ and data/demo/ (offline)."""

import json
import re

import pytest

from attack_mapper import config
from attack_mapper.agents.refusal import is_attack_request
from attack_mapper.graph import route_entry
from attack_mapper.run import prepare_report_text
from attack_mapper.state import AgentState
from eval.cisa import cisa_reports, demo_input, split_header

TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
REPORTS = cisa_reports()


def test_five_cisa_excerpts_with_truth_files():
    assert len(REPORTS) == 5
    for r in REPORTS:
        assert r.path.with_name(r.name + ".truth.json").exists(), r.name


@pytest.mark.parametrize("report", REPORTS, ids=lambda r: r.name)
def test_cisa_excerpt_has_source_and_clean_text(report):
    assert report.source and report.source.startswith("https://www.cisa.gov/news-events/cybersecurity-advisories/")
    assert any(m.startswith("Source: https://www.cisa.gov/") for m in report.metadata)
    assert "[T" not in report.text and "[TA" not in report.text, "inline IDs must be removed from the input"
    assert chr(0x2014) not in report.text  # no em dash
    assert not report.text.startswith("#")
    assert prepare_report_text(report.text) == report.text
    assert not is_attack_request(report.text), "a report that describes attacks must not be refused"


@pytest.mark.parametrize("report", REPORTS, ids=lambda r: r.name)
def test_truth_ids_well_formed_and_unique(report):
    truth = json.loads(report.path.with_name(report.name + ".truth.json").read_text(encoding="utf-8"))
    ids = truth["technique_ids"]
    assert ids and len(ids) == len(set(ids))
    assert all(TECHNIQUE_ID.match(t) for t in ids)
    assert truth["source"] == report.source


@pytest.mark.skipif(not config.ATTACK_STIX_PATH.exists(), reason="ATT&CK data missing")
def test_truth_ids_exist_in_attack_catalog():
    from attack_mapper.tools.attack_index import lookup_technique_id

    for r in REPORTS:
        for tid in r.gold_ids:
            record = lookup_technique_id(tid)
            assert record.get("exists") and not record["deprecated"], f"{r.name}: {tid} not active in ATT&CK {config.ATTACK_VERSION}"


def test_split_header_strips_only_leading_metadata():
    meta, text = split_header("# Source: x\n# note\n\nBody line one.\n# not metadata\n")
    assert meta == ["Source: x", "note"]
    assert text == "Body line one.\n# not metadata\n"


def test_no_attack_input_goes_to_extractor_and_refusal_input_to_refusal():
    no_attack = demo_input("no_attack").text
    refusal = demo_input("refusal").text
    assert prepare_report_text(no_attack) == no_attack
    assert route_entry(AgentState(report_text=no_attack)) == "extractor"
    assert route_entry(AgentState(report_text=refusal)) == "refusal"
