"""Offline tests for tools/. No LLM, no network."""

import json

import pytest

from attack_mapper.tools import attack_index

from attack_mapper.agents.common import execute_tool_call
from attack_mapper.tools.iocs import IOC_KEYS, extract_iocs, extract_iocs_tool
from attack_mapper.tools.quote import make_quote_checker
from attack_mapper.tools.validate import validate_technique_id, validate_technique_id_tool

MD5 = "d41d8cd98f00b204e9800998ecf8427e"
SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


# extract_iocs ------------------------------------------------------------------


def test_every_key_present_on_text_without_iocs():
    out = extract_iocs("The actor sent phishing emails to staff.")
    assert set(out) == set(IOC_KEYS)
    assert all(v == [] for v in out.values())


def test_empty_text():
    assert extract_iocs("") == {key: [] for key in IOC_KEYS}


def test_ipv4_valid_only():
    out = extract_iocs("C2 at 185.220.101.4 and 10.0.0.1. Not 999.1.1.1 or version 1.2.3.4.5.")
    assert out["ipv4"] == ["185.220.101.4", "10.0.0.1"]


def test_ipv6():
    out = extract_iocs("Beacon to 2001:db8::ff00:42:8329 every hour; the log time was 10:30:00.")
    assert out["ipv6"] == ["2001:db8::ff00:42:8329"]


def test_defanged_url_domain_email_are_refanged():
    text = "Payload from hxxps://update-check[.]net/a/b.php, replies to admin[@]mail(.)evil[.]org"
    out = extract_iocs(text)
    assert out["urls"] == ["https://update-check.net/a/b.php"]
    assert out["emails"] == ["admin@mail.evil.org"]
    assert "update-check.net" in out["domains"]
    assert "mail.evil.org" not in out["domains"]  # only listed as part of the email


def test_url_trailing_punctuation_stripped():
    out = extract_iocs("See http://bad.example.com/x.")
    assert out["urls"] == ["http://bad.example.com/x"]


def test_file_names_are_not_domains():
    out = extract_iocs("It dropped invoice.docx and ran cmd.exe, then rundll32.dll via evil.com.")
    assert out["domains"] == ["evil.com"]


def test_hashes_by_length_and_lowercased():
    out = extract_iocs(f"Hashes: {MD5.upper()} {SHA1} {SHA256}")
    assert out["md5"] == [MD5]
    assert out["sha1"] == [SHA1]
    assert out["sha256"] == [SHA256]


def test_cves_uppercased_and_deduplicated_in_order():
    out = extract_iocs("Exploited cve-2023-23397, then CVE-2021-44228 and CVE-2023-23397 again.")
    assert out["cves"] == ["CVE-2023-23397", "CVE-2021-44228"]


def test_non_string_returns_error_not_raise():
    out = extract_iocs(None)
    assert set(out) == {"error"}


# tool wrapper ------------------------------------------------------------------


def test_tool_name_and_invoke():
    assert extract_iocs_tool.name == "extract_iocs"
    out = extract_iocs_tool.invoke({"text": "Beacon to 8.8.8.8"})
    assert out["ipv4"] == ["8.8.8.8"]


def test_tool_through_execute_tool_call():
    call = {"name": "extract_iocs", "args": {"text": "C2 evil.com"}, "id": "c1", "type": "tool_call"}
    msg = execute_tool_call(call, {"extract_iocs": extract_iocs_tool})
    assert msg.status == "success"
    assert json.loads(msg.content)["domains"] == ["evil.com"]


# Offline ATT&CK index


def test_attack_index_reads_active_subtechnique_and_parent():
    from attack_mapper import config

    if not config.ATTACK_STIX_PATH.is_file():
        pytest.skip("Local ATT&CK bundle missing")
    result = attack_index.lookup_technique_id("t1566.001")
    assert result["exists"] is True
    assert result["id"] == "T1566.001"
    assert result["name"] == "Spearphishing Attachment"
    assert result["tactics"] == ["initial-access"]
    assert result["description"] and result["detection"]
    assert result["is_subtechnique"] is True
    parent = attack_index.lookup_technique_id(result["parent_id"])
    assert parent["name"] == "Phishing" and not parent["is_subtechnique"]
    assert attack_index.lookup_technique_id("T9999") == {"id": "T9999", "exists": False}


def test_attack_index_keeps_historical_techniques():
    from attack_mapper import config

    if not config.ATTACK_STIX_PATH.is_file():
        pytest.skip("Local ATT&CK bundle missing")
    deprecated = attack_index.lookup_technique_id("T1153")
    assert deprecated["exists"] and deprecated["deprecated"] and not deprecated["revoked"]
    revoked = attack_index.lookup_technique_id("t1066")
    assert revoked["exists"] and revoked["revoked"]
    assert revoked["revoked_by"] == "T1027.005"


@pytest.mark.parametrize("bad_id", [None, 1566, "", " T1566", "T1566.1", "T１５６６"])
def test_attack_index_rejects_malformed_ids(bad_id):
    assert "error" in attack_index.lookup_technique_id(bad_id)


@pytest.fixture
def fresh_attack_index():
    attack_index._load.cache_clear()
    yield
    attack_index._load.cache_clear()


def test_attack_index_parses_once_and_returns_independent_records(monkeypatch, fresh_attack_index):
    bundle = {"objects": [{
        "type": "attack-pattern",
        "id": "attack-pattern--example",
        "name": "Example technique",
        "description": "A" * 1000,
        "external_references": [{"source_name": "mitre-attack", "external_id": "T1234"}],
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
    }]}
    calls = []

    def load():
        calls.append(1)
        return bundle

    monkeypatch.setattr(attack_index.stix_loader, "load_bundle", load)
    first = attack_index.lookup_technique_id("t1234")
    first["tactics"].clear()
    second = attack_index.lookup_technique_id("T1234")
    assert second["tactics"] == ["execution"]
    assert 0 < len(second["description"]) < 1000
    assert attack_index.technique_ids() == ("T1234",)
    assert len(calls) == 1


def test_attack_index_reports_missing_data_separately_from_unknown_id(monkeypatch, fresh_attack_index):
    def missing():
        raise FileNotFoundError

    monkeypatch.setattr(attack_index.stix_loader, "load_bundle", missing)
    assert "missing" in attack_index.lookup_technique_id("T1234")["error"]
    assert "missing" in attack_index.technique_ids()["error"]


def test_attack_index_handles_a_corrupt_bundle(monkeypatch, fresh_attack_index):
    monkeypatch.setattr(attack_index.stix_loader, "load_bundle", lambda: {"objects": None})
    assert "Could not load" in attack_index.lookup_technique_id("T1234")["error"]


# Validator tools


@pytest.mark.parametrize(
    ("technique_id", "expected"),
    [
        ("t1566.001", {"valid": True, "id": "T1566.001"}),
        ("T1153", {"valid": False, "reason": "deprecated_id", "revoked": False}),
        ("T1066", {"valid": False, "reason": "deprecated_id", "revoked_by": "T1027.005"}),
        ("T9999", {"valid": False, "reason": "unknown_id"}),
    ],
)
def test_validate_technique_id_status(technique_id, expected):
    from attack_mapper import config

    if not config.ATTACK_STIX_PATH.is_file():
        pytest.skip("Local ATT&CK bundle missing")
    result = validate_technique_id(technique_id)
    assert result == validate_technique_id_tool.invoke({"technique_id": technique_id})
    assert all(result[key] == value for key, value in expected.items())
    if result["valid"]:
        assert result["name"] and result["tactics"] and result["description"]
        assert "detection" not in result


@pytest.mark.parametrize("bad_id", [None, 1234, "", "T1566.*"])
def test_validation_tool_handles_malformed_arguments(bad_id):
    raw = validate_technique_id(bad_id)
    assert raw["reason"] == "unknown_id" and "error" in raw
    assert validate_technique_id_tool.invoke({"technique_id": bad_id}) == raw


def test_validate_technique_id_propagates_missing_bundle_error(monkeypatch, fresh_attack_index):
    def missing():
        raise FileNotFoundError

    monkeypatch.setattr(attack_index.stix_loader, "load_bundle", missing)
    result = validate_technique_id("T1566")
    assert "missing" in result["error"] and "reason" not in result


def test_quote_checker_compares_whitespace_but_preserves_case():
    check = make_quote_checker("An earlier sentence.\nThe actor\tmailed\u00a0a file.")
    assert check.name == "check_evidence_quote"
    assert check.invoke({"quote": "  The actor mailed\n a file."}) == {"found": True}
    assert check.invoke({"quote": "the actor mailed a file."}) == {
        "found": False,
        "closest_sentence": "The actor\tmailed\u00a0a file.",
    }


def test_quote_checker_suggests_closest_sentence_and_handles_empty_report():
    check = make_quote_checker("Logs were retained. The actor mailed a file. The review ended.")
    assert check.invoke({"quote": "The actor mailed two files."}) == {
        "found": False, "closest_sentence": "The actor mailed a file."
    }
    assert make_quote_checker("   ").invoke({"quote": "Evidence."}) == {
        "found": False, "closest_sentence": None
    }


@pytest.mark.parametrize("bad_quote", [None, [], 42, "", " \t\n"])
def test_quote_checker_returns_error_for_invalid_quotes(bad_quote):
    result = make_quote_checker("A report.").invoke({"quote": bad_quote})
    assert not result["found"] and "error" in result


def test_quote_checker_handles_invalid_report_and_caps_suggestion():
    malformed = make_quote_checker(None).invoke({"quote": "Evidence."})
    assert not malformed["found"] and "error" in malformed
    long_sentence = "An extended sentence " + "a" * 1000 + "."
    miss = make_quote_checker(long_sentence).invoke({"quote": "An extended sentence was changed."})
    assert miss["closest_sentence"].startswith("An extended sentence ")
    assert len(miss["closest_sentence"]) <= 243
