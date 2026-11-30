"""Offline tests for tools/. No LLM, no network."""

import json

from attack_mapper.agents.common import execute_tool_call
from attack_mapper.tools.iocs import IOC_KEYS, extract_iocs, extract_iocs_tool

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
