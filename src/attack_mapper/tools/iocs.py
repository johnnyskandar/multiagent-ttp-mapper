"""Indicator of compromise (IOC) extraction with regular expressions.

`extract_iocs` is the plain function for direct calls. `extract_iocs_tool` wraps it as a
LangChain tool named "extract_iocs" for the Extractor's tool loop. Neither raises: any
problem returns {"error": "..."}.
"""

import ipaddress
import re

from langchain_core.tools import StructuredTool

IOC_KEYS = ("ipv4", "ipv6", "urls", "domains", "emails", "md5", "sha1", "sha256", "cves")

# Defanged forms seen in reports, e.g. hxxp://evil[.]com, user[@]mail(.)net
_REFANG = [
    (re.compile(r"hxxp", re.IGNORECASE), "http"),
    (re.compile(r"\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*\.\s*\}", re.IGNORECASE), "."),
    (re.compile(r"\[\s*(?:@|at)\s*\]|\(\s*(?:@|at)\s*\)", re.IGNORECASE), "@"),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[://\]"), "://"),
]

_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`\]\)]+", re.IGNORECASE)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}\b")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\d)")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_SHA256 = re.compile(r"\b[A-Fa-f0-9]{64}\b")
_SHA1 = re.compile(r"\b[A-Fa-f0-9]{40}\b")
_MD5 = re.compile(r"\b[A-Fa-f0-9]{32}\b")
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_DOMAIN = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b")

# Endings that make "invoice.docx" or "cmd.exe" look like a domain.
_FILE_EXTENSIONS = {
    "exe", "dll", "sys", "scr", "msi", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse",
    "hta", "wsf", "lnk", "jar", "py", "sh", "elf", "so", "dylib", "apk", "dmg", "iso", "img",
    "doc", "docx", "docm", "dot", "dotm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pdf", "rtf",
    "one", "txt", "log", "csv", "json", "xml", "html", "htm", "php", "asp", "aspx", "jsp",
    "ini", "cfg", "conf", "dat", "bin", "tmp", "bak", "zip", "rar", "7z", "gz", "tar", "cab",
    "png", "jpg", "jpeg", "gif", "bmp", "svg",
}

_TRAILING_PUNCT = ".,;:!?'\""


def _refang(text: str) -> str:
    for pattern, replacement in _REFANG:
        text = pattern.sub(replacement, text)
    return text


def _unique(items) -> list[str]:
    seen: dict[str, None] = {}
    for item in items:
        seen.setdefault(item, None)
    return list(seen)


def _valid_ipv4(candidate: str) -> bool:
    return all(int(part) <= 255 for part in candidate.split("."))


def _valid_ipv6(candidate: str) -> bool:
    try:
        ipaddress.IPv6Address(candidate)
    except ValueError:
        return False
    return candidate != "::"


def extract_iocs(text: str) -> dict:
    """Find IOCs in report text: IPv4/IPv6 addresses, URLs, domains, email addresses,
    MD5/SHA1/SHA256 hashes and CVE ids. Defanged forms (hxxp, [.], [@]) are returned in
    normal form. Every key is always present; values keep first-seen order, no duplicates.
    Returns {"error": "..."} instead of raising."""
    if not isinstance(text, str):
        return {"error": f"extract_iocs expects a string, got {type(text).__name__}"}
    try:
        clean = _refang(text)
        urls = _unique(u.rstrip(_TRAILING_PUNCT) for u in _URL.findall(clean))
        emails = _unique(e.lower() for e in _EMAIL.findall(clean))

        # Email addresses are removed so their domain part is not listed twice.
        without_emails = _EMAIL.sub(" ", clean)
        domains = _unique(
            d.lower()
            for d in _DOMAIN.findall(without_emails)
            if d.rsplit(".", 1)[-1].lower() not in _FILE_EXTENSIONS
        )

        return {
            "ipv4": _unique(ip for ip in _IPV4.findall(clean) if _valid_ipv4(ip)),
            "ipv6": _unique(ip.lower() for ip in _IPV6.findall(clean) if _valid_ipv6(ip)),
            "urls": urls,
            "domains": domains,
            "emails": emails,
            "md5": _unique(h.lower() for h in _MD5.findall(clean)),
            "sha1": _unique(h.lower() for h in _SHA1.findall(clean)),
            "sha256": _unique(h.lower() for h in _SHA256.findall(clean)),
            "cves": _unique(c.upper() for c in _CVE.findall(clean)),
        }
    except Exception as exc:
        return {"error": f"extract_iocs failed: {type(exc).__name__}: {exc}"}


extract_iocs_tool = StructuredTool.from_function(
    func=extract_iocs,
    name="extract_iocs",
    description=(
        "Extract indicators of compromise from report text: IPv4/IPv6 addresses, URLs, "
        "domains, email addresses, MD5/SHA1/SHA256 hashes and CVE ids. Pass the report text."
    ),
)
