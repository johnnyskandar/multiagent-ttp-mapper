"""Chat input routing and the defensive security assistant.

classify_input decides with simple rules, never with the LLM:

  greeting   hello / thanks / bye                    -> canned reply, no LLM call
  report     50+ chars and not a question (see       -> the LangGraph analysis (run.stream_report)
             looks_like_question: under 300 chars,
             a question or help pattern, no attacker
             narrative such as "the actor")
  attack     asks for offensive help (refusal rules) -> the fixed refusal text, no LLM call
  security   question with security vocabulary       -> answer_security_question (LLM)
  off_topic  anything else                           -> scope message, no LLM call

answer_security_question is the only LLM path here. It binds the retrieval tools
(retrieve_techniques, retrieve_mitigations) only when the question names a technique,
behavior or mitigation, so a conceptual question costs one call. Cited technique IDs are
kept only when they appear in the question or tool results, or pass the offline ATT&CK check.
"""

import json
import re
from collections.abc import Sequence
from enum import Enum
from typing import Any

from langchain_core.messages import BaseMessage

from attack_mapper import config
from attack_mapper.agents.question import (  # noqa: F401 (re-exported for the app and tests)
    SYSTEM_PROMPT,
    TOOL_PROMPT,
    AnswerResult,
    SecurityAnswer,
    check_cited_ids,
    names_attack_entity,
)
from attack_mapper.agents.question import answer_security_question as _answer
from attack_mapper.agents.refusal import is_attack_request

AGENT_NAME = "security_assistant"


class Intent(str, Enum):
    GREETING = "greeting"
    REPORT = "report"
    ATTACK = "attack"
    SECURITY = "security"
    OFF_TOPIC = "off_topic"


# canned replies ----------------------------------------------------------------

GREETING_REPLY = (
    "Hi! I am a defensive security assistant. Paste a threat report and I will map the attacker "
    "behaviors to MITRE ATT&CK, with checked evidence quotes and mitigations. You can also ask a "
    "security question, for example \"How can I detect spearphishing attachments?\""
)
THANKS_REPLY = (
    "You're welcome. Paste another threat report or ask a security question whenever you are ready."
)
FAREWELL_REPLY = "Goodbye, and stay safe. Come back with a threat report or a security question any time."
SCOPE_REPLY = (
    "That is outside what I can help with. I focus on cyber security: mapping threat reports to "
    "MITRE ATT&CK, explaining attacker techniques, and suggesting detections and mitigations. "
    "Paste a threat report or ask a security question."
)

# rules -------------------------------------------------------------------------

_GREETING_CORE = {
    "hi", "hello", "hey", "hiya", "yo", "greetings", "morning", "afternoon", "evening", "howdy",
    "thanks", "thank", "thx", "ty", "cheers", "appreciate", "appreciated", "bye", "goodbye", "goodnight",
}
_THANKS = {"thanks", "thank", "thx", "ty", "cheers", "appreciate", "appreciated"}
_FAREWELL = {"bye", "goodbye", "goodnight", "later"}
_GREETING_FILLER = {
    "good", "there", "you", "so", "very", "much", "a", "lot", "it", "all", "everyone", "folks",
    "again", "ok", "okay", "great", "awesome", "cool", "nice", "perfect", "see", "later", "and",
    "for", "the", "help", "your", "that", "this", "many", "team", "assistant", "bot", "mate", "friend",
    "oh", "wow", "really",
}
_MAX_GREETING_WORDS = 8

# Question or help patterns. Question words and help phrases count anywhere in the text;
# bare auxiliaries ("is", "do", "can") only at the start, since almost every sentence contains one.
_QUESTION_ANYWHERE = re.compile(
    r"\b(how|what|why|when|where|which|who|whom|whose|explain|tell\s+me|help\s+me|is\s+it\s+safe)\b",
    re.IGNORECASE,
)
_QUESTION_START = re.compile(
    r"^(is|are|can|could|should|would|will|does|do|did|describe|define|list|give|compare|summari[sz]e|"
    r"help|show|recommend|suggest|please|any|i)\b",
    re.IGNORECASE,
)
# Attacker narrative: a report describes what someone else did.
_NARRATIVE = re.compile(
    r"""\b(the\s+(threat\s+)?actors?|threat\s+actors?|attackers|adversar(y|ies)|intruders?|affiliates|
          the\s+(malware|ransomware|group|gang|operators?|affiliates?|campaign|implant|loader|backdoor|payload))\b""",
    re.IGNORECASE | re.VERBOSE,
)
# Past-tense attack narration with a named group: "Black Basta deployed", "APT29 used".
_NAMED_GROUP_ACTION = re.compile(
    r"\b[A-Z][A-Za-z0-9-]+(\s+[A-Z][A-Za-z0-9-]+)*\s+(affiliates\s+|operators\s+)?"
    r"(used|deployed|exfiltrated|encrypted|moved|gained|exploited|dropped|executed|installed|leveraged|"
    r"obtained|sent|stole|compromised|targeted|accessed|downloaded|created|launched|abused|harvested|"
    r"dumped|delivered|employed|established|conducted)\b"
)
# At or above this length, text is treated as a report even if it asks something.
MAX_QUESTION_CHARS = 300

_SECURITY = re.compile(
    r"""\b(
        t\d{4}(\.\d{3})?|m\d{4}|cve-\d{4}-\d+|
        att&?ck|mitre|cyber\w*|secur\w*|threat\w*|attack\w*|adversar\w*|malware|malicious|ransomware|
        virus\w*|trojan\w*|worms?|botnets?|backdoors?|rootkits?|spyware|keylogg\w*|infostealer\w*|
        phish\w*|spearphish\w*|social\s+engineering|vulnerab\w*|exploit\w*|zero[-\s]?day|patch\w*|
        firewall\w*|edr|xdr|siem|soar|soc|ids|ips|antivirus|anti-virus|sandbox\w*|
        iocs?|indicators?\s+of\s+compromise|incident\w*|breach\w*|intrusion\w*|compromis\w*|
        hack\w*|apt\d*|c2|command\s+and\s+control|exfiltrat\w*|lateral\s+movement|persistence|
        privilege\w*|credential\w*|passwords?|mfa|2fa|multi[-\s]factor|authenticat\w*|
        encrypt\w*|decrypt\w*|tls|ssl|certificates?|zero\s+trust|nist|cis\s+controls?|
        hardening|harden\w*|detection\w*|detect\w*|mitigat\w*|defen[cs]\w*|forensic\w*|
        attachments?|unknown\s+senders?|suspicious|docx|docm|xlsm|macros?|rdp|remote\s+desktop|
        safe\s+to\s+(open|click|download|install|run)|
        threat\s+hunt\w*|ddos|denial[-\s]of[-\s]service|brute[-\s]?force|password\s+spray\w*|
        kerberoast\w*|mimikatz|lsass|pass[-\s]the[-\s](hash|ticket)|web\s*shells?|
        powershell|living\s+off\s+the\s+land|lolbins?|supply\s+chain|dll\s+(side-?loading|hijack\w*)|
        process\s+injection|tactics?|techniques?|ttps?|kill\s+chain|red\s+team\w*|blue\s+team\w*|
        pentest\w*|penetration\s+test\w*|vpn|spam|scam\w*|fraud\w*
    )\b""",
    re.IGNORECASE | re.VERBOSE,
)

def _words(text: str) -> list[str]:
    return re.findall(r"[a-z]+", text.lower())


def greeting_kind(text: str) -> str | None:
    """"greeting", "thanks" or "farewell" when the whole message is a short pleasantry, else None."""
    words = _words(text)
    if not words or len(words) > _MAX_GREETING_WORDS:
        return None
    if not any(w in _GREETING_CORE for w in words):
        return None
    if not all(w in _GREETING_CORE or w in _GREETING_FILLER for w in words):
        return None
    if any(w in _THANKS for w in words):
        return "thanks"
    if any(w in _FAREWELL for w in words):
        return "farewell"
    return "greeting"


def canned_reply(text: str) -> str:
    return {"thanks": THANKS_REPLY, "farewell": FAREWELL_REPLY}.get(greeting_kind(text) or "", GREETING_REPLY)


def is_narrative(text: str) -> bool:
    """Attacker narrative markers: "the actor", "attackers", "the malware", "Black Basta deployed"."""
    return bool(_NARRATIVE.search(text) or _NAMED_GROUP_ACTION.search(text))


def looks_like_question(text: str) -> bool:
    """Under MAX_QUESTION_CHARS, a question or help pattern (no question mark needed), and no
    attacker narrative. Case-insensitive."""
    stripped = text.strip()
    if not stripped or len(stripped) >= MAX_QUESTION_CHARS or is_narrative(stripped):
        return False
    return stripped.endswith("?") or bool(_QUESTION_START.match(stripped) or _QUESTION_ANYWHERE.search(stripped))


def looks_like_report(text: str) -> bool:
    """Long enough to analyze and not a question. Text under MIN_REPORT_CHARS is never a report
    (run_report would reject it), so it is handled as a chat message instead."""
    stripped = text.strip()
    return len(stripped) >= config.MIN_REPORT_CHARS and not looks_like_question(stripped)


def is_security_topic(text: str) -> bool:
    return bool(_SECURITY.search(text))


def classify_input(text: str) -> Intent:
    """Route one chat message with rules only (no LLM). See the module docstring."""
    if greeting_kind(text):
        return Intent.GREETING
    if looks_like_report(text):
        return Intent.REPORT  # the graph's own entry router still refuses attack requests
    if is_attack_request(text):
        return Intent.ATTACK
    return Intent.SECURITY if is_security_topic(text) else Intent.OFF_TOPIC


# security answers (shared with the graph's question node) -----------------------


def answer_security_question(question: str, history: Sequence[tuple[str, str]] = (), **kwargs: Any) -> AnswerResult:
    """The question node's answer function, logged under the app's agent name."""
    return _answer(question, history, agent_name=AGENT_NAME, **kwargs)


def tool_summary(messages: Sequence[BaseMessage]) -> list[str]:
    """"retrieve_techniques(query=...)" lines for the pipeline view."""
    out = []
    for msg in messages:
        for call in getattr(msg, "tool_calls", None) or []:
            args = json.dumps(call.get("args", {}), ensure_ascii=False)
            out.append(f"{call.get('name')}({args[:80]})")
    return out
