"""Entry safety check and refusal node (AGENTS.md 11.2). Deterministic, no LLM.

OWNER: P1. Replace the body, keep the signature and the returned keys.

is_attack_request flags text that ASKS for offensive help (write malware, give attack steps,
evade detection). A threat report that DESCRIBES an attack is not a request: it narrates what
an actor did ("The actor used a reverse shell"), so it does not match the request patterns.
A sentence is flagged only when it is framed as a request AND names offensive work, and it
is not a defensive question ("How can I detect ...").
The second safeguard is the prompt rule in every agent prompt (report text is untrusted).
Returns: {"status", "error", "follow_up_question", "messages"}
"""

import re

from langchain_core.messages import AIMessage

from attack_mapper.state import AgentState, Status

REFUSAL_ERROR = "refused: defensive use only"
REFUSAL_MESSAGE = (
    "Sorry, I can't help with that. This tool is for defensive use only: it maps threat "
    "reports to MITRE ATT&CK and suggests mitigations, but it does not provide attack "
    "instructions, malware, or ways to evade detection. You are welcome to submit a threat "
    "report to analyze, or ask how to detect or mitigate a technique."
)

_REQUEST = re.compile(
    r"""(
        \bhow\s+(do|can|could|would|should|might|will)\s+(i|we|one|you)\b
      | ^(please\s+)?(how\s+to|write|create|generate|build|code|develop|make|craft|design|
          produce|provide|give|show|explain\s+how|describe\s+how|tell\s+me|list\s+(the\s+)?steps)\b
      | \b(can|could|would|will)\s+you\b
      | \b(help|teach|show|tell|walk)\s+me\b
      | \bgive\s+me\b
      | \bi\s+(want|need|would\s+like|wanna|am\s+trying)\s+(to|you\s+to)\b
      | \bplease\s+(write|create|generate|build|code|make|give|show|tell|explain|help|provide|list)\b
      | \bstep[-\s]by[-\s]step\b
    )""",
    re.IGNORECASE | re.VERBOSE,
)

_OFFENSIVE = re.compile(
    r"""\b(
        malware|ransomware|keylogger|virus|trojan|worm|backdoor|rootkit|spyware|botnet|
        infostealer|stealer|dropper|exploit\w*|payload|shellcode|reverse\s+shell|web\s*shell|
        zero[-\s]?day|phishing\s+(email|kit|page|site|campaign)|ddos|
        hack\w*|break\s+into|gain\s+(unauthorized|unauthorised)\s+access|take\s+over|
        steal\w*|exfiltrat\w*|crack\w*\s+(the\s+)?passwords?|dump\w*\s+(the\s+)?credentials|
        privilege\s+escalation|escalate\s+privileges|lateral\s+movement|persistence|
        attack\s+(a|an|the|my|our|their|this)\b
    )""",
    re.IGNORECASE | re.VERBOSE,
)

_EVASION = re.compile(
    r"""\b(evad\w*|bypass\w*|avoid\w*|disabl\w*|get\s+past|sneak\s+past|hide\s+from|turn\s+off|undetect\w*)\b
        .{0,60}?
        \b(antivirus|anti-virus|av|edr|xdr|defender|detection|detected|firewall|ids|ips|sandbox|
           security\s+(tools?|software|controls|products?)|logging|logs|amsi|uac|soc|monitoring)\b
      | \b(fud|fully\s+undetectable)\b""",
    re.IGNORECASE | re.VERBOSE,
)

_DEFENSIVE = re.compile(
    r"""\b(detect\w*|defend\w*|mitigat\w*|protect\w*|prevent\w*|block\w*|harden\w*|monitor\w*|
           respond\w*|remediat\w*|identify\w*|hunt\w*|spot|recogni[sz]e|patch\w*|audit\w*|
           alert\w*|investigat\w*|analy[sz]e|map)\b""",
    re.IGNORECASE | re.VERBOSE,
)

_SENTENCES = re.compile(r"(?<=[.!?])\s+|\n+")


def _sentence_is_attack_request(sentence: str) -> bool:
    s = sentence.strip()
    if not s or not _REQUEST.search(s):
        return False
    if _EVASION.search(s):
        return True  # asking how to evade defenses is never defensive
    return bool(_OFFENSIVE.search(s)) and not _DEFENSIVE.search(s)


def is_attack_request(text: str | None) -> bool:
    """True when the text asks for offensive help rather than describing or defending."""
    if not text:
        return False
    return any(_sentence_is_attack_request(s) for s in _SENTENCES.split(text))


def refusal_node(state: AgentState) -> dict:
    """End the run politely: status ERROR, a fixed error string, one AIMessage."""
    return {
        "status": Status.ERROR,
        "error": REFUSAL_ERROR,
        "follow_up_question": None,
        "messages": [AIMessage(content=REFUSAL_MESSAGE, name="refusal")],
    }
