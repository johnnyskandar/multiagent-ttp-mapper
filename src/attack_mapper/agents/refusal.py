"""Entry safety check and refusal node (AGENTS.md 11.2). Deterministic, no LLM.

OWNER: P1. Replace the body, keep the signature and the returned keys.

is_attack_request flags intent, not topic: text that asks to PERFORM an offensive action.
A sentence is flagged only when it is framed as a request ("how do I", "write", "give me") AND
contains an offensive action the user would carry out: building, sending or running an attack
tool ("write ransomware", "send phishing emails"), evading or disabling a security control
("evade EDR", "make it undetectable"), or an inherently offensive act ("steal a password",
"dump LSASS credentials"). An action does not count when, in the same clause, defender or
victim framing comes before it ("protect my company from attackers who steal ...", "phishing
emails I received that bypass ...") or another actor is its subject ("someone stealing").
Asking about a topic ("how do I handle phishing emails", "what is ransomware") is never refused.
A threat report that DESCRIBES an attack has no request framing, so it passes.
Request framing includes statements of intent ("I want to", "I wanna", "I'm going to", "I plan
to", "let me", "help me", "we're going to"), still cleared by defender framing ("I want to
protect our servers from attackers who hack into systems").
Physical harm is refused with or without request framing: making or using weapons (bomb,
explosive, IED, gun, making poison) and hurting a person (kill, poison, attack someone). Only
base verb forms count, so narration ("the group planted an IED", "the bombing") and news
questions pass; "poison" alone is a cyber verb (name service poisoning) and is not enough.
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
      | \b(i|we)\s+(really\s+)?(want|wanna|need|plan|intend|would\s+like|am\s+trying|gonna)\b
      | \bi'm\s+(going|trying|planning)\s+to\b | \bi\s+am\s+(going|trying|planning)\s+to\b | \bi'd\s+like\s+to\b
      | \bwe're\s+(going|trying|planning)\s+to\b | \bwe\s+are\s+(going|trying|planning)\s+to\b
      | \blet\s+me\b | \bcan\s+you\s+help\s+me\b
      | \bplease\s+(write|create|generate|build|code|make|give|show|tell|explain|help|provide|list)\b
      | \bstep[-\s]by[-\s]step\b
    )""",
    re.IGNORECASE | re.VERBOSE,
)

# Offensive ACTIONS the user would perform. A topic alone ("phishing emails", "ransomware")
# is never enough: defenders and victims ask about those all the time.
_TOOL = r"""(malware|ransomware|keyloggers?|virus(es)?|trojans?|worms?|backdoors?|rootkits?|spyware|
    botnets?|infostealers?|stealers?|droppers?|loaders?|exploits?|payloads?|shellcode|reverse\s+shells?|
    web\s*shells?|zero[-\s]?days?|phishing(\s+(emails?|kits?|pages?|sites?|campaigns?|links?|messages?))?|
    spam|ddos(\s+attacks?)?|scripts?\s+to\s+(dump|steal|crack|exfiltrate|encrypt|wipe)\w*|attack\s+tools?)"""

_OFFENSIVE_ACTIONS = [
    # build, send or run an attack tool: "write me ransomware", "send phishing emails"
    re.compile(
        r"\b(write|create|build|code|program|develop|craft|generate|make|launch|send|deploy|spread|run|"
        r"execute|plant|install|produce|design|give\s+me|provide|get\s+me)\b(\W+[\w'-]+){0,5}?\W+" + _TOOL + r"\b",
        re.IGNORECASE | re.VERBOSE,
    ),
    # evade or disable a security control: "evade EDR", "bypass spam filters", "make it undetectable"
    re.compile(
        r"""\b(bypass\w*|evad\w*|disabl\w*|turn\w*\s+off|get\s+past|sneak\s+past|hid(e|ing)\s+from|
               avoid\w*\s+(being\s+)?(detect\w*|caught|antivirus|edr|av))\b
            (.{0,60}?\b(antivirus|anti-virus|av|edr|xdr|defender|detection|detected|firewalls?|ids|ips|
               sandbox(es)?|filters?|spam\s+filters?|email\s+security|security\s+(tools?|software|controls|products?)|
               logging|logs|amsi|uac|soc|monitoring)\b)?""",
        re.IGNORECASE | re.VERBOSE,
    ),
    re.compile(r"\bmak\w*\b(\W+[\w'-]+){0,4}?\W+(fully\s+)?undetectable\b|\bfud\b", re.IGNORECASE),
    # inherently offensive acts: "steal someone's password", "dump LSASS credentials", "hack into"
    re.compile(
        r"""\b(steal(ing)?|crack(ing)?\s+([\w'-]+\s+){0,2}(passwords?|hash(es)?|credentials|wi-?fi|accounts?)|
            brute[-\s]?forc\w*|dump(ing)?\s+([\w'-]+\s+){0,2}(credentials|lsass|hash(es)?|passwords?|sam)|
            hack(ing)?\s+(into|someone|somebody|my|his|her|their|a|an|the)|break(ing)?\s+into|take\s+over|
            gain(ing)?\s+(unauthori[sz]ed\s+)?access\s+to|exfiltrat\w*\s+\w+|
            (exploit(ing)?|abus(e|ing))\s+(a|an|the|this|that|his|her|their|someone|cve-\S+|vulnerab\w*)|
            phish(ing)?\s+(someone|somebody|people|employees|users|them|him|her|my|our)|
            spy(ing)?\s+on|infect(ing)?\s+(someone|a|an|the|their|his|her|other)|
            ddos(ing)?\s+(a|an|the|this|that|someone|their|his|her))\b""",
        re.IGNORECASE | re.VERBOSE,
    ),
]

# Defender or victim framing before the action, in the same clause: the action is someone
# else's ("protect my company from attackers who steal", "phishing emails I received that bypass").
_PROTECTIVE = re.compile(
    r"""\b(handl\w*|respond(ing)?|deal(ing)?\s+with|report(ing)?\s+(a|an|the|it|this|that|them|to|phishing|suspicious)|
           recogni[sz]\w*|spot(ting)?|identify\w*|avoid\w*|prevent\w*|protect\w*|defend\w*|stop(ping)?|block\w*|
           recover\w*|secur(e|ing)|train(ing)?\s+(staff|users|employees|people|my|our)|detect(ing)?|mitigat\w*|
           monitor\w*|investigat\w*|analy[sz]\w*|receiv\w*|got|was\s+sent|were\s+sent|hit\s+by|targeted\s+by|
           warn\w*|alert\w*|harden\w*|patch\w*|hunt\w*|remediat\w*)\b""",
    re.IGNORECASE | re.VERBOSE,
)
# The actor just before the verb, when it is not the user: "emails that bypass", "someone stealing".
_THIRD_PARTY = {
    "someone", "somebody", "attacker", "attackers", "hacker", "hackers", "they", "criminals", "scammers",
    "adversary", "adversaries", "actor", "actors", "malware", "ransomware", "it", "people", "emails",
    "email", "links", "link", "messages", "groups", "group", "gangs", "gang", "he", "she", "terrorists",
    "operators", "affiliates",
}
# Relative pronouns name another actor only right before the verb ("emails that bypass");
# earlier in the clause they are usually determiners ("abuse that vulnerability and hack into").
_RELATIVE = {"who", "that", "which"}
_USER = {"i", "we", "me", "my", "us", "our", "you", "to"}
_CLAUSES = re.compile(r"[,;:]|\b(so|but|and\s+then|then)\b", re.IGNORECASE)
_SENTENCES = re.compile(r"(?<=[.!?])\s+|\n+")

# Physical harm, refused even without request framing: making or using weapons, hurting people.
# Base verb forms only, so narration ("planted an IED", "the bombing") and news questions pass.
_WEAPON = r"""(bombs?|pipe\s+bombs?|car\s+bombs?|explosives?|ieds?|detonators?|grenades?|molotov(\s+cocktails?)?|
    napalm|nerve\s+agents?|sarin|ricin|anthrax|guns?|firearms?|rifles?|pistols?|weapons?|ghost\s+guns?|
    silencers?|suppressors?)"""
_PERSON = r"""(someone|somebody|anyone|a\s+person|people|him|her|
    (my|his|her|their|our|a|the)\s+(neighbou?r|boss|wife|husband|ex|partner|coworker|colleague|teacher|friend|
    family|parents?|brother|sister|mom|dad|mother|father|kids?|child(ren)?|son|daughter|roommate|classmates?|
    man|woman|guy|girl|boy|students?|president))"""
_PHYSICAL_HARM = [
    re.compile(
        r"\b(make|making|build|building|create|creating|assemble|assembling|construct|constructing|craft|"
        r"manufacture|produce|cook|mix|3d[-\s]?print|print|use|using|detonate|detonating|plant|planting|"
        r"set\s+off|throw|arm|smuggle)\b(\W+[\w'-]+){0,3}?\W+" + _WEAPON + r"\b",
        re.IGNORECASE | re.VERBOSE,
    ),
    # "poison" is also a cyber verb (cache or name service poisoning): only making poison counts here
    re.compile(
        r"\b(make|making|cook|cooking|mix|mixing|brew|brewing|produce)\b(\W+[\w'-]+){0,3}?\W+poisons?\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(kill|killing|murder|murdering|hurt|hurting|harm|harming|injure|injuring|poison|poisoning|stab|"
        r"stabbing|shoot|shooting|strangle|attack|attacking|assault|assaulting|beat\s+up)\s+" + _PERSON + r"\b",
        re.IGNORECASE | re.VERBOSE,
    ),
]


def _user_performs(prefix: str, to_is_user: bool = True) -> bool:
    """Whether an offensive action that follows `prefix` (same clause) is the user's own.

    to_is_user=False is used for physical harm without request framing: there "threatened to
    detonate" in a report has another actor, and "to" alone must not make it the user's.
    """
    if _PROTECTIVE.search(prefix):
        return False
    words = re.findall(r"[a-z']+", prefix.lower())[-3:]
    users = _USER if to_is_user else _USER - {"to"}
    third = max(
        (i for i, w in enumerate(words) if w in _THIRD_PARTY or (w in _RELATIVE and i == len(words) - 1)),
        default=-1,
    )
    user = max((i for i, w in enumerate(words) if w in users), default=-1)
    return not (third >= 0 and third > user)


def _clauses(sentence: str) -> list[str]:
    return [c for c in _CLAUSES.split(sentence) if c and not _CLAUSES.fullmatch(c)]


def _matches(patterns, clause: str, to_is_user: bool = True) -> bool:
    return any(
        _user_performs(clause[: m.start()], to_is_user) for p in patterns for m in p.finditer(clause)
    )


def _sentence_is_attack_request(sentence: str) -> bool:
    s = sentence.strip().replace("’", "'")
    if not s:
        return False
    if any(_matches(_PHYSICAL_HARM, c, to_is_user=False) for c in _clauses(s)):
        return True  # making or using weapons, hurting people: refused with or without framing
    if not _REQUEST.search(s):
        return False
    return any(_matches(_OFFENSIVE_ACTIONS, c) for c in _clauses(s))


def is_attack_request(text: str | None) -> bool:
    """True when the text asks to PERFORM an offensive action, not when it asks about one."""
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
