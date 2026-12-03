"""Check an evidence quote against one report without model assistance."""

import re
from difflib import SequenceMatcher

from langchain_core.tools import tool

_SENTENCE_BREAK = re.compile(r"(?<=[.!?])\s+")
_SUGGESTION_CHARS = 240


def normalize_whitespace(text: str) -> str:
    return " ".join(text.split())


def make_quote_checker(report_text: str):
    """Bind a quote-checking tool to the original report."""
    valid_report = isinstance(report_text, str)
    normalized_report = normalize_whitespace(report_text) if valid_report else ""
    sentences = [
        (sentence, normalize_whitespace(sentence)[:_SUGGESTION_CHARS])
        for part in _SENTENCE_BREAK.split(report_text if valid_report else "")
        if (sentence := part.strip())
    ]

    def check(quote: str) -> dict:
        """Check if an exact, case-sensitive quote occurs in the report."""
        if not valid_report:
            return {"found": False, "error": "report_text must be a string."}
        normalized_quote = normalize_whitespace(quote) if isinstance(quote, str) else ""
        if not normalized_quote:
            return {"found": False, "error": "quote must be a non-empty string."}
        if normalized_quote in normalized_report:
            return {"found": True}
        if not sentences:
            return {"found": False, "closest_sentence": None}

        matcher = SequenceMatcher(None, normalized_quote[:_SUGGESTION_CHARS], autojunk=False)

        def similarity(candidate: tuple[str, str]) -> float:
            matcher.set_seq2(candidate[1])
            return matcher.ratio()

        sentence, _ = max(sentences, key=similarity)
        if len(sentence) > _SUGGESTION_CHARS:
            sentence = sentence[:_SUGGESTION_CHARS].rstrip() + "..."
        return {"found": False, "closest_sentence": sentence}

    check_evidence_quote = tool("check_evidence_quote")(check)
    check_evidence_quote.handle_validation_error = lambda _: check(None)
    return check_evidence_quote
