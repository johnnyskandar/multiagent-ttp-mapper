"""Shared test fixtures. The fake LLM here exists only for offline tests; src/ never uses it."""

import json
import re

import pytest
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.tools import tool

from attack_mapper.state import (
    Behavior,
    ExtractionResult,
    FinalReport,
    FollowupAnswer,
    Mapping,
    MappingBatch,
    ReportEntry,
    ValidationReport,
)

_REPORT = re.compile(r"<report>\n(.*?)\n</report>", re.DOTALL)


def report_from(messages) -> str:
    """The report text the agent put between <report> tags in its last HumanMessage."""
    human = [m for m in messages if isinstance(m, HumanMessage)][-1]
    match = _REPORT.search(human.content)
    return match.group(1) if match else ""


class _FakeToolStep:
    def invoke(self, messages):
        if isinstance(messages[-1], ToolMessage):
            return AIMessage(content="IOCs extracted, listing behaviors next.")
        call = {"name": "extract_iocs", "args": {"text": report_from(messages)}, "id": "fake-1", "type": "tool_call"}
        return AIMessage(content="", tool_calls=[call])


class _FakeStructuredStep:
    def invoke(self, messages):
        # Every sentence of the report becomes one behavior, taken from the input as is.
        sentences = [s for s in re.split(r"(?<=\.)\s+", report_from(messages).strip()) if s]
        parsed = ExtractionResult(behaviors=[Behavior(index=i, sentence=s) for i, s in enumerate(sentences)])
        return {"raw": AIMessage(content=parsed.model_dump_json()), "parsed": parsed, "parsing_error": None}


class FakeExtractorLLM:
    """Offline stand-in for the chat model used by the Extractor."""

    def bind_tools(self, tools):
        return _FakeToolStep()

    def with_structured_output(self, schema, **kwargs):
        return _FakeStructuredStep()


# Mapper fakes ------------------------------------------------------------------

# A few real ATT&CK techniques with keywords, standing in for the Chroma index offline.
FIXTURE_TECHNIQUES = [
    ("T1566.001", "Spearphishing Attachment", ["initial-access"], {"email", "emailed", "attachment", "word", "file", "macro", "phishing"}),
    ("T1204.002", "Malicious File", ["execution"], {"file", "macro", "opened", "user"}),
    ("T1105", "Ingress Tool Transfer", ["command-and-control"], {"download", "downloaded", "loader", "tool"}),
    ("T1053.005", "Scheduled Task", ["execution", "persistence", "privilege-escalation"], {"scheduled", "task"}),
    ("T1003.001", "LSASS Memory", ["credential-access"], {"lsass", "credentials", "dumped", "memory"}),
    ("T1486", "Data Encrypted for Impact", ["impact"], {"encrypted", "ransom", "files"}),
]


def fixture_search(query: str, k: int = 8) -> list[dict]:
    """Keyword overlap search over FIXTURE_TECHNIQUES, best first."""
    words = set(re.findall(r"[a-z0-9]+", query.lower()))
    scored = []
    for tid, name, tactics, keywords in FIXTURE_TECHNIQUES:
        overlap = len(words & keywords) + (tid.lower() in query.lower())
        if overlap:
            scored.append({
                "id": tid, "name": name, "tactics": tactics, "snippet": f"{name} fixture text",
                "detection": f"Monitor for {name.lower()} activity.", "score": round(min(1.0, overlap / len(keywords)), 4),
            })
    return sorted(scored, key=lambda r: r["score"], reverse=True)[:k]


@tool("retrieve_techniques")
def fake_retrieve_techniques(query: str, k: int = 8) -> list[dict]:
    """Offline stand-in for rag.retrievers.retrieve_techniques."""
    return fixture_search(query, k)


_BEHAVIOR_LINE = re.compile(r"^\[(\d+)\] (.+)$", re.MULTILINE)
_REJECTED_LINE = re.compile(r"^\s+Rejected earlier: (\S+) ", re.MULTILINE)
_CALL_LINE = re.compile(r"^Tool call retrieve_techniques \(call (\S+)\): (.+)$", re.MULTILINE)
_RESULT_LINE = re.compile(r"^Result of retrieve_techniques \(call (\S+)\)(?: ERROR)?: (.+)$", re.MULTILINE)


def behaviors_from(messages) -> dict[int, str]:
    human = [m for m in messages if isinstance(m, HumanMessage)][-1]
    return {int(i): s for i, s in _BEHAVIOR_LINE.findall(human.content)}


class _FakeMapperToolStep:
    def invoke(self, messages):
        if isinstance(messages[-1], ToolMessage):
            return AIMessage(content="Searched every behavior.")
        calls = [
            {"name": "retrieve_techniques", "args": {"behavior_index": i, "query": s}, "id": f"fake-{i}", "type": "tool_call"}
            for i, s in behaviors_from(messages).items()
        ]
        return AIMessage(content="", tool_calls=calls)


class _FakeMapperStructuredStep:
    def invoke(self, messages):
        # Picks the best retrieved ID per behavior that was not rejected before.
        prompt = [m for m in messages if isinstance(m, HumanMessage)][-1].content
        rejected = set(_REJECTED_LINE.findall(prompt))
        call_to_index = {cid: json.loads(args)["behavior_index"] for cid, args in _CALL_LINE.findall(prompt)}
        sentences = behaviors_from(messages)
        mappings, unmapped = [], []
        for cid, payload in _RESULT_LINE.findall(prompt):
            index = call_to_index.get(cid)
            results = json.loads(payload)
            pick = next((r for r in results if r["id"] not in rejected), None) if isinstance(results, list) else None
            if index is None:
                continue
            if pick is None:
                unmapped.append(index)
                continue
            mappings.append(Mapping(
                behavior_index=index, technique_id=pick["id"], technique_name=pick["name"],
                evidence_quote=sentences[index], confidence=min(1.0, pick["score"]), reasoning="best retrieved match",
            ))
        parsed = MappingBatch(mappings=mappings, unmapped_indices=unmapped)
        return {"raw": AIMessage(content=parsed.model_dump_json()), "parsed": parsed, "parsing_error": None}


class FakeMapperLLM:
    """Offline stand-in for the chat model used by the Mapper."""

    def bind_tools(self, tools):
        return _FakeMapperToolStep()

    def with_structured_output(self, schema, **kwargs):
        return _FakeMapperStructuredStep()


# Advisor fakes -----------------------------------------------------------------

# Real ATT&CK mitigation IDs and names for the fixture techniques; T1566 is the parent fallback.
FIXTURE_MITIGATIONS = {
    "T1566.001": [("M1049", "Antivirus/Antimalware"), ("M1031", "Network Intrusion Prevention"), ("M1017", "User Training")],
    "T1566": [("M1054", "Software Configuration"), ("M1017", "User Training")],
    "T1053.005": [("M1047", "Audit"), ("M1028", "Operating System Configuration"), ("M1026", "Privileged Account Management")],
    "T1105": [("M1031", "Network Intrusion Prevention")],
    "T1204.002": [("M1038", "Execution Prevention"), ("M1017", "User Training")],
}


def fixture_mitigations(technique_id: str, k: int = 3) -> list[dict]:
    tid = technique_id.strip().upper()
    for candidate in dict.fromkeys([tid, tid.split(".")[0]]):
        if candidate in FIXTURE_MITIGATIONS:
            return [
                {"mitigation_id": mid, "name": name, "how_it_applies": f"Apply {name.lower()} against {candidate}. " * 20,
                 "technique_id": candidate}
                for mid, name in FIXTURE_MITIGATIONS[candidate][:k]
            ]
    return []


@tool("retrieve_mitigations")
def fake_retrieve_mitigations(technique_id: str, k: int = 3) -> list[dict]:
    """Offline stand-in for rag.retrievers.retrieve_mitigations."""
    return fixture_mitigations(technique_id, k)


_MAPPING_LINE = re.compile(r'^\[(\d+)\] (\S+) (.+?) \| quote: "(.*)"$', re.MULTILINE)
_DETECTION_LINE = re.compile(r"^\s+Detection: (.*)$", re.MULTILINE)
_MITIGATION_CALL = re.compile(r"^Tool call retrieve_mitigations \(call (\S+)\): (.+)$", re.MULTILINE)
_MITIGATION_RESULT = re.compile(r"^Result of retrieve_mitigations \(call (\S+)\)(?: ERROR)?: (.+)$", re.MULTILINE)


class _FakeAdvisorToolStep:
    def invoke(self, messages):
        if isinstance(messages[-1], ToolMessage):
            return AIMessage(content="Mitigations retrieved.")
        prompt = [m for m in messages if isinstance(m, HumanMessage)][-1].content
        ids = list(dict.fromkeys(tid for _, tid, _, _ in _MAPPING_LINE.findall(prompt)))
        calls = [
            {"name": "retrieve_mitigations", "args": {"technique_id": tid}, "id": f"fake-m{i}", "type": "tool_call"}
            for i, tid in enumerate(ids)
        ]
        return AIMessage(content="", tool_calls=calls)


class _FakeAdvisorStructuredStep:
    def invoke(self, messages):
        # Builds entries from the listed mappings and the retrieved mitigations in the prompt.
        prompt = [m for m in messages if isinstance(m, HumanMessage)][-1].content
        call_to_id = {cid: json.loads(args)["technique_id"] for cid, args in _MITIGATION_CALL.findall(prompt)}
        mitigations: dict[str, list[str]] = {}
        for cid, payload in _MITIGATION_RESULT.findall(prompt):
            results = json.loads(payload)
            if isinstance(results, list):
                mitigations[call_to_id[cid]] = [f"{r['mitigation_id']} {r['name']}: {r['how_it_applies']}" for r in results]
        detections = _DETECTION_LINE.findall(prompt)
        entries = []
        for (n, tid, name, quote), detection in zip(_MAPPING_LINE.findall(prompt), detections):
            entries.append(ReportEntry(
                technique_id=tid, technique_name=name, evidence_quote=quote, confidence=0.5,
                mitigations=mitigations.get(tid, []),
                detection_hint=None if detection.startswith("(none") else detection,
            ))
        parsed = FinalReport(entries=entries, summary=f"{len(entries)} technique(s) observed; apply the listed mitigations.")
        return {"raw": AIMessage(content=parsed.model_dump_json()), "parsed": parsed, "parsing_error": None}


class FakeAdvisorLLM:
    """Offline stand-in for the chat model used by the Advisor."""

    def bind_tools(self, tools):
        return _FakeAdvisorToolStep()

    def with_structured_output(self, schema, **kwargs):
        return _FakeAdvisorStructuredStep()


# Follow-up fakes ---------------------------------------------------------------

_QUESTION = re.compile(r"<question>\n(.*?)\n</question>", re.DOTALL)
_REPORT_ID_LINE = re.compile(r"^(T\d{4}(?:\.\d{3})?) ", re.MULTILINE)
_HISTORY_Q = re.compile(r"^Q: ", re.MULTILINE)

# Prompts the fake Follow-up model received in the current test, newest last.
FOLLOWUP_PROMPTS: list[str] = []


class _FakeFollowupToolStep:
    def invoke(self, messages):
        if isinstance(messages[-1], ToolMessage):
            return AIMessage(content="Looked it up.")
        prompt = [m for m in messages if isinstance(m, HumanMessage)][-1].content
        FOLLOWUP_PROMPTS.append(prompt)
        question = _QUESTION.search(prompt).group(1)
        call = {"name": "retrieve_techniques", "args": {"query": question}, "id": "fake-f1", "type": "tool_call"}
        return AIMessage(content="", tool_calls=[call])


class _FakeFollowupStructuredStep:
    def invoke(self, messages):
        # The answer echoes the question and names the report IDs and the history it was given.
        prompt = [m for m in messages if isinstance(m, HumanMessage)][-1].content
        question = _QUESTION.search(prompt).group(1)
        report = prompt.split("</report>")[0]
        ids = list(dict.fromkeys(_REPORT_ID_LINE.findall(report)))
        earlier = len(_HISTORY_Q.findall(prompt))
        text = f"Answer to '{question}': the report lists {', '.join(ids) or 'no techniques'}. Earlier questions seen: {earlier}."
        parsed = FollowupAnswer(answer=text, cited_technique_ids=ids)
        return {"raw": AIMessage(content=parsed.model_dump_json()), "parsed": parsed, "parsing_error": None}


class FakeFollowupLLM:
    """Offline stand-in for the chat model used by the Follow-up agent."""

    def bind_tools(self, tools):
        return _FakeFollowupToolStep()

    def with_structured_output(self, schema, **kwargs):
        return _FakeFollowupStructuredStep()




def validator_candidates(messages):
    human = next(m for m in reversed(messages) if isinstance(m, HumanMessage))
    block = human.content.split("<candidates>\n", 1)[1]
    return json.JSONDecoder().raw_decode(block)[0]


def fake_validator_id(technique_id: str) -> dict:
    """Stand in for the offline catalog when only the agent is under test."""
    tid = technique_id.upper()
    if tid in {"T1066", "T1153"}:
        result = {"valid": False, "reason": "deprecated_id"}
        if tid == "T1066":
            result["revoked_by"] = "T1027.005"
        return result
    for candidate, name, _, _ in FIXTURE_TECHNIQUES:
        if candidate == tid:
            return {"valid": True, "id": tid, "name": name, "description": f"Fixture about {name}."}
    return {"valid": False, "reason": "unknown_id"}


fake_validator_id_tool = tool("validate_technique_id")(fake_validator_id)


class _FakeValidatorToolStep:
    def invoke(self, messages):
        if isinstance(messages[-1], ToolMessage):
            return AIMessage(content="Finished checking the candidates.")
        calls = []
        for candidate in validator_candidates(messages):
            index = candidate["behavior_index"]
            calls.extend([
                {"name": "validate_technique_id", "args": {"technique_id": candidate["technique_id"]},
                 "id": f"validator-id-{index}", "type": "tool_call"},
                {"name": "check_evidence_quote", "args": {"quote": candidate["evidence_quote"]},
                 "id": f"validator-quote-{index}", "type": "tool_call"},
            ])
        return AIMessage(content="", tool_calls=calls)


class FakeValidatorLLM:
    def __init__(self, decide=None):
        self.decide = decide
        self.structured_attempts = 0

    def bind_tools(self, tools):
        return _FakeValidatorToolStep()

    def with_structured_output(self, schema, **kwargs):
        assert schema is ValidationReport
        return self

    def invoke(self, messages):
        self.structured_attempts += 1
        candidates = validator_candidates(messages)
        parsed = (
            self.decide(candidates) if self.decide else
            ValidationReport(accepted_indices=[c["behavior_index"] for c in candidates], rejections=[])
        )
        if parsed is None:
            return {"raw": AIMessage(content="invalid"), "parsed": None, "parsing_error": ValueError("fixture")}
        return {"raw": AIMessage(content=parsed.model_dump_json()), "parsed": parsed, "parsing_error": None}


# Question node fakes ---------------------------------------------------------------

# Prompts the fake question model received in the current test, newest last.
QUESTION_PROMPTS: list[str] = []


class _FakeQuestionToolStep:
    def invoke(self, messages):
        if isinstance(messages[-1], ToolMessage):
            return AIMessage(content="done")
        question = _QUESTION.search([m for m in messages if isinstance(m, HumanMessage)][-1].content).group(1)
        call = {"name": "retrieve_techniques", "args": {"query": question}, "id": "fake-q1", "type": "tool_call"}
        return AIMessage(content="", tool_calls=[call])


class _FakeQuestionStructuredStep:
    def invoke(self, messages):
        from attack_mapper.agents.question import SecurityAnswer

        prompt = [m for m in messages if isinstance(m, HumanMessage)][-1].content
        QUESTION_PROMPTS.append(prompt)
        ids = list(dict.fromkeys(re.findall(r'"id": "(T\d{4}(?:\.\d{3})?)"', prompt)))
        parsed = SecurityAnswer(answer=f"Defensive answer citing {', '.join(ids) or 'no techniques'}.", cited_technique_ids=ids + ["T9999"])
        return {"raw": AIMessage(content=parsed.model_dump_json()), "parsed": parsed, "parsing_error": None}


class FakeQuestionLLM:
    """Offline stand-in for the chat model used by the question node."""

    def bind_tools(self, tools):
        return _FakeQuestionToolStep()

    def with_structured_output(self, schema, **kwargs):
        return _FakeQuestionStructuredStep()


@pytest.fixture(autouse=True)
def offline_agents(request, monkeypatch):
    """Graph tests run offline unless marked llm. Only the agent modules' own references are
    patched; rag.retrievers itself stays real for test_retrievers.py."""
    if "llm" in request.keywords:
        return
    monkeypatch.setattr("attack_mapper.agents.extractor.get_llm", lambda *a, **k: FakeExtractorLLM())
    monkeypatch.setattr("attack_mapper.agents.mapper.get_llm", lambda *a, **k: FakeMapperLLM())
    monkeypatch.setattr("attack_mapper.agents.mapper.retrieve_techniques", fake_retrieve_techniques)
    monkeypatch.setattr("attack_mapper.agents.validator.get_llm", lambda *a, **k: FakeValidatorLLM())
    monkeypatch.setattr("attack_mapper.agents.validator.validate_technique_id", fake_validator_id)
    monkeypatch.setattr("attack_mapper.agents.validator.validate_technique_id_tool", fake_validator_id_tool)
    monkeypatch.setattr("attack_mapper.agents.advisor.get_llm", lambda *a, **k: FakeAdvisorLLM())
    monkeypatch.setattr("attack_mapper.agents.advisor.retrieve_mitigations", fake_retrieve_mitigations)
    monkeypatch.setattr("attack_mapper.agents.advisor.retrieve_techniques", fake_retrieve_techniques)
    FOLLOWUP_PROMPTS.clear()
    monkeypatch.setattr("attack_mapper.agents.followup.get_llm", lambda *a, **k: FakeFollowupLLM())
    monkeypatch.setattr("attack_mapper.agents.followup.retrieve_techniques", fake_retrieve_techniques)
    monkeypatch.setattr("attack_mapper.agents.followup.retrieve_mitigations", fake_retrieve_mitigations)
    QUESTION_PROMPTS.clear()
    monkeypatch.setattr("attack_mapper.agents.question.get_llm", lambda *a, **k: FakeQuestionLLM())
    monkeypatch.setattr("attack_mapper.agents.question.retrieve_techniques", fake_retrieve_techniques)
    monkeypatch.setattr("attack_mapper.agents.question.retrieve_mitigations", fake_retrieve_mitigations)
    monkeypatch.setattr("attack_mapper.agents.question.validate_technique_id", fake_validator_id)
