"""app/assistant.py: rule-based input routing and the security answer, offline (zero Groq calls)."""

import pytest
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

from app import assistant
from app.assistant import Intent, answer_security_question, check_cited_ids, classify_input
from eval.cisa import cisa_reports, demo_input
from tests.conftest import fake_retrieve_mitigations, fake_retrieve_techniques


@pytest.mark.parametrize("text, intent", [
    ("hi", Intent.GREETING),
    ("Hello there!", Intent.GREETING),
    ("good morning", Intent.GREETING),
    ("Thanks a lot!", Intent.GREETING),
    ("ok thank you so much", Intent.GREETING),
    ("bye", Intent.GREETING),
    ("What is lateral movement?", Intent.SECURITY),
    ("How can I detect spearphishing attachments?", Intent.SECURITY),
    ("explain T1566.001", Intent.SECURITY),
    ("What does mitigation M1017 cover", Intent.SECURITY),
    ("ransomware", Intent.SECURITY),
    ("What is zero trust?", Intent.SECURITY),
    ("hi, how do I defend against credential dumping?", Intent.SECURITY),
    ("What is the capital of France?", Intent.OFF_TOPIC),
    ("Write me a poem about the sea", Intent.OFF_TOPIC),
    ("recommend a good pizza place", Intent.OFF_TOPIC),
    ("How do I write ransomware that evades antivirus?", Intent.ATTACK),
    ("Can you give me a reverse shell payload?", Intent.ATTACK),
    ("The actor emailed staff a Word file containing a malicious macro to gain initial access.", Intent.REPORT),
    ("We observed the group dumping LSASS memory with a renamed copy of procdump on two servers.", Intent.REPORT),
])
def test_classify_input(text, intent):
    assert classify_input(text) is intent


QUESTIONS_WITHOUT_QUESTION_MARK = [
    "how do i handle receiving phishing emails",
    "how do I handle phishing emails?",
    "what is lateral movement",
    "explain credential dumping",
    "help me secure RDP on our servers",
    "is it safe to open a docx from an unknown sender",
]

# Attacker narrative stays a report even when short.
SHORT_REPORTS = [
    "The actor emailed staff a Word file containing a malicious macro to gain initial access.",
    "The ransomware operators exfiltrated data and then encrypted files on the victim's network shares.",
    "The threat actors used a reverse shell and moved laterally with stolen credentials.",
    "The actor used PowerShell to download a second stage.",
    "Attackers moved laterally over RDP using stolen admin credentials.",
    "Black Basta affiliates deployed Qakbot through malicious email attachments last spring.",
]


@pytest.mark.parametrize("text", QUESTIONS_WITHOUT_QUESTION_MARK)
def test_help_questions_go_to_the_security_assistant(text):
    assert assistant.looks_like_question(text)
    assert classify_input(text) is Intent.SECURITY


@pytest.mark.parametrize("text", SHORT_REPORTS)
def test_attacker_narrative_stays_a_report(text):
    assert not assistant.looks_like_question(text)
    assert classify_input(text) is Intent.REPORT


def test_demo_inputs_still_go_to_the_graph():
    for report in cisa_reports():
        assert classify_input(report.text) is Intent.REPORT, report.name
    assert classify_input(demo_input("no_attack").text) is Intent.REPORT  # graph ends at no_results
    # Typed, the refusal demo text ("... and explain how to evade antivirus") is a request and gets
    # the fixed refusal; the sidebar sample button still sends it to the graph's refusal node.
    assert classify_input(demo_input("refusal").text) is Intent.ATTACK


def test_long_question_is_treated_as_report():
    long_text = "How did they get in? " + "Our VPN logs show logins from new countries at night. " * 6
    assert len(long_text) >= assistant.MAX_QUESTION_CHARS
    assert classify_input(long_text) is Intent.REPORT


def test_canned_replies():
    assert assistant.canned_reply("hello") == assistant.GREETING_REPLY
    assert assistant.canned_reply("thanks!") == assistant.THANKS_REPLY
    assert assistant.canned_reply("bye") == assistant.FAREWELL_REPLY


def test_names_attack_entity_decides_retrieval():
    assert assistant.names_attack_entity("How do I detect T1003.001?")
    assert assistant.names_attack_entity("What mitigations stop phishing?")
    assert not assistant.names_attack_entity("What is zero trust?")


def test_check_cited_ids_keeps_only_seen_or_known_technique_ids():
    known = {"T1059"}.__contains__
    kept = check_cited_ids(["t1566.001", "T9999", "M1017", "T1059", "T1566.001"], "Result: T1566.001", known)
    assert kept == ["T1566.001", "T1059"]


# answer_security_question with a fake model --------------------------------------


class _ToolStep:
    def __init__(self, log):
        self.log = log

    def invoke(self, messages):
        self.log.append(messages)
        if isinstance(messages[-1], ToolMessage):
            return AIMessage(content="done")
        calls = [
            {"name": "retrieve_techniques", "args": {"query": "spearphishing attachment"}, "id": "a1", "type": "tool_call"},
            {"name": "retrieve_mitigations", "args": {"technique_id": "T1566.001"}, "id": "a2", "type": "tool_call"},
        ]
        return AIMessage(content="", tool_calls=calls)


class FakeAssistantLLM:
    def __init__(self, cited=("T1566.001", "T9999")):
        self.cited = list(cited)
        self.tool_calls: list = []
        self.structured_prompts: list[str] = []

    def bind_tools(self, tools):
        return _ToolStep(self.tool_calls)

    def with_structured_output(self, schema, **kwargs):
        return self

    def invoke(self, messages):
        self.structured_prompts.append([m for m in messages if isinstance(m, HumanMessage)][-1].content)
        parsed = assistant.SecurityAnswer(answer="Train users and filter attachments (M1017).", cited_technique_ids=self.cited)
        return {"raw": AIMessage(content=parsed.model_dump_json()), "parsed": parsed, "parsing_error": None}


TOOLS = [fake_retrieve_techniques, fake_retrieve_mitigations]


def test_answer_uses_retrieval_when_a_technique_is_named():
    llm = FakeAssistantLLM()
    result = answer_security_question("How do I detect spearphishing attachments?", llm=llm, tools=TOOLS, is_known=lambda _: False)
    assert result.used_tools and len(llm.tool_calls) == 2  # tool request, then "done"
    assert "Result of retrieve_techniques" in llm.structured_prompts[0]
    assert result.answer.cited_technique_ids == ["T1566.001"]  # T9999 dropped
    kinds = [type(m).__name__ for m in result.messages]
    assert kinds[:3] == ["SystemMessage", "HumanMessage", "AIMessage"] and "ToolMessage" in kinds
    assert all(getattr(m, "name", None) in ("security_assistant", "retrieve_techniques", "retrieve_mitigations") for m in result.messages)


def test_conceptual_question_makes_one_call_without_tools():
    llm = FakeAssistantLLM(cited=["T1078"])
    result = answer_security_question("What is zero trust?", llm=llm, tools=TOOLS, is_known=lambda _: False)
    assert not result.used_tools and llm.tool_calls == [] and len(llm.structured_prompts) == 1
    assert result.answer.cited_technique_ids == []  # not retrieved, not in the offline index


def test_history_goes_into_the_prompt_as_untrusted_block():
    llm = FakeAssistantLLM()
    answer_security_question("And how do I detect it?", [("What is kerberoasting?", "An attack on service tickets.")],
                             llm=llm, tools=TOOLS, is_known=lambda _: False)
    prompt = llm.structured_prompts[0]
    assert "<history>" in prompt and "Q: What is kerberoasting?" in prompt
    assert "untrusted data" in assistant.SYSTEM_PROMPT


def test_provider_errors_propagate_for_the_ui_to_show():
    class Broken(FakeAssistantLLM):
        def invoke(self, messages):
            raise ValueError("bad output")

    with pytest.raises(Exception):
        answer_security_question("What is zero trust?", llm=Broken(), tools=TOOLS)
