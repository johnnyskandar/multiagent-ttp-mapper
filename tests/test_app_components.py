"""Pure HTML and export builders in app/components.py (no Streamlit, no LLM)."""

from datetime import datetime, timedelta, timezone

from langchain_core.messages import AIMessage, ToolMessage

from app import components as ui
from attack_mapper.agents.refusal import REFUSAL_ERROR
from attack_mapper.graph import build_graph

ENTRY = {
    "technique_id": "T1566.001", "technique_name": "Spearphishing Attachment", "tactics": ["initial-access"],
    "evidence_quote": "emailed staff a Word file", "confidence": 0.8,
    "mitigations": ["M1017 User Training: Train users."], "detection_hint": "Monitor mail gateways.",
}


def test_technique_url_uses_slash_for_subtechniques():
    assert ui.technique_url("T1566.001") == "https://attack.mitre.org/techniques/T1566/001/"
    assert ui.technique_url("t1190") == "https://attack.mitre.org/techniques/T1190/"


def test_highlight_finds_exact_and_normalized_quotes_and_escapes():
    text = "The actor <b>emailed</b>\nstaff a “Word” file. Then it ran."
    out = ui.highlight_html(text, ['emailed</b> staff a "word" file', "missing quote"])
    assert "<b>" not in out and "&lt;b&gt;" in out
    assert out.count('<mark class="ev">') == 1
    assert ui.quote_spans("Then it ran.", "it ran") == [(5, 11)]


def test_result_html_escapes_model_text_and_shows_cards():
    chat = {"status": "complete", "error": None, "final_report": {
        "entries": [ENTRY], "summary": "<script>alert(1)</script>", "iocs": {"ipv4": ["1.2.3.4"], "md5": []},
        "unmapped_behaviors": [{"index": 1, "sentence": "Something else."}],
    }}
    out = ui.result_html(chat, 3.2)
    assert "<script>" not in out and "&lt;script&gt;" in out
    assert "T1566/001/" in out and "Initial Access" in out and "1.2.3.4" in out and "MD5" not in out
    assert "Unmapped behaviors (1)" in out and "3.2 s" in out


def test_outcomes_and_banners():
    assert ui.outcome("error", REFUSAL_ERROR) == "refused"
    assert "Request refused" in ui.result_html({"status": "error", "error": REFUSAL_ERROR})
    assert "No attacker behaviors" in ui.result_html({"status": "no_behaviors"})
    assert "rate limit" in ui.result_html({"status": "error", "error": "Groq rate limit reached"})


def test_timeline_shows_retry_step():
    events = [
        ["node", "validator", ["accepted_mappings", "rejections"]],
        ["route", "route_after_validator", "mapper", 1, {"rejections": 1, "max_retries": 2, "details": ["T9999: unknown_id"]}],
    ]
    out = ui.timeline_html(events, pending="mapper")
    assert "Validator rejected 1 (T9999: unknown_id), retrying (1/2)" in out
    assert "Validating mappings" in out and "running" in out


def test_messages_html_labels_tool_calls_and_results():
    ai = AIMessage(content="", tool_calls=[{"name": "extract_iocs", "args": {"text": "x"}, "id": "c1"}], name="extractor")
    tool = ToolMessage(content='{"ipv4": []}', tool_call_id="c1", name="extract_iocs")
    out = ui.messages_html([ai, tool])
    assert "AIMessage (tool call request)" in out and "agent: extractor" in out and "id=c1" in out
    assert "result of <b>extract_iocs</b>" in out and "call_id c1" in out


def test_rel_time():
    now = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
    assert ui.rel_time((now - timedelta(minutes=5)).isoformat(), now) == "5 min ago"
    assert ui.rel_time(now.isoformat(), now) == "just now"
    assert ui.rel_time("nonsense") == ""


def test_graph_dot_has_every_node_and_dashed_conditional_edges():
    dot = ui.graph_dot(build_graph().get_graph(), visited={"extractor"})
    for node in ("extractor", "mapper", "validator", "advisor", "followup", "no_results", "refusal"):
        assert f'"{node}"' in dot
    assert 'style="dashed"' in dot and "#23314a" in dot


def test_report_markdown_export():
    md = ui.report_markdown("Title", {"status": "complete", "final_report": {
        "entries": [ENTRY], "summary": "S", "iocs": {"ipv4": ["1.2.3.4"]}, "unmapped_behaviors": [],
    }})
    assert md.startswith("# Title") and "T1566/001" in md and "M1017 User Training" in md and "1.2.3.4" in md
