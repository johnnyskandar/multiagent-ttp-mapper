"""HTML builders and Streamlit renderers for the chat UI.

Every piece of report, model or tool text is escaped with html.escape before it is put into
HTML: report text is untrusted data. The pure builders (no Streamlit calls) are kept apart
from the render_* functions so they are easy to test.
"""

import html
import json
import re
from datetime import datetime, timezone
from typing import Any

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage

from attack_mapper.agents.refusal import REFUSAL_ERROR, REFUSAL_MESSAGE

ATTACK_URL = "https://attack.mitre.org/techniques/"

NODE_LABELS = {
    "extractor": "Extracting behaviors",
    "mapper": "Mapping to ATT&CK",
    "validator": "Validating mappings",
    "advisor": "Writing defensive advice",
    "followup": "Answering the follow-up question",
    "no_results": "No attacker behaviors found",
    "refusal": "Safety check: request refused",
    "security_assistant": "Answering as a defensive security assistant",
    "question": "No behaviors found, answering it as a question",
}
# Fixed edges of the graph (graph.py): which node always runs after this one.
NEXT_NODE = {"mapper": "validator"}

TACTIC_COLORS = {
    "reconnaissance": "#8b949e",
    "resource-development": "#a5a5ff",
    "initial-access": "#ff7b72",
    "execution": "#ffa657",
    "persistence": "#e3b341",
    "privilege-escalation": "#d29922",
    "defense-evasion": "#7ee787",
    "stealth": "#7ee787",
    "defense-impairment": "#56d364",
    "credential-access": "#f778ba",
    "discovery": "#79c0ff",
    "lateral-movement": "#58a6ff",
    "collection": "#a371f7",
    "command-and-control": "#d2a8ff",
    "exfiltration": "#ff9bce",
    "impact": "#ff6a69",
}

STATUS_BADGES = {
    "complete": ("complete", "Complete"),
    "complete_with_unmapped": ("partial", "Partial"),
    "no_behaviors": ("empty", "No behaviors"),
    "refused": ("refused", "Refused"),
    "error": ("error", "Error"),
    "running": ("running", "Running"),
    "assistant": ("qa", "Q&A"),
}

IOC_LABELS = {
    "ipv4": "IPv4", "ipv6": "IPv6", "urls": "URLs", "domains": "Domains", "emails": "Emails",
    "md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "cves": "CVEs",
}


def esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


# small helpers -----------------------------------------------------------------


def technique_url(technique_id: str) -> str:
    """attack.mitre.org page: T1566.001 -> .../techniques/T1566/001/"""
    return ATTACK_URL + technique_id.strip().upper().replace(".", "/") + "/"


def outcome(status: str | None, error: str | None) -> str:
    """The badge key of a run: refused is an ERROR status with the refusal error."""
    if status == "error" and error == REFUSAL_ERROR:
        return "refused"
    return status or "running"


def badge(kind: str, text: str | None = None) -> str:
    css, label = STATUS_BADGES.get(kind, (kind, kind.replace("_", " ").title()))
    return f'<span class="badge {css}">{esc(text or label)}</span>'


def rel_time(iso: str, now: datetime | None = None) -> str:
    try:
        then = datetime.fromisoformat(iso)
    except (TypeError, ValueError):
        return ""
    seconds = max(0, int(((now or datetime.now(timezone.utc)) - then).total_seconds()))
    for unit, size in (("d", 86400), ("h", 3600), ("min", 60)):
        if seconds >= size:
            return f"{seconds // size} {unit} ago"
    return "just now"


def tactic_chip(tactic: str) -> str:
    slug = re.sub(r"[\s_]+", "-", tactic.strip().lower())
    color = TACTIC_COLORS.get(slug, "#8b93a3")
    r, g, b = (int(color[i : i + 2], 16) for i in (1, 3, 5))
    style = f"color:{color};border-color:rgba({r},{g},{b},.45);background:rgba({r},{g},{b},.12)"
    return f'<span class="chip" style="{style}">{esc(slug.replace("-", " ").title())}</span>'


def id_chip(technique_id: str) -> str:
    return f'<a class="chip id" href="{esc(technique_url(technique_id))}" target="_blank">{esc(technique_id)}</a>'


def preview_lines(text: str, lines: int = 4, max_chars: int = 420) -> tuple[str, bool]:
    """The first lines of the report, and whether anything was cut."""
    stripped = text.strip()
    cut = "\n".join(stripped.splitlines()[:lines])
    if len(cut) > max_chars:
        cut = cut[:max_chars].rsplit(" ", 1)[0] + " ..."
    return cut, cut != stripped


# evidence highlighting -------------------------------------------------------------


def quote_spans(text: str, quote: str) -> list[tuple[int, int]]:
    """Where a quote occurs in the text: exact first, then ignoring case, whitespace and quote style."""
    quote = quote.strip()
    if not quote:
        return []
    start = text.find(quote)
    if start >= 0:
        return [(start, start + len(quote))]
    words = re.findall(r"\w+|[^\w\s]", quote.replace("“", '"').replace("”", '"').replace("’", "'"))
    if not words:
        return []
    quote_class = {'"': "[\"“”]", "'": "['‘’]"}
    parts = [quote_class.get(w, re.escape(w)) for w in words]
    match = re.search(r"\s*".join(parts), text, re.IGNORECASE)
    return [match.span()] if match else []


def highlight_html(text: str, quotes: list[str]) -> str:
    """The escaped report with each found evidence quote wrapped in <mark>."""
    spans = sorted(s for q in quotes for s in quote_spans(text, q))
    merged: list[list[int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    out, pos = [], 0
    for start, end in merged:
        out.append(esc(text[pos:start]))
        out.append(f'<mark class="ev">{esc(text[start:end])}</mark>')
        pos = end
    out.append(esc(text[pos:]))
    return f'<div class="report-full">{"".join(out)}</div>'


# result card -------------------------------------------------------------------


def _mitigation_item(text: str) -> str:
    match = re.match(r"^\s*(M\d{4})\s+([^:]+):\s*(.*)$", text, re.DOTALL)
    if not match:
        return f"<li>{esc(text)}</li>"
    mid, name, how = match.groups()
    how = how.strip()
    if len(how) > 320:
        how = how[:320].rsplit(" ", 1)[0] + " ..."
    return f"<li><b>{esc(mid)}</b> {esc(name.strip())}<br><span class='detect'>{esc(how)}</span></li>"


def technique_card(entry: dict) -> str:
    tid = entry.get("technique_id", "")
    conf = max(0.0, min(1.0, float(entry.get("confidence") or 0.0)))
    tactics = "".join(tactic_chip(t) for t in entry.get("tactics") or [])
    mitigations = entry.get("mitigations") or []
    mit_html = (
        f'<div class="label">Mitigations</div><ul class="mit">{"".join(_mitigation_item(m) for m in mitigations)}</ul>'
        if mitigations else '<div class="label">Mitigations</div><div class="detect">None retrieved for this technique.</div>'
    )
    detection = entry.get("detection_hint")
    det_html = f'<div class="label">Detection hint</div><div class="detect">{esc(detection)}</div>' if detection else ""
    return (
        '<div class="card">'
        f'<div class="tech-head"><a class="tech-id" href="{esc(technique_url(tid))}" target="_blank">{esc(tid)}</a>'
        f'<span class="tech-name">{esc(entry.get("technique_name", ""))}</span></div>'
        f'<div style="margin-top:.35rem">{tactics}</div>'
        f'<div class="conf"><div class="conf-track"><div class="conf-fill" style="width:{conf * 100:.0f}%"></div></div>'
        f"confidence {conf:.2f}</div>"
        f'<div class="quote">"{esc(entry.get("evidence_quote", ""))}"</div>'
        f"{mit_html}{det_html}</div>"
    )


def iocs_html(iocs: dict[str, list[str]]) -> str:
    groups = [(k, v) for k, v in (iocs or {}).items() if v]
    if not groups:
        return ""
    rows = "".join(
        f'<div class="ioc-group"><span class="label" style="margin-right:.5rem">{esc(IOC_LABELS.get(k, k))}</span>'
        + "".join(f'<span class="ioc">{esc(v)}</span>' for v in values) + "</div>"
        for k, values in groups
    )
    return f'<div class="card"><div class="label" style="margin-top:0">Indicators of compromise</div>{rows}</div>'


def unmapped_html(behaviors: list[dict]) -> str:
    if not behaviors:
        return ""
    items = "".join(f"<li>{esc(b.get('sentence', ''))}</li>" for b in behaviors)
    return (
        '<div class="card muted"><div class="label" style="margin-top:0">Unmapped behaviors '
        f"({len(behaviors)})</div><div style='font-size:.85rem'>Behaviors the agents found but could not map "
        f"to a validated technique.</div><ul class='mit'>{items}</ul></div>"
    )


def banner_html(kind: str, title: str, body: str) -> str:
    return f'<div class="banner {kind}"><div class="t">{esc(title)}</div><div>{esc(body)}</div></div>'


def result_html(chat: dict, duration_s: float | None = None) -> str:
    """The assistant's answer to a new report, from a stored chat dict."""
    kind = outcome(chat.get("status"), chat.get("error"))
    if kind == "refused":
        return banner_html("refusal", "Request refused", REFUSAL_MESSAGE)
    if kind == "no_behaviors":
        return banner_html(
            "empty", "No attacker behaviors found",
            "The Extractor found no attacker actions in this text, so the graph ended at no_results. "
            "Paste a threat report that describes what an attacker did.",
        )
    if kind == "running":
        return banner_html(
            "info", "This analysis did not finish",
            "The run was interrupted (the page was closed or the app restarted). Start a new analysis.",
        )
    report = chat.get("final_report")
    if kind == "error" and not report:
        return banner_html("error", "The analysis stopped", chat.get("error") or "Unknown error.")
    parts = []
    if kind == "error":
        parts.append(banner_html("error", "The analysis stopped early", chat.get("error") or ""))
    entries = report.get("entries") or []
    parts.append(f'<div class="card summary">{esc(report.get("summary", ""))}</div>')
    parts.extend(technique_card(e) for e in entries)
    if not entries:
        parts.append(banner_html("empty", "No validated techniques", "No mapping passed the Validator."))
    parts.append(iocs_html(report.get("iocs") or {}))
    parts.append(unmapped_html(report.get("unmapped_behaviors") or []))
    unmapped = len(report.get("unmapped_behaviors") or [])
    took = f" &middot; {duration_s:.1f} s" if duration_s else ""
    parts.append(
        f'<div class="statusline">{badge(kind)} &nbsp;{len(entries)} technique(s) validated'
        f" &middot; {unmapped} unmapped behavior(s){took}</div>"
    )
    return "".join(parts)


# pipeline timeline ---------------------------------------------------------------


def _route_text(event: list) -> tuple[str, str]:
    _, router, target, retry_count, *extra = event
    info = extra[0] if extra else {}
    if router == "route_after_validator" and target == "mapper":
        n = info.get("rejections")
        rejected = f"Validator rejected {n}" if n is not None else "Validator rejected mappings"
        details = info.get("details") or []
        detail = f" ({', '.join(details)})" if details else ""
        return "retry", f"{rejected}{detail}, retrying ({retry_count}/{info.get('max_retries', 2)})"
    return "route", f"{router} &rarr; {esc(target)}"


def timeline_html(events: list[list], pending: str | None = None) -> str:
    items = []
    for event in events:
        kind = event[0]
        if kind == "node":
            name, keys = event[1], event[2]
            label = NODE_LABELS.get(name, name)
            items.append(
                f'<li><b>{esc(label)}</b> <span class="k">{esc(name)} updated: {esc(", ".join(keys) or "(nothing)")}</span></li>'
            )
        elif kind == "route":
            css, text = _route_text(event)
            items.append(f'<li class="{css}"><span class="r">{text if css == "route" else esc(text)}</span></li>')
        elif kind == "error":
            items.append(f'<li class="err"><b>Stopped</b> <span class="k">{esc(event[1])}</span></li>')
    if pending:
        items.append(f'<li class="pending"><b>{esc(NODE_LABELS.get(pending, pending))}</b> <span class="k">running</span></li>')
    return f'<ul class="tl">{"".join(items)}</ul>'


# message log -------------------------------------------------------------------

_MSG_PREVIEW = 700


def _pretty(content: Any) -> str:
    if not isinstance(content, str):
        return json.dumps(content, indent=2, ensure_ascii=False, default=str)
    try:
        return json.dumps(json.loads(content), indent=2, ensure_ascii=False)
    except (ValueError, TypeError):
        return content


def _body(text: str) -> str:
    if not text:
        return ""
    if len(text) <= _MSG_PREVIEW:
        return f"<pre>{esc(text)}</pre>"
    return (
        f"<pre>{esc(text[:_MSG_PREVIEW])} ...</pre>"
        f"<details><summary>Show all {len(text):,} characters</summary><pre>{esc(text)}</pre></details>"
    )


def message_html(i: int, msg: BaseMessage) -> str:
    name = getattr(msg, "name", None)
    agent = f'<span class="agent">agent: {esc(name)}</span>' if name and not isinstance(msg, ToolMessage) else ""
    cls = type(msg).__name__
    extra, css = "", "ai"
    if isinstance(msg, SystemMessage):
        css = "system"
    elif isinstance(msg, HumanMessage):
        css = "human"
    elif isinstance(msg, ToolMessage):
        status = getattr(msg, "status", "success")
        css = "tool" + (" failed" if status == "error" else "")
        agent = f'<span class="agent">result of <b>{esc(msg.name)}</b> &middot; call_id {esc(msg.tool_call_id)} &middot; status {esc(status)}</span>'
    elif isinstance(msg, AIMessage) and msg.tool_calls:
        css = "aitool"
        cls += " (tool call request)"
        extra = "".join(
            f'<div class="call">&rarr; <b>{esc(c.get("name"))}</b> id={esc(c.get("id"))}</div>'
            + _body(json.dumps(c.get("args", {}), indent=2, ensure_ascii=False, default=str))
            for c in msg.tool_calls
        )
    elif isinstance(msg, AIMessage):
        cls += " (response)"
    text = _pretty(msg.content) if isinstance(msg, ToolMessage) else (
        msg.content if isinstance(msg.content, str) else _pretty(msg.content)
    )
    return (
        f'<div class="msg {css}"><div class="h"><span class="cls">{esc(cls)}</span>{agent}'
        f'<span class="n">#{i:02d}</span></div>{_body(text)}{extra}</div>'
    )


LEGEND_HTML = (
    '<div class="legend">'
    '<span><i style="background:#8b93a3"></i>SystemMessage</span>'
    '<span><i style="background:#6aa9ff"></i>HumanMessage</span>'
    '<span><i style="background:#bc8cff"></i>AIMessage (tool call request)</span>'
    '<span><i style="background:#d29922"></i>ToolMessage</span>'
    '<span><i style="background:#3fb950"></i>AIMessage (response)</span></div>'
)


def messages_html(messages: list[BaseMessage]) -> str:
    return LEGEND_HTML + "".join(message_html(i, m) for i, m in enumerate(messages))


# graph -------------------------------------------------------------------------


def graph_dot(graph: Any, visited: set[str] | None = None) -> str:
    """Graphviz DOT for a compiled LangGraph's get_graph(); conditional edges dashed,
    nodes visited in this run highlighted. Rendered offline by st.graphviz_chart."""
    visited = visited or set()
    lines = [
        "digraph G {",
        'bgcolor="transparent"; rankdir=TB; nodesep=0.35; ranksep=0.4;',
        'node [shape=box style="rounded,filled" fontname="Helvetica" fontsize=11 '
        'fillcolor="#1b1f27" color="#3a4150" fontcolor="#e6e8ee"];',
        'edge [color="#6b7383" fontcolor="#8b93a3" fontname="Helvetica" fontsize=9 arrowsize=0.7];',
    ]
    for node_id in graph.nodes:
        label = {"__start__": "START", "__end__": "END"}.get(node_id, node_id)
        attrs = [f'label="{label}"']
        if node_id in ("__start__", "__end__"):
            attrs.append('shape=ellipse fillcolor="#262b36"')
        elif node_id in visited:
            attrs.append('fillcolor="#23314a" color="#6aa9ff" penwidth=1.6')
        lines.append(f'"{node_id}" [{" ".join(attrs)}];')
    for edge in graph.edges:
        attrs = ['style="dashed"'] if edge.conditional else []
        if edge.conditional and isinstance(edge.data, str) and edge.data not in (edge.target,):
            attrs.append(f'label="{edge.data}"')
        lines.append(f'"{edge.source}" -> "{edge.target}" [{" ".join(attrs)}];')
    lines.append("}")
    return "\n".join(lines)


# exports -----------------------------------------------------------------------


def report_markdown(title: str, chat: dict) -> str:
    report = chat.get("final_report") or {}
    lines = [f"# {title}", "", report.get("summary", ""), "", "## Techniques", ""]
    for e in report.get("entries") or []:
        lines += [
            f"### [{e['technique_id']}]({technique_url(e['technique_id'])}) {e.get('technique_name', '')}",
            "",
            f"- Tactics: {', '.join(e.get('tactics') or []) or 'n/a'}",
            f"- Confidence: {float(e.get('confidence') or 0):.2f}",
            f"- Evidence: \"{e.get('evidence_quote', '')}\"",
        ]
        if e.get("detection_hint"):
            lines.append(f"- Detection hint: {e['detection_hint']}")
        if e.get("mitigations"):
            lines.append("- Mitigations:")
            lines += [f"  - {m}" for m in e["mitigations"]]
        lines.append("")
    if not report.get("entries"):
        lines += ["No validated techniques.", ""]
    unmapped = report.get("unmapped_behaviors") or []
    if unmapped:
        lines += ["## Unmapped behaviors", ""] + [f"- {b.get('sentence', '')}" for b in unmapped] + [""]
    iocs = {k: v for k, v in (report.get("iocs") or {}).items() if v}
    if iocs:
        lines += ["## Indicators of compromise", ""]
        lines += [f"- {IOC_LABELS.get(k, k)}: {', '.join(v)}" for k, v in iocs.items()] + [""]
    lines += [
        "---",
        f"Status: {chat.get('status')}. Generated by the ATT&CK Threat Report Mapper (COE548 project).",
        "MITRE ATT&CK is a registered trademark of The MITRE Corporation. "
        "Unofficial project, not affiliated with or endorsed by MITRE.",
    ]
    return "\n".join(lines) + "\n"
