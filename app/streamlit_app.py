"""Chat-style Streamlit app for the ATT&CK Threat Report Mapper.

    streamlit run app/streamlit_app.py

Every run goes through attack_mapper.run.stream_report, so the app uses the same module-level
graph and MemorySaver as the CLI. A chat id is its LangGraph thread_id. Chat metadata is kept
in app_data/chats.json (app/store.py); chats from an earlier process are read-only because
their checkpoint lived in that process's memory.
"""

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import streamlit as st  # noqa: E402

st.set_page_config(page_title="ATT&CK Mapper", page_icon=":material/shield:", layout="centered")

from langchain_core.messages import messages_from_dict, messages_to_dict  # noqa: E402

from app import assistant  # noqa: E402
from app import components as ui  # noqa: E402
from app.store import Chat, ChatStore, FollowUpTurn, Trace  # noqa: E402
from app.titles import fallback_title, make_title  # noqa: E402
from attack_mapper import config  # noqa: E402
from attack_mapper.run import GRAPH, InputError, error_line, prepare_report_text, stream_report  # noqa: E402
from attack_mapper.state import AgentState  # noqa: E402
from eval.cisa import DemoReport, cisa_reports, load_report  # noqa: E402

APP_NAME = "ATT&CK Mapper"
TAGLINE = "Multi-agent LangGraph app that maps threat reports to MITRE ATT&CK, validates every mapping and suggests defenses."


# resources ---------------------------------------------------------------------


@st.cache_resource
def get_store() -> ChatStore:
    return ChatStore()


@st.cache_data
def load_samples() -> list[DemoReport]:
    demos = [load_report(p) for p in sorted(config.DEMO_DATA_DIR.glob("*.txt"))]
    return cisa_reports() + demos


def inject_css() -> None:
    css = (Path(__file__).parent / "style.css").read_text(encoding="utf-8")
    st.html(f"<style>{css}</style>")


def thread_config(chat_id: str) -> dict:
    return {"configurable": {"thread_id": chat_id}}


def message_count(chat_id: str) -> int:
    return len(GRAPH.get_state(thread_config(chat_id)).values.get("messages", []))


# running the graph ---------------------------------------------------------------


def dev_mode() -> bool:
    """Developer mode (sidebar toggle): shows the pipeline, Under the hood and demo controls."""
    return bool(st.session_state.get("dev_mode"))


class _RunRecorder:
    """Turns stream_report events into the stored trace, the final state and the next pending node."""

    def __init__(self, chat_id: str):
        self.chat_id = chat_id
        self.events: list[list] = []
        self.state: AgentState | None = None
        self.pending: str | None = None
        self.label: str | None = None

    def handle(self, event: tuple) -> None:
        kind = event[0]
        if kind == "node":
            self.events.append(["node", event[1], list(event[2])])
            self.pending = ui.NEXT_NODE.get(event[1])
            self.label = f"{ui.NODE_LABELS.get(event[1], event[1])}: done"
        elif kind == "route":
            _, router, target, retry_count = event
            info: dict = {}
            if router == "route_after_validator" and target == "mapper":
                values = GRAPH.get_state(thread_config(self.chat_id)).values
                rejections = values.get("rejections") or []
                info = {
                    "rejections": len(rejections),
                    "max_retries": values.get("max_retries", config.MAX_RETRIES),
                    "details": [f"{r.technique_id}: {r.reason.value}" for r in rejections][:4],
                }
            self.events.append(["route", router, target, retry_count, info])
            self.pending = target
            self.label = f"{ui.NODE_LABELS.get(target, target)} ..."
        elif kind == "error":
            self.events.append(["error", event[1]])
            self.pending = None
        elif kind == "done":
            self.state = event[1]
            self.pending = None


def run_with_status(
    events_iter, chat_id: str, label: str, spinner_text: str
) -> tuple[AgentState | None, Trace, str | None]:
    """Consume stream_report events. Developer mode shows st.status with a live step list;
    otherwise a single spinner. The trace is recorded either way.

    Returns (final state, trace of this run, input error). Never raises.
    """
    before = message_count(chat_id)
    rec = _RunRecorder(chat_id)
    input_error: str | None = None
    started = time.monotonic()

    def consume(on_event=None) -> None:
        nonlocal input_error
        try:
            for event in events_iter:
                rec.handle(event)
                if on_event:
                    on_event()
        except InputError as exc:
            input_error = str(exc)
        except Exception as exc:  # stream_report already catches graph errors; this is a last guard
            rec.events.append(["error", error_line(exc)])
            rec.pending = None
            if on_event:
                on_event()

    if dev_mode():
        with st.status(label, expanded=True) as status:
            steps = st.empty()

            def show() -> None:
                steps.html(ui.timeline_html(rec.events, rec.pending))
                if rec.label:
                    status.update(label=rec.label)

            consume(show)
            duration = time.monotonic() - started
            failed = input_error or rec.state is None or rec.state.status.value == "error"
            status.update(
                label=f"Finished in {duration:.1f} s" if not failed else f"Stopped after {duration:.1f} s",
                state="error" if failed else "complete",
                expanded=False,
            )
    else:
        with st.spinner(spinner_text):
            consume()
        duration = time.monotonic() - started

    state = rec.state
    messages = state.messages[before:] if state is not None else []
    trace = Trace(events=rec.events, messages=messages_to_dict(messages), duration_s=round(duration, 2))
    return state, trace, input_error


def start_analysis(text: str, source: str | None) -> None:
    """Create a chat, run the graph on a new report with live progress, save the result."""
    store = get_store()
    try:
        prepare_report_text(text)
    except InputError as exc:
        st.session_state["flash"] = ("error", str(exc))
        st.rerun()
    # Set in developer mode; it keeps its value (and applies) while developer mode is off, so a demo
    # can be recorded in the analyst view. The sidebar then shows that it is on.
    force = bool(st.session_state.get("force_bad"))
    chat = store.create(text, fallback_title(text, source), source=source, force_bad_mapping=force)
    st.session_state["active"] = chat.id
    render_report_bubble(chat)
    with st.chat_message("assistant", avatar=":material/shield:"):
        if len(text) > config.MAX_REPORT_CHARS:
            st.warning(f"The report is {len(text):,} characters; only the first {config.MAX_REPORT_CHARS:,} are analyzed.")
        state, trace, input_error = run_with_status(
            stream_report(text, chat.id, force_bad_mapping=force, mode="auto"), chat.id, "Analyzing the report",
            "Analyzing report...",
        )
    if input_error or state is None:
        store.update(chat.id, status="error", error=input_error or "The run did not return a state.", trace=trace.model_dump())
        st.rerun()
    if any(e[0] == "node" and e[1] == "question" for e in trace.events):
        # route_after_extractor (app mode) found no behaviors in a short input and answered it as a
        # question: show it as a Q&A chat whose first turn is the graph's answer.
        answer = state.followup_answer
        turn = FollowUpTurn(
            kind="question", question=text, status=state.status.value, error=state.error, trace=trace,
            answer=answer.answer if answer else None,
            cited_technique_ids=list(answer.cited_technique_ids) if answer else [],
        )
        store.update(
            chat.id, kind="assistant", status="assistant", report_text="", title=fallback_title(text),
            followups=[turn.model_dump()],
        )
        st.rerun()
    fields = {
        "status": state.status.value,
        "error": state.error,
        "final_report": state.final_report.model_dump(mode="json") if state.final_report else None,
        "trace": trace.model_dump(),
    }
    if ui.outcome(fields["status"], fields["error"]) != "refused":
        fields["title"] = make_title(text, source)  # one short call, cached; falls back on error
    store.update(chat.id, **fields)
    st.rerun()


def ask_followup(chat: Chat, question: str) -> None:
    """Run a follow-up question on a live chat's thread and save the turn."""
    store = get_store()
    render_chat(chat)
    with st.chat_message("user"):
        st.markdown(question)
    with st.chat_message("assistant", avatar=":material/shield:"):
        state, trace, input_error = run_with_status(
            stream_report("", chat.id, follow_up=question), chat.id, "Answering the follow-up",
            "Answering...",
        )
    turn = FollowUpTurn(question=question, trace=trace)
    if input_error or state is None:
        turn.status, turn.error = "error", input_error or "The run did not return a state."
    else:
        answer = state.followup_answer
        turn.status = state.status.value
        turn.error = state.error
        if answer is not None:
            turn.answer, turn.cited_technique_ids = answer.answer, list(answer.cited_technique_ids)
    store.add_followup(chat.id, turn)
    st.rerun()


NEW_CONVERSATION = "New conversation"


def reply_in_chat(chat: Chat | None, text: str, intent: "assistant.Intent") -> None:
    """Answer a non-report message: greeting, off-topic and attack requests get fixed text
    (no LLM call); a security question gets one assistant answer. `chat` is the chat to append
    to (an assistant chat, or a report chat for a greeting); None starts a new assistant chat."""
    store = get_store()
    Intent = assistant.Intent
    # A Q&A chat is named after its first security question (first words, no LLM title call).
    if chat is None:
        title = fallback_title(text) if intent is Intent.SECURITY else NEW_CONVERSATION
        chat = store.create("", title, kind="assistant")
    elif chat.kind == "assistant" and chat.title == NEW_CONVERSATION and intent is Intent.SECURITY:
        chat = store.update(chat.id, title=fallback_title(text)) or chat
    st.session_state["active"] = chat.id
    render_chat(chat)
    with st.chat_message("user"):
        st.markdown(text)

    turn = FollowUpTurn(kind=intent.value, question=text, status="complete")
    if intent is Intent.GREETING:
        turn.answer = assistant.canned_reply(text)
    elif intent is Intent.OFF_TOPIC:
        turn.answer = assistant.SCOPE_REPLY
    elif intent is Intent.ATTACK:
        turn.status, turn.error = "error", ui.REFUSAL_ERROR
    else:
        history = [(t.question, t.answer) for t in chat.followups if t.kind == "security" and t.answer]
        events: list[list] = [["route", "classify_input", "security_assistant", 0, {}]]
        started = time.monotonic()
        with st.chat_message("assistant", avatar=":material/shield:"):
            progress = (
                st.status(ui.NODE_LABELS["security_assistant"], expanded=False) if dev_mode()
                else st.spinner("Answering...")
            )
            with progress:
                try:
                    result = assistant.answer_security_question(text, history)
                    turn.answer = result.answer.answer
                    turn.cited_technique_ids = result.answer.cited_technique_ids
                    keys = ["answer", "cited_technique_ids"] + (["retrieval"] if result.used_tools else [])
                    events.append(["node", "security_assistant", keys])
                    messages = result.messages
                except Exception as exc:  # rate limit, config or provider error: one line, no traceback
                    turn.status, turn.error = "error", error_line(exc)
                    events.append(["error", turn.error])
                    messages = []
        turn.trace = Trace(
            events=events, messages=messages_to_dict(messages), duration_s=round(time.monotonic() - started, 2)
        )
    store.add_followup(chat.id, turn)
    st.rerun()


# rendering ---------------------------------------------------------------------


def render_report_bubble(chat: Chat) -> None:
    with st.chat_message("user"):
        preview, cut = ui.preview_lines(chat.report_text)
        source = f'<div class="label" style="margin-top:0">Sample: {ui.esc(chat.source)}</div>' if chat.source else ""
        st.html(f'{source}<div class="report-preview">{ui.esc(preview)}</div>')
        if cut:
            with st.expander(f"Show full report ({len(chat.report_text):,} characters)"):
                st.html(f'<div class="report-full">{ui.esc(chat.report_text)}</div>')


def render_under_the_hood(trace: Trace | None, chat: Chat, graph_run: bool = True) -> None:
    """Developer-mode details of one run. graph_run=False (assistant answers): Pipeline and
    Messages only, because those answers do not go through the graph or its checkpoint."""
    if trace is None or not dev_mode():
        return
    live = get_store().is_live(chat)
    with st.expander("Under the hood", icon=":material/account_tree:"):
        if not graph_run:
            pipeline, messages = st.tabs(["Pipeline", "Messages"])
            with pipeline:
                st.html(ui.timeline_html(trace.events))
                st.caption(f"Run time {trace.duration_s:.1f} s. Routed by rules in app/assistant.py, outside the graph.")
            with messages:
                msgs = messages_from_dict(trace.messages)
                st.caption(f"{len(msgs)} messages produced by this answer (not part of a graph thread).")
                st.html(ui.messages_html(msgs))
            return
        pipeline, messages, state_tab, graph_tab = st.tabs(["Pipeline", "Messages", "State", "Graph"])
        with pipeline:
            st.html(ui.timeline_html(trace.events))
            st.caption(f"Run time {trace.duration_s:.1f} s. Thread id: {chat.id}")
        with messages:
            msgs = messages_from_dict(trace.messages)
            st.caption(f"{len(msgs)} messages added to the shared audit log (state.messages) by this run.")
            st.html(ui.messages_html(msgs))
        with state_tab:
            if live:
                values = GRAPH.get_state(thread_config(chat.id)).values
                st.caption("graph.get_state(config).values for this thread (latest checkpoint in the MemorySaver).")
                st.json(AgentState.model_validate(values).model_dump(mode="json"), expanded=1)
            else:
                st.info("State is only available for chats from this session: the MemorySaver checkpoint lives in memory.")
        with graph_tab:
            visited = {e[1] for e in trace.events if e[0] == "node"}
            graph = GRAPH.get_graph()
            st.graphviz_chart(ui.graph_dot(graph, visited))
            st.caption("Dashed edges are conditional (route_entry, route_after_extractor, route_after_validator). Highlighted nodes ran in this turn.")


def render_result(chat: Chat) -> None:
    with st.chat_message("assistant", avatar=":material/shield:"):
        data = chat.model_dump(mode="json")
        st.html(ui.result_html(data, chat.trace.duration_s if chat.trace else None))
        report = chat.final_report
        if report:
            quotes = [e.get("evidence_quote", "") for e in report.get("entries") or []]
            with st.expander("Original report with evidence highlighted", icon=":material/format_quote:"):
                st.html(ui.highlight_html(chat.report_text, quotes))
            md_col, json_col, _ = st.columns([1, 1, 2])
            stem = "".join(c if c.isalnum() else "_" for c in chat.title.lower()).strip("_") or "report"
            md_col.download_button(
                "Markdown", ui.report_markdown(chat.title, data), file_name=f"{stem}.md", mime="text/markdown",
                icon=":material/download:", key=f"md-{chat.id}", on_click="ignore", width="stretch",
            )
            json_col.download_button(
                "JSON", json.dumps(report, indent=2, ensure_ascii=False), file_name=f"{stem}.json",
                mime="application/json", icon=":material/data_object:", key=f"json-{chat.id}",
                on_click="ignore", width="stretch",
            )
        render_under_the_hood(chat.trace, chat)


def render_followup(chat: Chat, i: int, turn: FollowUpTurn) -> None:
    with st.chat_message("user"):
        st.markdown(turn.question)
    with st.chat_message("assistant", avatar=":material/shield:"):
        kind = ui.outcome(turn.status, turn.error)
        if turn.kind == "off_topic":
            st.html(ui.banner_html("info", "Outside my scope", turn.answer or assistant.SCOPE_REPLY))
        elif turn.answer:
            st.markdown(turn.answer)
            if turn.cited_technique_ids:
                st.html("".join(ui.id_chip(t) for t in turn.cited_technique_ids))
        elif kind == "refused":
            st.html(ui.banner_html("refusal", "Request refused", ui.REFUSAL_MESSAGE))
        else:
            st.html(ui.banner_html("error", "No answer", turn.error or "The answer did not finish."))
        if turn.kind in ("followup", "question", "security"):
            render_under_the_hood(turn.trace, chat, graph_run=turn.kind != "security")


def render_chat(chat: Chat) -> None:
    if chat.kind == "report":
        render_report_bubble(chat)
        render_result(chat)
    for i, turn in enumerate(chat.followups):
        render_followup(chat, i, turn)


def render_welcome() -> None:
    st.html(
        f'<div style="margin-top:8vh"><div class="brand" style="font-size:2rem">ATT&amp;CK <span>Mapper</span></div>'
        f'<div class="tagline" style="font-size:1rem;max-width:640px">{ui.esc(TAGLINE)}</div></div>'
        '<div class="card"><b>How it works</b><ol style="margin:.4rem 0 0 1.1rem;padding:0">'
        "<li><b>Extractor</b> lists the attacker behaviors and IOCs in the report.</li>"
        "<li><b>Mapper</b> picks an ATT&amp;CK technique for each behavior from vector retrieval.</li>"
        "<li><b>Validator</b> checks every ID and evidence quote; rejections loop back to the Mapper.</li>"
        "<li><b>Advisor</b> writes the report with retrieved mitigations and detection hints.</li></ol>"
        '<div class="statusline">Paste a threat report below or pick a sample in the sidebar. You can also '
        "ask a security question, such as how to detect or mitigate a technique. Defensive use only.</div></div>"
    )


def render_sidebar(store: ChatStore, active: str | None) -> None:
    with st.sidebar:
        st.html(f'<div class="brand">ATT&amp;CK <span>Mapper</span></div><div class="tagline">{ui.esc(TAGLINE)}</div>')
        if st.button("New analysis", icon=":material/add:", width="stretch", type="secondary", key="new"):
            st.session_state["active"] = None
            st.rerun()

        st.html('<div class="side-h">Try a sample</div>')
        samples = load_samples()
        pick = st.selectbox(
            "Sample", range(len(samples)), label_visibility="collapsed",
            format_func=lambda i: f"{samples[i].name.replace('_', ' ')}  ({samples[i].path.parent.name})",
        )
        if st.button("Analyze sample", icon=":material/play_arrow:", width="stretch", key="run-sample"):
            st.session_state["pending"] = (samples[pick].text, samples[pick].name)
            st.rerun()

        chats = store.list()
        st.html(f'<div class="side-h">Chats ({len(chats)})</div>')
        for chat in chats:
            title_col, del_col = st.columns([6, 1], vertical_alignment="center")
            if title_col.button(
                chat.title, key=f"open-{chat.id}", width="stretch",
                type="primary" if chat.id == active else "secondary", help=chat.title,
            ):
                st.session_state["active"] = chat.id
                st.rerun()
            if del_col.button("", icon=":material/delete:", key=f"del-{chat.id}", type="tertiary", help="Delete chat"):
                store.delete(chat.id)
                try:
                    GRAPH.checkpointer.delete_thread(chat.id)
                except Exception:
                    pass
                if st.session_state.get("active") == chat.id:
                    st.session_state["active"] = None
                st.rerun()
            kind = ui.outcome(chat.status, chat.error)
            # Assistant chats live entirely in the store, so they never become read-only.
            readonly = "" if store.is_live(chat) or chat.kind == "assistant" else ui.badge("readonly", "read-only")
            st.html(f'<div class="chat-meta">{ui.esc(ui.rel_time(chat.created_at))} {ui.badge(kind)} {readonly}</div>')

        if dev_mode():
            with st.expander("Advanced", icon=":material/tune:"):
                st.toggle(
                    "Force bad mapping (demo)", key="force_bad", persist_state="page",
                    help="The Mapper's first answer gets the fake ID T9999, so the Validator rejects it and the graph loops back. "
                    "It stays on when you turn developer mode off.",
                )
                st.caption(f"Model: {config.LLM_MODEL or 'not set'} on Groq. LLM cache: {'on' if config.LLM_CACHE else 'off'}.")

        elif st.session_state.get("force_bad"):
            st.caption(":material/science: Force bad mapping is on (set in developer mode).")

        st.divider()
        st.toggle(
            "Developer mode", key="dev_mode",
            help="Show the live pipeline steps, the Under the hood tabs (messages, state, graph) and demo controls.",
        )


# page --------------------------------------------------------------------------


def main() -> None:
    inject_css()
    store = get_store()
    st.session_state.setdefault("active", None)
    st.session_state.setdefault("dev_mode", False)
    active_chat = store.get(st.session_state["active"])
    if active_chat is None:
        st.session_state["active"] = None
    render_sidebar(store, st.session_state["active"])

    flash = st.session_state.pop("flash", None)
    pending = st.session_state.pop("pending", None)
    can_follow_up = bool(active_chat and active_chat.final_report and store.is_live(active_chat))
    read_only = bool(active_chat and active_chat.final_report and not store.is_live(active_chat))

    in_assistant_chat = bool(active_chat and active_chat.kind == "assistant")
    if read_only:
        placeholder = "Read-only chat from an earlier session. Click New analysis to start again."
    elif can_follow_up:
        placeholder = "Ask a follow-up question about this report..."
    elif in_assistant_chat:
        placeholder = "Ask another security question, or paste a threat report..."
    else:
        placeholder = "Paste a threat report or ask a security question..."
    prompt = st.chat_input(placeholder, disabled=read_only, key="chat-input")

    if prompt:
        intent = assistant.classify_input(prompt)
        if can_follow_up:
            # Inside a report chat only pleasantries are intercepted: a short question without
            # security words ("Which one matters most?") is still a valid follow-up there.
            if intent is assistant.Intent.GREETING:
                reply_in_chat(active_chat, prompt, intent)
            else:
                ask_followup(active_chat, prompt)
            return
        if intent is assistant.Intent.REPORT:
            pending = (prompt, None)
        else:
            reply_in_chat(active_chat if in_assistant_chat else None, prompt, intent)
            return
    if pending:
        st.session_state["active"] = None
        start_analysis(*pending)
        return

    if active_chat is None:
        render_welcome()
    else:
        render_chat(active_chat)
        if read_only:
            st.html(ui.banner_html(
                "info", "Follow-up questions are off for this chat",
                "It was created in an earlier session. The graph checkpoint (MemorySaver) lives in memory "
                "only, so this chat is shown read-only. Start a new analysis to ask questions.",
            ))
    if flash:
        st.html(ui.banner_html("error", "Cannot analyze this input", flash[1]))


try:
    main()
except Exception as exc:  # never show a traceback; st.rerun's control-flow exceptions are not Exception
    st.html(ui.banner_html("error", "Something went wrong", error_line(exc)))
