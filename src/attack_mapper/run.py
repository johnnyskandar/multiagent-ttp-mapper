"""Single entry point for running the graph (used by cli.py, demo/, and eval/).

One module-level graph with one MemorySaver, so threads persist for the life of the process
(MemorySaver is in memory only and does not survive a restart).
"""

import traceback
from datetime import datetime, timezone

from langchain_core.runnables import RunnableConfig

from attack_mapper import config
from attack_mapper.agents.common import RateLimitWaitTooLong, one_line, retry_after_seconds
from attack_mapper.graph import build_graph
from attack_mapper.llm import ConfigError, is_provider_error
from attack_mapper.state import AgentState, Status

GRAPH = build_graph()


class InputError(ValueError):
    """Raised for input the app refuses to process (empty, too short, no report on thread)."""


def prepare_report_text(text: str) -> str:
    """Apply the 9.4 step 7 input rules. Returns the raw text, truncated if needed.

    The text is otherwise kept unmodified so verbatim evidence quotes still match.
    """
    if text is None or not text.strip():
        raise InputError("The report is empty. Provide a threat report as plain text.")
    if len(text.strip()) < config.MIN_REPORT_CHARS:
        raise InputError(
            f"The report is too short ({len(text.strip())} characters). "
            f"Provide at least {config.MIN_REPORT_CHARS} characters of threat report text."
        )
    if len(text) > config.MAX_REPORT_CHARS:
        print(
            f"WARNING: report is {len(text)} characters, truncated to the first "
            f"{config.MAX_REPORT_CHARS} (MAX_REPORT_CHARS)."
        )
        text = text[: config.MAX_REPORT_CHARS]
    return text


def _new_report_input(text: str) -> dict:
    """Reset every per-run field so a new report on an existing thread starts clean.

    `messages` is not reset: it is an append-only audit log (add_messages reducer).
    """
    fresh = AgentState(report_text=text)
    return {key: getattr(fresh, key) for key in AgentState.model_fields if key != "messages"}


def _stream(graph_input: dict, run_config: RunnableConfig) -> None:
    for update in GRAPH.stream(graph_input, run_config, stream_mode="updates"):
        for node, changes in update.items():
            keys = ", ".join(changes) if isinstance(changes, dict) else "(no changes)"
            print(f"[node] {node:<11} updated: {keys}")


def error_line(exc: BaseException) -> str:
    """One clear line for the user describing why the run stopped."""
    if isinstance(exc, RateLimitWaitTooLong) or getattr(exc, "status_code", None) == 429:
        wait = exc.wait_seconds if isinstance(exc, RateLimitWaitTooLong) else retry_after_seconds(exc)
        when = f"retry in about {wait:.0f} seconds" if wait is not None else "retry in about a minute"
        return f"Groq rate limit reached, {when} or use another key"
    if isinstance(exc, ConfigError):
        return f"Configuration error: {one_line(exc)}"
    if is_provider_error(exc):
        status = getattr(exc, "status_code", None)
        label = f"Groq API error {status}" if status else "Groq API error"
        return f"{label}: {one_line(getattr(exc, 'message', None) or exc)}"
    return f"Unexpected error: {type(exc).__name__}: {one_line(exc)}"


def _log_failure(exc: BaseException, thread_id: str) -> None:
    """Append the full traceback to config.ERROR_LOG_PATH. Never raises."""
    try:
        path = config.ERROR_LOG_PATH
        path.parent.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with path.open("a", encoding="utf-8") as fh:
            fh.write(f"=== {stamp} thread_id={thread_id}\n")
            fh.write("".join(traceback.format_exception(exc)))
            fh.write("\n")
    except Exception:
        pass


def _error_state(exc: BaseException, run_config: RunnableConfig) -> AgentState:
    """The last checkpointed state of the thread, with status ERROR and a one-line error."""
    thread_id = str(run_config["configurable"]["thread_id"])
    _log_failure(exc, thread_id)
    try:
        state = AgentState.model_validate(GRAPH.get_state(run_config).values)
    except Exception:
        state = AgentState()
    return state.model_copy(update={"status": Status.ERROR, "error": error_line(exc)})


def run_report(
    text: str,
    thread_id: str,
    force_bad_mapping: bool = False,
    follow_up: str | None = None,
    stream: bool = False,
    catch_errors: bool = True,
) -> AgentState:
    """Run a new report, or a follow-up question on an existing thread, and return the state.

    New report: `text` is validated (9.4 step 7) and all per-run fields are reset.
    Follow-up (`follow_up` given): `text` is ignored; the thread must already hold a
    final report from this process.
    force_bad_mapping is passed as config["configurable"]["force_bad_mapping"] for the Mapper.

    Any exception during graph execution (rate limit, missing config, provider error, bug) is
    logged in full to config.ERROR_LOG_PATH and returned as the thread's last state with
    status=ERROR and a one-line `error`. InputError is still raised for the caller to report.
    catch_errors=False raises instead (eval runners use it to stop on rate limits and budgets).
    """
    run_config: RunnableConfig = {
        "configurable": {"thread_id": thread_id, "force_bad_mapping": force_bad_mapping}
    }
    if follow_up is not None:
        if not follow_up.strip():
            raise InputError("The follow-up question is empty.")
        if not GRAPH.get_state(run_config).values.get("final_report"):
            raise InputError(
                f"Thread {thread_id!r} has no finished report in this process. Run a report "
                "first on the same thread (MemorySaver is in memory only)."
            )
        graph_input = {"follow_up_question": follow_up, "followup_answer": None, "error": None}
    else:
        graph_input = _new_report_input(prepare_report_text(text))

    try:
        if stream:
            _stream(graph_input, run_config)
        else:
            GRAPH.invoke(graph_input, run_config)
    except Exception as exc:
        if not catch_errors:
            raise
        return _error_state(exc, run_config)
    return AgentState.model_validate(GRAPH.get_state(run_config).values)
