"""Single entry point for running the graph (used by cli.py, demo/, and eval/).

One module-level graph with one MemorySaver, so threads persist for the life of the process
(MemorySaver is in memory only and does not survive a restart).
"""

import inspect
import traceback
from collections.abc import Iterator
from datetime import datetime, timezone

from langchain_core.runnables import RunnableConfig

from attack_mapper import config
from attack_mapper.agents.common import RateLimitWaitTooLong, one_line, retry_after_seconds
from attack_mapper.graph import build_graph, route_after_extractor, route_after_validator, route_entry
from attack_mapper.llm import ConfigError, is_provider_error
from attack_mapper.state import AgentState, Status

GRAPH = build_graph()


class InputError(ValueError):
    """Raised for input the app refuses to process (empty, too short, no report on thread)."""


def prepare_report_text(text: str) -> str:
    """Apply the input rules (UTF-8 text, minimum length, truncation). Returns the raw text, truncated if needed.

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


# The graph's own routing functions, keyed by the node whose output they route.
# None is the entry (START) router, which sees the input state before any node runs.
_ROUTERS = {
    None: ("route_entry", route_entry),
    "extractor": ("route_after_extractor", route_after_extractor),
    "validator": ("route_after_validator", route_after_validator),
}


def _call_router(route, state: AgentState, run_config: RunnableConfig) -> str:
    """Call a routing function with the run config when it accepts one."""
    try:
        takes_config = "config" in inspect.signature(route).parameters
    except (TypeError, ValueError):
        takes_config = False
    return route(state, run_config) if takes_config else route(state)


def _graph_events(graph_input: dict, run_config: RunnableConfig) -> Iterator[tuple]:
    """Stream the graph and yield ("node", name, updated_keys) and
    ("route", router_name, target, retry_count) events. Raises on graph errors.

    stream_mode=["updates", "values"] gives each node's partial update and then the full
    state after that step. The first "values" chunk is the input state, which route_entry
    sees; later ones are routed with the same routing function the graph itself uses, so
    a route event appears as soon as the decision is made. Routers that take a config
    (route_after_extractor reads the run mode) get the run config, like in the graph.
    durability="sync" saves each checkpoint before the step's events are yielded, so
    GRAPH.get_state() read while handling an event already holds that step.
    """
    last_node: str | None = None
    chunks = GRAPH.stream(
        graph_input, run_config, stream_mode=["updates", "values"], durability="sync"
    )
    for stream_mode, chunk in chunks:
        if stream_mode == "updates":
            for node, changes in chunk.items():
                last_node = node
                keys = list(changes) if isinstance(changes, dict) else []
                yield ("node", node, keys)
            continue
        router = _ROUTERS.get(last_node)
        if router is None:
            continue
        state = AgentState.model_validate(chunk)
        name, route = router
        yield ("route", name, _call_router(route, state, run_config), state.retry_count)
        last_node = ""  # each step is routed once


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


RUN_MODES = ("report", "auto")


def _prepare_run(
    text: str, thread_id: str, force_bad_mapping: bool, follow_up: str | None, mode: str = "report"
) -> tuple[dict, RunnableConfig]:
    """Validate the input and build (graph_input, run_config). Raises InputError.

    mode is passed as config["configurable"]["mode"]: "report" (default; CLI, demo, eval) or
    "auto" (the app), where route_after_extractor may send a short input with no behaviors to
    the question node instead of no_results.
    """
    if mode not in RUN_MODES:
        raise ValueError(f"mode must be one of {RUN_MODES}, got {mode!r}")
    run_config: RunnableConfig = {
        "configurable": {"thread_id": thread_id, "force_bad_mapping": force_bad_mapping, "mode": mode}
    }
    if follow_up is not None:
        if not follow_up.strip():
            raise InputError("The follow-up question is empty.")
        if not GRAPH.get_state(run_config).values.get("final_report"):
            raise InputError(
                f"Thread {thread_id!r} has no finished report in this process. Run a report "
                "first on the same thread (MemorySaver is in memory only)."
            )
        return {"follow_up_question": follow_up, "followup_answer": None, "error": None}, run_config
    return _new_report_input(prepare_report_text(text)), run_config


def stream_report(
    text: str,
    thread_id: str,
    force_bad_mapping: bool = False,
    follow_up: str | None = None,
    *,
    catch_errors: bool = True,
    mode: str = "report",
) -> Iterator[tuple]:
    """Run like run_report, but yield typed events while the graph runs (used by the app).

    Events, in order:
      ("node", name, updated_keys)                   after each node, keys of its partial update
      ("route", router_name, target, retry_count)    each conditional edge decision
      ("error", message)                             only when the run raised; one line
      ("done", final_state)                          always last, an AgentState

    mode="auto" (the app) lets a short input with no behaviors end at the question node;
    the default "report" keeps the CLI, demo and eval routing unchanged.
    The input is checked when iteration starts; InputError is raised then. Any other
    exception is logged like in run_report and becomes ("error", line) followed by
    ("done", state with status=ERROR); catch_errors=False raises it instead.
    """
    graph_input, run_config = _prepare_run(text, thread_id, force_bad_mapping, follow_up, mode)
    try:
        yield from _graph_events(graph_input, run_config)
    except Exception as exc:
        if not catch_errors:
            raise
        state = _error_state(exc, run_config)
        yield ("error", state.error)
        yield ("done", state)
        return
    yield ("done", AgentState.model_validate(GRAPH.get_state(run_config).values))


def run_report(
    text: str,
    thread_id: str,
    force_bad_mapping: bool = False,
    follow_up: str | None = None,
    stream: bool = False,
    catch_errors: bool = True,
    mode: str = "report",
) -> AgentState:
    """Run a new report, or a follow-up question on an existing thread, and return the state.

    New report: `text` is validated by prepare_report_text and all per-run fields are reset.
    Follow-up (`follow_up` given): `text` is ignored; the thread must already hold a
    final report from this process.
    force_bad_mapping is passed as config["configurable"]["force_bad_mapping"] for the Mapper.
    mode ("report" or "auto") is passed as config["configurable"]["mode"] for route_after_extractor.

    Any exception during graph execution (rate limit, missing config, provider error, bug) is
    logged in full to config.ERROR_LOG_PATH and returned as the thread's last state with
    status=ERROR and a one-line `error`. InputError is still raised for the caller to report.
    catch_errors=False raises instead (eval runners use it to stop on rate limits and budgets).
    """
    if stream:
        state = None
        for event in stream_report(
            text, thread_id, force_bad_mapping, follow_up, catch_errors=catch_errors, mode=mode
        ):
            if event[0] == "node":
                print(f"[node] {event[1]:<11} updated: {', '.join(event[2]) or '(no changes)'}")
            elif event[0] == "done":
                state = event[1]
        return state
    graph_input, run_config = _prepare_run(text, thread_id, force_bad_mapping, follow_up, mode)
    try:
        GRAPH.invoke(graph_input, run_config)
    except Exception as exc:
        if not catch_errors:
            raise
        return _error_state(exc, run_config)
    return AgentState.model_validate(GRAPH.get_state(run_config).values)
