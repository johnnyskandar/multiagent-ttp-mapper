"""Shared agent helpers: the tool loop, structured output and retry with backoff.

Every agent runs in two steps:
1. run_tool_agent: a bind_tools loop. We execute the tool calls ourselves so every
   AIMessage (with or without tool_calls) and every ToolMessage is a real message that
   the node appends to state.messages (the audit log).
2. structured_call: with_structured_output(Schema) on the original task plus
   build_transcript(tool loop messages), returning the parsed Pydantic object.

Every LLM call goes through _invoke, which is wrapped by with_backoff.
"""

import json
import logging
from collections.abc import Sequence
from typing import Any

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage
from pydantic import BaseModel
from tenacity import retry, retry_if_exception, stop_after_attempt, wait_exponential

from attack_mapper import config
from attack_mapper.llm import is_provider_error, is_transient_error

logger = logging.getLogger(__name__)

MAX_RESULT_CHARS = 6000
BACKOFF_ATTEMPTS = config.LLM_BACKOFF_ATTEMPTS


class StructuredOutputError(RuntimeError):
    """Structured output failed validation twice. Nodes turn this into state.error (11.3)."""


class ToolLoopError(StructuredOutputError):
    """A non-transient provider error during run_tool_agent (for example Groq 400 tool_use_failed).

    A subclass of StructuredOutputError so the nodes' existing handler turns it into state.error.
    `messages` holds what the loop produced before the failure, for the audit log.
    """

    def __init__(self, message: str, messages: list[BaseMessage]):
        super().__init__(message)
        self.messages = messages


def one_line(text: object, limit: int = 300) -> str:
    """Collapse whitespace to one line and cut it to `limit` characters."""
    line = " ".join(str(text).split())
    return line if len(line) <= limit else line[: limit - 3] + "..."


class RateLimitWaitTooLong(RuntimeError):
    """The provider asked for a longer wait than LLM_BACKOFF_MAX_WAIT, so the call is not retried.

    status_code 429 makes is_transient_error true, so structured_call passes it straight up
    instead of counting it as a failed validation attempt.
    """

    status_code = 429

    def __init__(self, wait_seconds: float, max_wait: float):
        self.wait_seconds = wait_seconds
        super().__init__(
            f"Groq rate limit needs about {wait_seconds:.0f} seconds before the next call, more than "
            f"LLM_BACKOFF_MAX_WAIT={max_wait:g} s. This is likely the daily token limit; try again later."
        )


def retry_after_seconds(exc: BaseException | None) -> float | None:
    """Seconds from the response's retry-after-ms or retry-after header, or None if absent or not a number."""
    headers = getattr(getattr(exc, "response", None), "headers", None)
    if headers is None:
        return None
    for name, scale in (("retry-after-ms", 1000.0), ("retry-after", 1.0)):
        value = headers.get(name)
        if value is None:
            continue
        try:
            seconds = float(value) / scale
        except (TypeError, ValueError):
            continue  # an HTTP date or junk: fall back to exponential wait
        if seconds >= 0:
            return seconds
    return None


def _should_retry(exc: BaseException) -> bool:
    if not is_transient_error(exc) or isinstance(exc, RateLimitWaitTooLong):
        return False
    wait = retry_after_seconds(exc)
    if wait is not None and wait > config.LLM_BACKOFF_MAX_WAIT:
        # Raised from the retry check so tenacity stops at once with this clearer error.
        raise RateLimitWaitTooLong(wait, config.LLM_BACKOFF_MAX_WAIT) from exc
    return True


_exponential_wait = wait_exponential(multiplier=2, min=2, max=config.LLM_BACKOFF_MAX_WAIT)


def _wait(retry_state: Any) -> float:
    """Retry-After when the provider sent one (already capped by _should_retry), else exponential."""
    exc = retry_state.outcome.exception() if retry_state.outcome else None
    wait = retry_after_seconds(exc)
    return wait if wait is not None else _exponential_wait(retry_state)


def _log_retry(retry_state: Any) -> None:
    exc = retry_state.outcome.exception() if retry_state.outcome else None
    source = "Retry-After" if retry_after_seconds(exc) is not None else "backoff"
    logger.warning(
        "Transient LLM error (attempt %d of %d), retrying in %.1f s (%s): %s: %s",
        retry_state.attempt_number,
        BACKOFF_ATTEMPTS,
        retry_state.next_action.sleep if retry_state.next_action else 0.0,
        source,
        type(exc).__name__,
        exc,
    )


with_backoff = retry(
    retry=retry_if_exception(_should_retry),
    wait=_wait,
    stop=stop_after_attempt(BACKOFF_ATTEMPTS),
    before_sleep=_log_retry,
    reraise=True,
)
"""Decorator: retry rate limits (429), timeouts, connection and 5xx errors up to
LLM_BACKOFF_ATTEMPTS attempts (default 6). Waits for the provider's Retry-After when given,
else exponentially from 2 s up to LLM_BACKOFF_MAX_WAIT (default 60 s). A Retry-After longer
than LLM_BACKOFF_MAX_WAIT raises RateLimitWaitTooLong at once. Any other error is raised at once."""


@with_backoff
def _invoke(runnable: Any, messages: list[BaseMessage]) -> Any:
    """The single entry point for LLM calls, so every call gets backoff."""
    return runnable.invoke(messages)


def _to_json(value: Any) -> str:
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(value)


def execute_tool_call(call: dict, tools_by_name: dict[str, Any]) -> ToolMessage:
    """Run one tool call and wrap the result in a ToolMessage. Never raises.

    An unknown tool or a tool that raises becomes {"error": "..."} with status="error",
    so the model can read the error and react.
    """
    name = call.get("name", "")
    call_id = call.get("id") or ""
    tool = tools_by_name.get(name)
    if tool is None:
        content = {"error": f"unknown tool {name!r}; available: {sorted(tools_by_name)}"}
        return ToolMessage(content=_to_json(content), tool_call_id=call_id, name=name, status="error")
    try:
        result = tool.invoke(call.get("args") or {})
    except Exception as exc:
        content = {"error": f"{name} failed: {type(exc).__name__}: {exc}"}
        return ToolMessage(content=_to_json(content), tool_call_id=call_id, name=name, status="error")
    status = "error" if isinstance(result, dict) and "error" in result else "success"
    return ToolMessage(content=_to_json(result), tool_call_id=call_id, name=name, status=status)


def run_tool_agent(
    llm: Any,
    tools: Sequence[Any],
    system_prompt: str,
    user_prompt: str,
    max_steps: int = 5,
    agent_name: str | None = None,
) -> list[BaseMessage]:
    """Tool loop using llm.bind_tools. Executes tool calls itself, returns every message
    produced (SystemMessage, HumanMessage, AIMessage with or without tool_calls, ToolMessage).

    One step is one LLM call. The loop ends when the model answers without tool calls.
    If the model still requests tools at max_steps, those calls are executed (so every
    tool call has its result) and the loop stops with a warning.

    A non-transient provider error (for example Groq 400 tool_use_failed) raises ToolLoopError,
    which nodes turn into state.error. Transient errors that outlast the backoff, and
    RateLimitWaitTooLong, are raised as they are for run.run_report to report.
    """
    tools_by_name = {t.name: t for t in tools}
    bound = llm.bind_tools(list(tools))
    messages: list[BaseMessage] = [
        SystemMessage(content=system_prompt, name=agent_name),
        HumanMessage(content=user_prompt, name=agent_name),
    ]
    for step in range(1, max_steps + 1):
        try:
            ai = _invoke(bound, messages)
        except Exception as exc:
            if is_transient_error(exc) or not is_provider_error(exc):
                raise
            error = f"tool loop step {step} failed: {type(exc).__name__}: {one_line(exc)}"
            logger.warning("%s: %s", agent_name or "agent", error)
            raise ToolLoopError(error, messages) from exc
        if agent_name:
            ai.name = agent_name
        messages.append(ai)
        if not ai.tool_calls:
            break
        messages.extend(execute_tool_call(call, tools_by_name) for call in ai.tool_calls)
        if step == max_steps:
            logger.warning(
                "%s: stopped at max_steps=%d while the model still requested tools",
                agent_name or "agent",
                max_steps,
            )
    return messages


def build_transcript(messages: Sequence[BaseMessage], max_result_chars: int = MAX_RESULT_CHARS) -> str:
    """Plain-text record of the tool calls and results, for the structured step's prompt.

    System and human messages are skipped (the structured step gets the task itself).
    """
    lines: list[str] = []
    for msg in messages:
        if isinstance(msg, ToolMessage):
            content = _to_json(msg.content)
            if len(content) > max_result_chars:
                content = content[:max_result_chars] + f" ... [truncated {len(content) - max_result_chars} chars]"
            flag = " ERROR" if getattr(msg, "status", "success") == "error" else ""
            lines.append(f"Result of {msg.name} (call {msg.tool_call_id}){flag}: {content}")
        elif isinstance(msg, AIMessage):
            text = _to_json(msg.content).strip()
            if text:
                lines.append(f"Assistant: {text}")
            for call in msg.tool_calls:
                lines.append(f"Tool call {call.get('name')} (call {call.get('id')}): {_to_json(call.get('args', {}))}")
    return "\n".join(lines) if lines else "(no tool calls were made)"


def _structured_kwargs(method: str) -> dict:
    kwargs: dict = {"method": method, "include_raw": True}
    if method == "json_schema" and config.STRUCTURED_OUTPUT_STRICT:
        kwargs["strict"] = True
    return kwargs


TOOL_CALL_MARKERS = ("called a tool", "tool_use_failed")


def _is_tool_call_rejection(exc: BaseException) -> bool:
    """True for the provider's 400 when the model called a tool in the structured step,
    such as Groq's "Tool choice is none, but model called a tool" (tool_use_failed)."""
    is_bad_request = getattr(exc, "status_code", None) == 400 or type(exc).__name__ == "BadRequestError"
    text = str(exc)
    return is_bad_request and any(marker in text for marker in TOOL_CALL_MARKERS)


def structured_call(
    llm: Any,
    schema: type[BaseModel],
    system_prompt: str,
    user_prompt: str,
    method: str | None = None,
    agent_name: str | None = None,
    log: list[BaseMessage] | None = None,
) -> BaseModel:
    """llm.with_structured_output(schema) with one retry on validation error.

    A parsing error, an empty result, or a non-transient API error (for example a
    rejected JSON schema response) counts as a failed attempt. The retry repeats the
    prompt with the error appended. A second failure raises StructuredOutputError.
    Exception: when the provider rejects the step because the model called a tool, the
    retry says that no tools are available, and one extra attempt (3 in all) is allowed
    while that keeps happening.
    If `log` is given, the System, Human and raw AI messages are appended to it so the
    structured step also shows in the audit log.
    """
    method = method or config.STRUCTURED_OUTPUT_METHOD
    runnable = llm.with_structured_output(schema, **_structured_kwargs(method))
    system = SystemMessage(content=system_prompt, name=agent_name)
    prompt = user_prompt
    error = ""
    tool_call_rejected = False
    attempt = 0
    while attempt < 2 or (attempt == 2 and tool_call_rejected):
        attempt += 1
        if attempt > 1 and tool_call_rejected:
            prompt = (
                f"{user_prompt}\n\nNo tools are available in this step. All tool results are already in "
                f"the transcript above. Do not call any tool. Reply only with the JSON object for the "
                f"{schema.__name__} schema."
            )
        elif attempt > 1:
            prompt = (
                f"{user_prompt}\n\nYour previous output failed validation: {error}\n"
                f"Return only output that matches the {schema.__name__} schema."
            )
        human = HumanMessage(content=prompt, name=agent_name)
        if log is not None:
            log.extend([system, human])
        try:
            out = _invoke(runnable, [system, human])
        except Exception as exc:
            if is_transient_error(exc):
                raise  # backoff already gave up, not a validation problem
            error = f"{type(exc).__name__}: {exc}"
            tool_call_rejected = _is_tool_call_rejection(exc)
            logger.warning("%s: structured output attempt %d failed: %s", agent_name or "agent", attempt, error)
            continue
        tool_call_rejected = False
        raw, parsed, parsing_error = out.get("raw"), out.get("parsed"), out.get("parsing_error")
        if log is not None and isinstance(raw, AIMessage):
            if agent_name:
                raw.name = agent_name
            log.append(raw)
        if parsing_error is None and isinstance(parsed, schema):
            return parsed
        error = f"{type(parsing_error).__name__}: {parsing_error}" if parsing_error else "no parsed output"
        logger.warning("%s: structured output attempt %d failed: %s", agent_name or "agent", attempt, error)
    if attempt == 3:
        raise StructuredOutputError(
            f"{schema.__name__} output failed after 3 attempts (the model kept calling a tool). Last error: {error}"
        )
    raise StructuredOutputError(f"{schema.__name__} output failed validation twice. Last error: {error}")
