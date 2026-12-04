"""LangGraph builder and routing functions. This file only imports and wires.

Nodes live in agents/, one file per node. Owners replace node bodies there; nobody needs to
edit this file to swap a placeholder for a real node.

Routing (AGENTS.md 8.3, plus the refusal branch announced as a contract change):
  route_entry            -> refusal | followup | extractor
  route_after_extractor  -> mapper | no_results | question (question only in app mode, "auto")
  route_after_validator  -> mapper (retry) | advisor
"""

import inspect
from enum import Enum

from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.memory import MemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel

from attack_mapper import state as state_module

from attack_mapper.agents.advisor import advisor_node
from attack_mapper.agents.extractor import extractor_node
from attack_mapper.agents.followup import followup_node
from attack_mapper.agents.mapper import mapper_node
from attack_mapper.agents.no_results import no_results_node
from attack_mapper.agents.question import QUESTION_MAX_CHARS, question_node
from attack_mapper.agents.refusal import is_attack_request, refusal_node
from attack_mapper.agents.validator import validator_node
from attack_mapper.state import AgentState


def route_entry(state: AgentState) -> str:
    if is_attack_request(state.report_text) or is_attack_request(state.follow_up_question):
        return "refusal"
    return "followup" if (state.follow_up_question and state.final_report) else "extractor"


def route_after_extractor(state: AgentState, config: RunnableConfig | None = None) -> str:
    """mapper when there are behaviors. Otherwise no_results, except in app mode
    (configurable mode == "auto"): a short input with no behaviors and no Extractor error is
    most likely a question, so it goes to the question node. Report mode (eval, demo, CLI)
    never takes that branch."""
    if state.behaviors:
        return "mapper"
    mode = ((config or {}).get("configurable") or {}).get("mode", "report")
    if mode == "auto" and not state.error and len(state.report_text.strip()) < QUESTION_MAX_CHARS:
        return "question"
    return "no_results"


def route_after_validator(state: AgentState) -> str:
    if state.rejections and state.retry_count < state.max_retries:
        return "mapper"
    return "advisor"


def default_checkpointer() -> MemorySaver:
    """MemorySaver whose serializer explicitly allows our state.py models and enums.

    LangGraph 1.2 warns that unregistered types in checkpoints will be blocked in a future
    version; registering them keeps checkpoint resume working under strict mode too.
    """
    allowed = [
        (state_module.__name__, name)
        for name, obj in inspect.getmembers(state_module, inspect.isclass)
        if obj.__module__ == state_module.__name__ and issubclass(obj, (BaseModel, Enum))
    ]
    return MemorySaver(serde=JsonPlusSerializer(allowed_msgpack_modules=allowed))


def build_graph(checkpointer=None):
    """Build and compile the graph. Uses an in-memory MemorySaver by default."""
    builder = StateGraph(AgentState)

    builder.add_node("refusal", refusal_node)
    builder.add_node("extractor", extractor_node)
    builder.add_node("mapper", mapper_node)
    builder.add_node("validator", validator_node)
    builder.add_node("advisor", advisor_node)
    builder.add_node("followup", followup_node)
    builder.add_node("no_results", no_results_node)
    builder.add_node("question", question_node)

    builder.add_conditional_edges(
        START,
        route_entry,
        {"refusal": "refusal", "followup": "followup", "extractor": "extractor"},
    )
    builder.add_conditional_edges(
        "extractor",
        route_after_extractor,
        {"mapper": "mapper", "no_results": "no_results", "question": "question"},
    )
    builder.add_edge("mapper", "validator")
    builder.add_conditional_edges(
        "validator", route_after_validator, {"mapper": "mapper", "advisor": "advisor"}
    )
    builder.add_edge("advisor", END)
    builder.add_edge("followup", END)
    builder.add_edge("no_results", END)
    builder.add_edge("question", END)
    builder.add_edge("refusal", END)

    return builder.compile(
        checkpointer=checkpointer if checkpointer is not None else default_checkpointer()
    )
