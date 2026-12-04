"""Mapper agent node.

OWNER: P2 (taken over from P1). Spec: AGENTS.md 6.2, 8.4, prompt in prompts/mapper.md,
tool retrieve_techniques (rag/retrievers.py) behind a Mapper wrapper that records which IDs
were retrieved for which behavior.
Returns: {"proposals", "messages"}, plus "error" when structured output fails.

First pass maps every behavior. When the Validator sent rejections back, only the rejected
behaviors are re-mapped, with the rejection reasons in the prompt; accepted mappings live in
state.accepted_mappings and are never returned from here.

Demo hook: run.run_report(..., force_bad_mapping=True) sets
config["configurable"]["force_bad_mapping"] = True. On the first pass only, one proposal is
replaced by the non-existent ID T9999 so the Validator rejects it and the retry runs.
"""

from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import StructuredTool

from attack_mapper import config as app_config
from attack_mapper.agents.common import (
    StructuredOutputError,
    build_transcript,
    run_tool_agent,
    structured_call,
)
from attack_mapper.llm import get_llm
from attack_mapper.rag.retrievers import retrieve_techniques
from attack_mapper.state import AgentState, Behavior, Mapping, MappingBatch, Rejection, RejectionReason

AGENT = "mapper"
PLANTED_ID = "T9999"
DEFAULT_K = 5
CANDIDATE_FIELDS = ("id", "name", "tactics", "snippet", "score")
# For these reasons the rejected ID itself is wrong, so it may not be proposed again.
BANNED_REASONS = {RejectionReason.UNKNOWN_ID, RejectionReason.DEPRECATED_ID, RejectionReason.SEMANTIC_MISMATCH}


def force_bad_mapping_enabled(config: RunnableConfig | None) -> bool:
    """True when the caller asked for a planted bad mapping (demo scenario 2)."""
    return bool(((config or {}).get("configurable") or {}).get("force_bad_mapping", False))


class RetrievalLog:
    """IDs and names retrieved per behavior, and the first query used for each behavior."""

    def __init__(self, targets: list[Behavior]):
        self.targets = {b.index: b for b in targets}
        self.ids: dict[int, dict[str, str]] = {i: {} for i in self.targets}
        self.first_query: dict[int, str] = {}

    def make_tool(self) -> StructuredTool:
        def search(behavior_index: int, query: str, k: int = DEFAULT_K) -> list[dict] | dict:
            """Search the MITRE ATT&CK technique knowledge base for one behavior.

            Args:
                behavior_index: the [index] of the behavior this search is for.
                query: the behavior sentence exactly as given; a reworded query only as a second search.
                k: how many distinct techniques to return (1 to 20, default 5).

            Returns candidates best first: id, name, tactics, snippet, score.
            Only these IDs may be proposed for this behavior_index.
            """
            if behavior_index not in self.targets:
                return {"error": f"behavior_index {behavior_index} is not one to map; use one of {sorted(self.targets)}"}
            result = retrieve_techniques.invoke({"query": query, "k": k})
            self.first_query.setdefault(behavior_index, query)
            if not isinstance(result, list):
                return result
            for r in result:
                self.ids[behavior_index].setdefault(r["id"].upper(), r["name"])
            # Detection text is for the Advisor; leaving it out keeps Mapper calls under the Groq token limit.
            return [{key: r[key] for key in CANDIDATE_FIELDS if key in r} for r in result]

        return StructuredTool.from_function(func=search, name="retrieve_techniques")

    def not_searched_with_full_sentence(self) -> list[int]:
        return [
            i for i, b in self.targets.items()
            if " ".join(self.first_query.get(i, "").split()) != " ".join(b.sentence.split())
        ]


def select_targets(state: AgentState) -> tuple[list[Behavior], dict[int, list[Rejection]]]:
    """Behaviors to map this pass and the rejections for each of them."""
    if not state.rejections:
        return list(state.behaviors), {}
    accepted = {m.behavior_index for m in state.accepted_mappings}
    by_index: dict[int, list[Rejection]] = {}
    for r in state.rejections:
        if r.behavior_index not in accepted:
            by_index.setdefault(r.behavior_index, []).append(r)
    return [b for b in state.behaviors if b.index in by_index], by_index


def _system_prompt() -> str:
    return (app_config.PROMPTS_DIR / "mapper.md").read_text(encoding="utf-8")


def _behaviors_block(targets: list[Behavior], rejections: dict[int, list[Rejection]]) -> str:
    lines = []
    for b in targets:
        lines.append(f"[{b.index}] {b.sentence}")
        for r in rejections.get(b.index, []):
            lines.append(f"    Rejected earlier: {r.technique_id} ({r.reason.value}): {r.detail}")
    return "<behaviors>\n" + "\n".join(lines) + "\n</behaviors>"


def _tool_prompt(block: str, retry: bool) -> str:
    task = (
        "For each behavior below, call retrieve_techniques with its behavior_index and the "
        "behavior sentence copied exactly as the query. Make one reworded second search only "
        "if the first results do not fit."
    )
    if retry:
        task += " These behaviors were rejected by the Validator; act on each rejection reason."
    return f"{task}\n\n{block}"


def _structured_prompt(block: str, transcript: str) -> str:
    return (
        "Return a MappingBatch with at most one mapping per behavior below. Use only technique "
        "IDs that appear in the retrieve_techniques results for the same behavior_index. List "
        "behaviors with no fitting technique in unmapped_indices.\n\n"
        f"{block}\n\n<tool_results>\n{transcript}\n</tool_results>"
    )


def check_proposals(
    batch: MappingBatch,
    log: RetrievalLog,
    rejections: dict[int, list[Rejection]],
) -> tuple[list[Mapping], list[str]]:
    """Keep proposals backed by retrieval for their behavior, one per behavior, with the
    retrieved technique name. Returns (kept, notes on everything dropped)."""
    banned = {
        i: {r.technique_id.strip().upper() for r in rs if r.reason in BANNED_REASONS}
        for i, rs in rejections.items()
    }
    best: dict[int, Mapping] = {}
    notes: list[str] = []
    for m in batch.mappings:
        tid = m.technique_id.strip().upper()
        if m.behavior_index not in log.targets:
            notes.append(f"dropped {tid}: behavior {m.behavior_index} was not a target")
            continue
        retrieved = log.ids[m.behavior_index]
        if tid not in retrieved:
            notes.append(f"dropped {tid} for behavior {m.behavior_index}: not returned by retrieval for it")
            continue
        if tid in banned.get(m.behavior_index, set()):
            notes.append(f"dropped {tid} for behavior {m.behavior_index}: already rejected by the Validator")
            continue
        current = best.get(m.behavior_index)
        if current is not None:
            weaker = m if m.confidence <= current.confidence else current
            notes.append(f"dropped {weaker.technique_id} for behavior {m.behavior_index}: one technique per behavior")
            if m.confidence <= current.confidence:
                continue
        best[m.behavior_index] = m.model_copy(update={"technique_id": tid, "technique_name": retrieved[tid]})
    return [best[i] for i in sorted(best)], notes


def plant_bad_mapping(proposals: list[Mapping], targets: list[Behavior]) -> tuple[list[Mapping], int]:
    """Demo only: replace the first proposal with the non-existent ID T9999 (or add one for
    the first target if nothing was proposed). Returns (proposals, behavior index)."""
    planted = dict(
        technique_id=PLANTED_ID,
        technique_name="Planted bad mapping (force_bad_mapping demo)",
        reasoning="Deliberately wrong ID planted by force_bad_mapping so the Validator rejects it.",
    )
    if proposals:
        first = proposals[0].model_copy(update=planted)
        return [first] + proposals[1:], first.behavior_index
    b = targets[0]
    return [Mapping(behavior_index=b.index, evidence_quote=b.sentence, confidence=0.5, **planted)], b.index


def mapper_node(state: AgentState, config: RunnableConfig) -> dict:
    targets, rejections = select_targets(state)
    retry = bool(state.rejections)
    if not targets:
        return {
            "proposals": [],
            "messages": [AIMessage(content="No behaviors to map on this pass.", name=AGENT)],
        }

    log = RetrievalLog(targets)
    block = _behaviors_block(targets, rejections)
    llm = get_llm()
    system = _system_prompt()
    messages: list[BaseMessage] = []
    try:
        messages = run_tool_agent(
            llm, [log.make_tool()], system, _tool_prompt(block, retry), max_steps=4, agent_name=AGENT
        )
        batch = structured_call(
            llm,
            MappingBatch,
            system,
            _structured_prompt(block, build_transcript(messages)),
            agent_name=AGENT,
            log=messages,
        )
    except StructuredOutputError as exc:
        messages = getattr(exc, "messages", messages)  # ToolLoopError carries the partial loop
        return {
            "proposals": [],
            "messages": messages + [AIMessage(content=f"Mapping failed: {exc}", name=AGENT)],
            "error": f"{AGENT}: {exc}",
        }

    proposals, notes = check_proposals(batch, log, rejections)
    unsearched = log.not_searched_with_full_sentence()
    if unsearched:
        notes.append(f"behaviors not first searched with their full sentence: {unsearched}")

    # Applied after the checks so the planted ID is not dropped by the retrieval check.
    if force_bad_mapping_enabled(config) and not retry and state.retry_count == 0:
        proposals, planted_at = plant_bad_mapping(proposals, targets)
        notes.append(f"force_bad_mapping: planted {PLANTED_ID} on behavior {planted_at} for the demo")

    unmapped = sorted(set(log.targets) - {p.behavior_index for p in proposals})
    text = (
        f"{'Retry: proposed' if retry else 'Proposed'} {len(proposals)} mapping(s) for "
        f"{len(targets)} behavior(s). Unmapped: {unmapped or 'none'}."
    )
    if notes:
        text += " Notes: " + "; ".join(notes)
    return {"proposals": proposals, "messages": messages + [AIMessage(content=text, name=AGENT)]}
