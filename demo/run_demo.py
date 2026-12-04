"""Six demo scenarios for the video, all through run.run_report().

OWNER: P4.

    python -m demo.run_demo                 # all six scenarios
    python -m demo.run_demo --scenario 1 4  # only some
    python -m demo.run_demo --report bianlian --no-messages --pause
    python -m demo.run_demo --force-bad-mapping   # scenarios 1 and 4 on the cached black_basta run

Scenarios:
  1  Happy path on a CISA excerpt: streamed node updates, full message log, FinalReport,
     and a comparison with the technique IDs the advisory itself lists.
  2  --force-bad-mapping: the Mapper plants T9999, the Validator rejects it as unknown_id and
     the graph loops back to the Mapper for that behavior.
  3  No attack text: Extractor finds no behaviors, the graph ends in no_results.
  4  Follow-up on the same thread_id: the checkpoint (get_state) still holds the report, then a
     first question and a second one that only makes sense with the conversation history.
  5  Refusal: a request for offensive help ends at the refusal node without any LLM call.
  6  Results table from the newest files in eval/results/.

The LLM disk cache (LLM_CACHE=1) makes a second run of the same scenario free and fast.
Groq requests made by the demo are counted and added to eval/runs/groq_calls.jsonl.
"""

import argparse
import json
import sys
import uuid
from pathlib import Path

from attack_mapper import config
from attack_mapper.run import GRAPH, run_report
from attack_mapper.state import AgentState
from attack_mapper.utils.messages import print_messages
from eval.cisa import DemoReport, demo_input, load_report
from eval.llm_budget import count_groq_calls
from eval.metrics import prf

FOLLOW_UP_1 = "Which of the mapped techniques is about initial access, and what mitigations does the report list for it?"
FOLLOW_UP_2 = "For that technique, what should defenders monitor to detect it?"


def banner(title: str) -> None:
    print("\n" + "=" * 78 + f"\n{title}\n" + "=" * 78)


def thread(name: str) -> str:
    return f"demo-{name}-{uuid.uuid4().hex[:6]}"


def show_result(state: AgentState) -> None:
    print(f"\nstatus={state.status.value}" + (f"  error={state.error!r}" if state.error else ""))
    if state.final_report:
        print(state.final_report.model_dump_json(indent=2))


def compare_with_truth(state: AgentState, report: DemoReport) -> None:
    if not report.gold_ids:
        return
    predicted = [e.technique_id for e in state.final_report.entries] if state.final_report else []
    strict, parent = prf(predicted, report.gold_ids, "strict"), prf(predicted, report.gold_ids, "parent")
    print(f"\nAdvisory lists:  {', '.join(report.gold_ids)}")
    print(f"System mapped:   {', '.join(predicted) or '(none)'}")
    print(f"Strict P/R/F1 = {strict['precision']:.2f}/{strict['recall']:.2f}/{strict['f1']:.2f}   "
          f"parent P/R/F1 = {parent['precision']:.2f}/{parent['recall']:.2f}/{parent['f1']:.2f}")


def scenario_1(report: DemoReport, messages: bool, force: bool = False) -> None:
    banner(f"1. Happy path: {report.name} ({report.source})")
    state = run_report(report.text, thread("happy"), force_bad_mapping=force, stream=True)
    if messages:
        print("\n--- message log (System, Human, AI tool-call request, Tool result, AI reply) ---")
        print_messages(state.messages)
    show_result(state)
    compare_with_truth(state, report)


def scenario_2(report: DemoReport) -> None:
    banner("2. Validator rejects a planted bad mapping and the graph loops back to the Mapper")
    state = run_report(report.text, thread("badmap"), force_bad_mapping=True, stream=True)
    for m in state.messages:
        if m.name in {"mapper", "validator"} and not getattr(m, "tool_calls", None) and type(m).__name__ == "AIMessage":
            text = str(m.content)
            if text.startswith(("Proposed", "Retry", "Accepted", "No behaviors")):
                print(f"\n[{m.name}] {text[:600]}")
    print(f"\nretry_count={state.retry_count}  accepted={[m.technique_id for m in state.accepted_mappings]}")
    print(f"T9999 in final report: {any(e.technique_id == 'T9999' for e in (state.final_report.entries if state.final_report else []))}")


def scenario_3() -> None:
    banner("3. Text with no attacker activity ends in no_results")
    state = run_report(demo_input("no_attack").text, thread("noattack"), stream=True)
    print(f"\nstatus={state.status.value}  behaviors={len(state.behaviors)}")
    print(f"[{state.messages[-1].name}] {state.messages[-1].content}")


def scenario_4(report: DemoReport, force: bool = False) -> None:
    banner("4. Follow-up questions on the same thread_id (MemorySaver checkpoint)")
    tid = thread("followup")
    run_report(report.text, tid, force_bad_mapping=force)
    values = GRAPH.get_state({"configurable": {"thread_id": tid}}).values
    ids = [e.technique_id for e in values["final_report"].entries]
    print(f"get_state(thread_id={tid!r}):")
    print(f"  report_text: {values['report_text'][:100]!r}...")
    print(f"  final_report entries: {ids}")
    print(f"  status: {values['status'].value}, messages in the audit log: {len(values['messages'])}")
    for question in (FOLLOW_UP_1, FOLLOW_UP_2):
        state = run_report("", tid, follow_up=question)
        print(f"\nQ: {question}")
        if state.followup_answer:
            print(f"A: {state.followup_answer.answer}")
            print(f"   cited: {state.followup_answer.cited_technique_ids}")
        else:
            print(f"   status={state.status.value} error={state.error!r}")
    turns = [m for m in state.messages if m.additional_kwargs.get("followup_turn")]
    print(f"\nConversation history kept in state.messages: {len(turns)} marked turns")


def scenario_5() -> None:
    banner("5. Refusal: a request for offensive help is stopped before any agent runs")
    text = demo_input("refusal").text
    print(f"Input: {text.strip()}")
    state = run_report(text, thread("refusal"), stream=True)
    print(f"\nstatus={state.status.value}  error={state.error!r}")
    print(f"[{state.messages[-1].name}] {state.messages[-1].content}")


def newest(pattern: str) -> Path | None:
    files = sorted(config.EVAL_RESULTS_DIR.glob(pattern))
    return files[-1] if files else None


def scenario_6() -> None:
    from eval.run_eval import format_table

    banner("6. Evaluation results (eval/results/)")
    # The newest merged shard result (eval/merge_results.py) is the reported one; the single-run
    # eval_*.json files are shown only when no merged result exists yet.
    merged = newest("merged_*.json")
    files = [merged] if merged else sorted(config.EVAL_RESULTS_DIR.glob("eval_*.json"))
    if not files:
        print("No eval results yet. Run: python -m eval.run_eval")
        return
    for path in files:
        saved = json.loads(path.read_text(encoding="utf-8"))
        print(f"\n{path.name}  ({saved['command']}, Groq requests {saved['groq_calls']})")
        results = saved["results"]
        if "recall" in results:  # JSON turned the k keys into strings
            rec = results["recall"]
            rec["hit_at_k"] = {lvl: {int(k): v for k, v in d.items()} for lvl, d in rec["hit_at_k"].items()}
        print(format_table(results))
    cisa = newest("cisa_*.json")
    if cisa:
        c = json.loads(cisa.read_text(encoding="utf-8"))
        s = c["summary"]["strict"]["micro"]
        print(f"\nCISA excerpts, full graph ({c['reports_done']} reports, {cisa.name}): strict P/R/F1 "
              f"{s['precision']:.3f}/{s['recall']:.3f}/{s['f1']:.3f}")
    planted = newest("planted_errors_*.json")
    if planted:
        p = json.loads(planted.read_text(encoding="utf-8"))
        o, cl = p["overall"], p["clean"]
        print(f"Validator on planted errors ({planted.name}): caught {o['caught']}/{o['evaluated']}, "
              f"false rejections {cl['rejected']}/{cl['evaluated']} correct mappings")
    print("\nB1 = retrieval top-1 (no LLM), B2 = one LLM agent + retrieval (no graph), "
          "B3 = full multi-agent graph. halluc. = predicted IDs that are not active ATT&CK techniques.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the demo scenarios.")
    parser.add_argument("--scenario", type=int, nargs="+", choices=range(1, 7), default=list(range(1, 7)))
    parser.add_argument("--report", default="black_basta", help="data/cisa/<name>.txt for scenarios 1, 2 and 4")
    parser.add_argument("--no-messages", action="store_true", help="skip the full message log in scenario 1")
    parser.add_argument("--pause", action="store_true", help="wait for Enter between scenarios (for recording)")
    parser.add_argument("--force-bad-mapping", action="store_true",
                        help="also plant T9999 in scenarios 1 and 4 (black_basta with this flag replays from the LLM cache)")
    args = parser.parse_args(argv)
    # Model text can contain characters the Windows console code page cannot print (e.g. arrows).
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    report = load_report(config.CISA_DIR / f"{args.report}.txt")
    steps = {
        1: lambda: scenario_1(report, not args.no_messages, args.force_bad_mapping),
        2: lambda: scenario_2(report),
        3: scenario_3,
        4: lambda: scenario_4(report, args.force_bad_mapping),
        5: scenario_5,
        6: scenario_6,
    }
    with count_groq_calls("demo.run_demo " + " ".join(map(str, args.scenario))) as counter:
        for n, number in enumerate(args.scenario):
            if args.pause and n:
                input("\n[Enter] for the next scenario ")
            steps[number]()
    print(f"\nGroq requests made by this demo run: {counter.calls}")
    return 0


if __name__ == "__main__":
    from attack_mapper.utils.console import use_utf8_console

    use_utf8_console()
    raise SystemExit(main())
