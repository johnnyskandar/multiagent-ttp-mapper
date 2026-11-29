"""Command line interface.

    python -m attack_mapper.cli --report data/cisa/example.txt --stream --print-messages
    python -m attack_mapper.cli --report FILE --follow-up "What mitigations apply to the phishing technique?"

MemorySaver is in memory only, so a follow-up needs --report in the same command: the report
runs first, then the follow-up runs on the same thread.
"""

import argparse
import sys
import uuid
from pathlib import Path

from attack_mapper.run import InputError, run_report
from attack_mapper.state import AgentState
from attack_mapper.utils.messages import print_messages


def _print_result(state: AgentState, label: str) -> None:
    print(f"\n=== {label}: status={state.status.value}" + (f" error={state.error!r}" if state.error else ""))
    if state.followup_answer and label == "follow-up":
        print(state.followup_answer.model_dump_json(indent=2))
    elif state.final_report:
        print(state.final_report.model_dump_json(indent=2))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="attack_mapper.cli", description="Map a threat report to MITRE ATT&CK.")
    parser.add_argument("--report", type=Path, required=True, help="UTF-8 plain text threat report")
    parser.add_argument("--thread-id", default=None, help="checkpoint thread id (default: random)")
    parser.add_argument("--follow-up", default=None, help="question to ask after the report finishes")
    parser.add_argument("--force-bad-mapping", action="store_true", help="demo: plant a bad mapping for the Validator")
    parser.add_argument("--stream", action="store_true", help="print each node and the state keys it updated")
    parser.add_argument("--print-messages", action="store_true", help="print the full message audit log at the end")
    args = parser.parse_args(argv)

    thread_id = args.thread_id or f"cli-{uuid.uuid4().hex[:8]}"
    try:
        text = args.report.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        print(f"Cannot read {args.report}: {exc}", file=sys.stderr)
        return 2

    try:
        print(f"thread_id={thread_id}")
        state = run_report(text, thread_id, force_bad_mapping=args.force_bad_mapping, stream=args.stream)
        _print_result(state, "report")
        if args.follow_up:
            state = run_report("", thread_id, follow_up=args.follow_up, stream=args.stream)
            _print_result(state, "follow-up")
    except InputError as exc:
        print(f"Input rejected: {exc}", file=sys.stderr)
        return 2

    if args.print_messages:
        print("\n=== message log")
        print_messages(state.messages)
    return 0


if __name__ == "__main__":
    sys.exit(main())
