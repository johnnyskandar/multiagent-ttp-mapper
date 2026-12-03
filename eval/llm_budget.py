"""Count real Groq API requests and keep a running ledger of them.

OWNER: P4. Used by eval/run_eval.py and demo/run_demo.py.

`count_groq_calls()` wraps the Groq SDK's chat completion `create` method for the duration
of a `with` block. Every HTTP request is counted, including backoff retries. Responses
served from the LangChain disk cache (LLM_CACHE=1) never reach the SDK, so they cost
nothing and are not counted. Nothing in src/ is modified.

The ledger (eval/runs/groq_calls.jsonl, gitignored) gets one line per finished block, so
the total used across runs is `ledger_total()`.
"""

import json
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from attack_mapper import config

LEDGER_PATH = config.EVAL_RUNS_DIR / "groq_calls.jsonl"


class BudgetExceeded(RuntimeError):
    """Raised before a request that would go over the per-run call limit."""


class CallCounter:
    def __init__(self, limit: int | None = None):
        self.calls = 0
        self.limit = limit

    @property
    def remaining(self) -> int | None:
        return None if self.limit is None else max(self.limit - self.calls, 0)


@contextmanager
def count_groq_calls(label: str, limit: int | None = None, write_ledger: bool = True):
    """Count Groq chat requests made inside the block; raise BudgetExceeded past `limit`."""
    from groq.resources.chat.completions import Completions

    counter = CallCounter(limit)
    original = Completions.create

    def counted(self, *args, **kwargs):
        if counter.limit is not None and counter.calls >= counter.limit:
            raise BudgetExceeded(f"Groq call limit {counter.limit} reached in {label!r}")
        counter.calls += 1
        return original(self, *args, **kwargs)

    Completions.create = counted
    try:
        yield counter
    finally:
        Completions.create = original
        if write_ledger:
            record(label, counter.calls)


def record(label: str, calls: int, ledger: Path | None = None) -> None:
    ledger = ledger or LEDGER_PATH
    ledger.parent.mkdir(parents=True, exist_ok=True)
    line = {"date": datetime.now().isoformat(timespec="seconds"), "label": label, "groq_calls": calls}
    with ledger.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(line) + "\n")


def ledger_total(ledger: Path | None = None) -> int:
    """Total Groq requests recorded in the ledger (0 when it does not exist)."""
    ledger = ledger or LEDGER_PATH
    if not ledger.exists():
        return 0
    total = 0
    for line in ledger.read_text(encoding="utf-8").splitlines():
        if line.strip():
            total += int(json.loads(line).get("groq_calls", 0))
    return total
