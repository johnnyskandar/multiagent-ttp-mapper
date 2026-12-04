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
import time
from collections import deque
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from attack_mapper import config

LEDGER_PATH = config.EVAL_RUNS_DIR / "groq_calls.jsonl"


class BudgetExceeded(RuntimeError):
    """Raised before a request that would go over the per-run call limit."""


DEFAULT_TPM = 7000  # stay under the Groq free tier limit of 8,000 tokens per minute
OUTPUT_TOKEN_ALLOWANCE = 700


class CallCounter:
    def __init__(self, limit: int | None = None):
        self.calls = 0
        self.rate_limited = 0
        self.limit = limit

    @property
    def remaining(self) -> int | None:
        return None if self.limit is None else max(self.limit - self.calls, 0)


class TokenPacer:
    """Sliding 60 s window of tokens sent; wait() sleeps until a request of `est` tokens fits.

    Without pacing, a burst of calls hits Groq's tokens-per-minute limit and every 429 retry is
    one more request against the budget. Pacing keeps those retries rare.
    """

    def __init__(self, tpm: int, clock=time.monotonic, sleep=time.sleep):
        self.tpm, self.clock, self.sleep = tpm, clock, sleep
        self.window: deque[tuple[float, int]] = deque()

    def _used(self) -> int:
        now = self.clock()
        while self.window and now - self.window[0][0] >= 60:
            self.window.popleft()
        return sum(t for _, t in self.window)

    def wait(self, est: int) -> None:
        while self.window and self._used() + est > self.tpm:
            self.sleep(max(60 - (self.clock() - self.window[0][0]), 0) + 0.5)

    def add(self, tokens: int) -> None:
        self.window.append((self.clock(), tokens))


def estimate_tokens(kwargs: dict) -> int:
    """Rough request size: prompt and tool schema characters / 4, plus an output allowance."""
    sent = json.dumps([kwargs.get("messages"), kwargs.get("tools"), kwargs.get("response_format")], default=str)
    return len(sent) // 4 + OUTPUT_TOKEN_ALLOWANCE


@contextmanager
def count_groq_calls(label: str, limit: int | None = None, write_ledger: bool = True, tpm: int | None = DEFAULT_TPM):
    """Count Groq chat requests made inside the block; raise BudgetExceeded past `limit`.

    With `tpm` set, requests are paced to stay under that many tokens per minute.
    """
    from groq import RateLimitError
    from groq.resources.chat.completions import Completions

    counter = CallCounter(limit)
    pacer = TokenPacer(tpm) if tpm else None
    original = Completions.create

    def counted(self, *args, **kwargs):
        if counter.limit is not None and counter.calls >= counter.limit:
            raise BudgetExceeded(f"Groq call limit {counter.limit} reached in {label!r}")
        est = estimate_tokens(kwargs)
        if pacer:
            pacer.wait(est)
        counter.calls += 1
        try:
            response = original(self, *args, **kwargs)
        except RateLimitError:
            counter.rate_limited += 1
            if pacer:
                pacer.add(est)
            raise
        if pacer:
            usage = getattr(response, "usage", None)
            pacer.add(int(getattr(usage, "total_tokens", 0) or est))
        return response

    Completions.create = counted
    try:
        yield counter
    finally:
        Completions.create = original
        if write_ledger:
            record(label, counter.calls, rate_limited=counter.rate_limited)


def record(label: str, calls: int, ledger: Path | None = None, rate_limited: int = 0) -> None:
    ledger = ledger or LEDGER_PATH
    ledger.parent.mkdir(parents=True, exist_ok=True)
    line = {"date": datetime.now().isoformat(timespec="seconds"), "label": label, "groq_calls": calls,
            "rate_limited_429": rate_limited}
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
