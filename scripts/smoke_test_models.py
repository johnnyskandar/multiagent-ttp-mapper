"""Smoke test the Groq gpt-oss models for the two calls every agent makes (AGENTS.md 6.3).

(a) bind_tools: the model must call retrieve_techniques with a sensible query.
(b) with_structured_output(MappingBatch): the output must parse.

Quota-saving order:
- openai/gpt-oss-20b first at low effort. If it passes (a) + (b) at least 19 of 20,
  openai/gpt-oss-120b runs once at low effort as a comparison row and the script stops.
- Otherwise 20b moves up to medium, then high (stop at the first passing level), then
  120b runs from low upward the same way.
- Structured methods per (model, effort): json_schema strict, json_schema, function_calling.
  Stop at the first method that passes 10 of 10. A method is abandoned early after 3
  identical API errors in a row (for example a schema the API rejects).

The LLM cache is disabled so every trial is a real call. Every API request is counted,
including the reasoning probe and backoff retries.

Usage: python scripts/smoke_test_models.py [--pace 3] [--no-write]
"""

import argparse
import logging
import re
import statistics
import sys
import time
from dataclasses import dataclass, field
from datetime import date

from langchain_core.messages import HumanMessage, SystemMessage

from attack_mapper import config
from attack_mapper.agents.common import _invoke
from attack_mapper.llm import disable_llm_cache, get_llm, is_transient_error
from attack_mapper.rag.retrievers import retrieve_techniques, search_techniques
from attack_mapper.state import MappingBatch

MODELS_IN_ORDER = ["openai/gpt-oss-20b", "openai/gpt-oss-120b"]
EFFORTS = ["low", "medium", "high"]
METHODS = [("json_schema", True), ("json_schema", False), ("function_calling", None)]
TRIALS = 10
PASS_MARK = 19  # out of 20 = 10 tool trials + 10 structured trials (best method)

BEHAVIORS = [
    "The actor emailed staff a Word file containing a malicious macro.",
    "The malware copied itself into the Startup folder so it would run at every login.",
    "The actor dumped credentials from LSASS process memory.",
    "They created a scheduled task to execute the payload every day.",
    "The attackers encrypted files on the victim's systems and demanded a ransom.",
    "The actor used PowerShell to download and run a script.",
    "Data was exfiltrated to a cloud storage account.",
    "The intruders used stolen VPN credentials to log in to the network.",
    "The group deleted Windows event logs to hide their activity.",
    "The implant communicated with its command and control server over HTTPS.",
]

STOPWORDS = {
    "the", "they", "their", "them", "that", "this", "with", "from", "into", "would", "every",
    "used", "group", "actor", "attackers", "intruders", "malware", "implant", "itself", "data",
    "files", "systems", "file", "victim's", "account", "network", "server", "activity",
}

TOOL_SYSTEM = (
    "You map attacker behaviors to MITRE ATT&CK. For the behavior you are given, call "
    "retrieve_techniques with a search query that describes the behavior. Do not answer "
    "from memory."
)
STRUCT_SYSTEM = (
    "You map attacker behaviors to MITRE ATT&CK. For each behavior choose one technique ID "
    "from its candidate list only. evidence_quote must be copied verbatim from the behavior "
    "sentence. confidence is between 0 and 1. If nothing fits, put the index in unmapped_indices."
)


class CallCounter:
    """Wraps a runnable so every request (including backoff retries) is counted."""

    total = 0

    def __init__(self, runnable):
        self.runnable = runnable

    def invoke(self, messages):
        CallCounter.total += 1
        return self.runnable.invoke(messages)


@dataclass
class Result:
    model: str
    effort: str
    step: str
    method: str
    passes: int = 0
    trials: int = 0
    latencies: list[float] = field(default_factory=list)
    tokens: list[int] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def row(self) -> str:
        lat = f"{statistics.mean(self.latencies):.2f}" if self.latencies else "-"
        tok = f"{statistics.mean(self.tokens):.0f}" if self.tokens else "-"
        return (
            f"| {self.model} | {self.effort} | {self.step} | {self.method} | {self.passes}/{self.trials} "
            f"| {lat} | {tok} | {sum(self.tokens)} | {'; '.join(self.notes) or '-'} |"
        )


def call(runnable, messages, pace: float):
    """One timed call with backoff. A rate limit that survives backoff waits 60 s and retries twice."""
    for extra in range(3):
        try:
            start = time.perf_counter()
            out = _invoke(CallCounter(runnable), messages)
            elapsed = time.perf_counter() - start
            time.sleep(pace)
            return out, elapsed
        except Exception as exc:
            if not is_transient_error(exc) or extra == 2:
                time.sleep(pace)
                raise
            print(f"    rate limited after backoff, waiting 60 s ({type(exc).__name__})", flush=True)
            time.sleep(60)
    raise RuntimeError("unreachable")


def content_words(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9']+", text.lower()) if len(w) >= 4 and w not in STOPWORDS}


def probe_reasoning(model: str, pace: float) -> tuple[str, str]:
    """Find which reasoning-hiding option the API accepts for this model."""
    msgs = [HumanMessage(content='Reply with the single word OK.')]
    for option in ("reasoning_format", "include_reasoning"):
        llm = get_llm(model=model, reasoning_effort="low", hide_reasoning=option)
        try:
            ai, _ = call(llm, msgs, pace)
        except Exception as exc:
            print(f"  probe {option}: rejected ({type(exc).__name__}: {str(exc)[:160]})")
            continue
        leaked = "<think>" in str(ai.content) or bool(ai.additional_kwargs.get("reasoning_content"))
        print(f"  probe {option}: accepted, content={str(ai.content)[:40]!r}, reasoning leaked={leaked}")
        if not leaked:
            return option, f"{option} accepted, no reasoning text in the response"
    raise SystemExit(f"No reasoning-hiding option worked for {model}")


def run_tool_trials(model: str, effort: str, hide: str, pace: float) -> Result:
    res = Result(model, effort, "(a) bind_tools", "-")
    llm = get_llm(model=model, reasoning_effort=effort, hide_reasoning=hide).bind_tools([retrieve_techniques])
    for sentence in BEHAVIORS[:TRIALS]:
        res.trials += 1
        msgs = [SystemMessage(content=TOOL_SYSTEM), HumanMessage(content=f"Behavior: {sentence}")]
        try:
            ai, elapsed = call(llm, msgs, pace)
        except Exception as exc:
            res.notes.append(f"API error {type(exc).__name__}")
            continue
        res.latencies.append(elapsed)
        res.tokens.append((ai.usage_metadata or {}).get("total_tokens", 0))
        first = ai.tool_calls[0] if ai.tool_calls else None
        query = (first or {}).get("args", {}).get("query", "")
        ok = (
            first is not None
            and first["name"] == "retrieve_techniques"
            and isinstance(query, str)
            and bool(content_words(query) & content_words(sentence))
        )
        res.passes += ok
        if not ok:
            res.notes.append(f"fail: {first['name'] if first else 'no tool call'} {query!r}"[:80])
    return res


def build_struct_prompts() -> list[str]:
    """Two behaviors per trial with their top 5 candidates (fetched once from the local index)."""
    cands = {
        s: [
            f"{c['id']} {c['name']} (tactics: {', '.join(c['tactics'])}): {c['snippet'][:200]}"
            for c in search_techniques(s, k=5)
        ]
        for s in BEHAVIORS
    }
    prompts = []
    for i in range(TRIALS):
        pair = [BEHAVIORS[i], BEHAVIORS[(i + 1) % len(BEHAVIORS)]]
        parts = []
        for idx, sentence in enumerate(pair):
            lines = "\n".join(f"  - {c}" for c in cands[sentence])
            parts.append(f"Behavior {idx}: {sentence}\nCandidates for behavior {idx}:\n{lines}")
        prompts.append("\n\n".join(parts) + "\n\nReturn one mapping per behavior.")
    return prompts


def candidate_ids(prompt: str) -> set[str]:
    return set(re.findall(r"^\s+- (T\d{4}(?:\.\d{3})?) ", prompt, flags=re.M))


def run_struct_trials(model, effort, hide, method, strict, prompts, pace) -> Result:
    label = f"{method}{' strict' if strict else ''}"
    res = Result(model, effort, "(b) structured", label)
    kwargs = {"method": method, "include_raw": True}
    if strict is not None:
        kwargs["strict"] = strict
    runnable = get_llm(model=model, reasoning_effort=effort, hide_reasoning=hide).with_structured_output(
        MappingBatch, **kwargs
    )
    in_candidates = 0
    last_errors: list[str] = []
    for prompt in prompts:
        res.trials += 1
        msgs = [SystemMessage(content=STRUCT_SYSTEM), HumanMessage(content=prompt)]
        try:
            out, elapsed = call(runnable, msgs, pace)
        except Exception as exc:
            err = f"{type(exc).__name__}: {str(exc)[:120]}"
            last_errors.append(err)
            res.notes.append(f"API error {type(exc).__name__}")
            if len(last_errors) >= 3 and len(set(last_errors[-3:])) == 1:
                res.notes.append(f"abandoned after 3 identical API errors: {err}")
                break
            continue
        last_errors.clear()
        res.latencies.append(elapsed)
        raw = out.get("raw")
        res.tokens.append(((getattr(raw, "usage_metadata", None)) or {}).get("total_tokens", 0))
        parsed = out.get("parsed")
        ok = out.get("parsing_error") is None and isinstance(parsed, MappingBatch)
        res.passes += ok
        if ok and {m.technique_id for m in parsed.mappings} <= candidate_ids(prompt):
            in_candidates += 1
        if not ok:
            res.notes.append(f"parse fail: {str(out.get('parsing_error'))[:80]}")
    res.notes.insert(0, f"IDs within candidates {in_candidates}/{res.passes}")
    return res


def run_level(model, effort, hide, prompts, pace) -> tuple[list[Result], int, str]:
    """Run (a) and (b) for one model and effort. Returns results, combined score, best method."""
    print(f"\n== {model} effort={effort}", flush=True)
    results = [run_tool_trials(model, effort, hide, pace)]
    print("  " + results[0].row(), flush=True)
    best, best_method = -1, ""
    for method, strict in METHODS:
        r = run_struct_trials(model, effort, hide, method, strict, prompts, pace)
        results.append(r)
        print("  " + r.row(), flush=True)
        if r.passes > best:
            best, best_method = r.passes, r.method
        if r.passes == TRIALS:
            break
    return results, results[0].passes + best, best_method


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pace", type=float, default=3.0, help="seconds to sleep after every call")
    ap.add_argument("--no-write", action="store_true", help="do not append results to docs/report_notes.md")
    args = ap.parse_args()
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    disable_llm_cache()

    prompts = build_struct_prompts()
    results: list[Result] = []
    summary: list[str] = []
    probes: dict[str, str] = {}
    winner = None
    for model in MODELS_IN_ORDER:
        print(f"\n== reasoning probe {model}", flush=True)
        hide, probes[model] = probe_reasoning(model, args.pace)
        # the comparison model runs only at low effort once a cheaper model has passed
        efforts = EFFORTS[:1] if winner else EFFORTS
        for effort in efforts:
            level, score, method = run_level(model, effort, hide, prompts, args.pace)
            results.extend(level)
            verdict = "PASS" if score >= PASS_MARK else "fail"
            summary.append(f"| {model} | {effort} | {score}/20 | {method} | {hide} | {verdict} |")
            if score >= PASS_MARK:
                if winner is None:
                    winner = (model, effort, method, hide)
                break
        if winner and model != winner[0]:
            break  # comparison row done

    header = (
        "| Model | Effort | Step | Method | Pass | Mean latency (s) | Mean tokens | Total tokens | Notes |\n"
        "|---|---|---|---|---|---|---|---|---|"
    )
    table = header + "\n" + "\n".join(r.row() for r in results)
    summary_table = (
        "| Model | Effort | (a)+(b) best | Best method | Reasoning hidden via | Verdict (>= 19/20) |\n"
        "|---|---|---|---|---|---|\n" + "\n".join(summary)
    )
    print("\n" + table + "\n\n" + summary_table)
    print(f"\nTotal API calls made: {CallCounter.total}")
    print(f"Winner (cheapest passing): {winner}")

    if not args.no_write:
        probe_lines = "\n".join(f"- {m}: {p}" for m, p in probes.items())
        section = (
            f"\n## Chat model smoke test ({date.today().isoformat()})\n\n"
            f"Command: `python scripts/smoke_test_models.py` (temperature 0, LLM cache off, "
            f"{TRIALS} trials per step, pace {args.pace} s between calls)\n\n"
            "(a) = bind_tools call must request retrieve_techniques with a query sharing a content word "
            "with the behavior. (b) = with_structured_output(MappingBatch) must parse; two behaviors per "
            "trial, top 5 local retrieval candidates each. Methods tried in order json_schema strict, "
            "json_schema, function_calling, stopping at the first 10/10.\n\n"
            f"Reasoning probe:\n{probe_lines}\n\n{table}\n\n{summary_table}\n\n"
            f"Total API calls made: {CallCounter.total}\n\n"
            f"Winner (cheapest model at >= {PASS_MARK}/20): {winner}\n"
        )
        notes = config.PROJECT_ROOT / "docs" / "report_notes.md"
        with notes.open("a", encoding="utf-8") as fh:
            fh.write(section)
        print(f"Appended results to {notes}")
    return 0 if winner else 1


if __name__ == "__main__":
    sys.exit(main())
