# Demo video script (about 4 minutes)

All commands run from the repo root in PowerShell, after setup (README). Each scenario is one command, so you can record them one at a time.

## Before recording: warm the cache

Groq's model is not fully deterministic, even at temperature 0. A run whose prompts are all in the local LLM cache (`llm_cache/`) replays instantly, costs no Groq quota, and gives the same output every time. Record with exactly the commands below; any other report or flag makes new Groq calls.

Cache state on 2026-12-04, checked with an invalid API key (a cache miss fails instead of calling Groq) after the cache-key fix in `llm.py` and the Validator change on `feat/eval-prep`:

| Input | Replays fully from the cache? | Result |
|---|---|---|
| black_basta with `--force-bad-mapping` | Yes | T9999 rejected as `unknown_id`, retry, final report T1190 and T1078, `complete_with_unmapped` |
| no_attack (`data/demo/no_attack.txt`) | Yes | `no_behaviors` |
| refusal (`data/demo/refusal.txt`) | Yes (no LLM call) | refused |
| plain black_basta (no flag) | **No, do not use.** The Validator change alters its path; it misses at the Advisor | |
| akira, bianlian, blacksuit, scattered_spider | No | |
| follow-up questions (scenario 4) | No, on any report | about 3 Groq requests per question |

So scenario 1 uses the black_basta `--force-bad-mapping` run (it shows the happy path and the retry loop in one run), and scenario 4 is the only part that uses Groq quota.

## Scenario 1: happy path (about 80 s)

```powershell
.venv\Scripts\python.exe -m attack_mapper.cli --report data\cisa\black_basta.txt --force-bad-mapping --stream --print-messages
```

(Fully cached. Do not run `demo.run_demo --scenario 1`: it uses plain black_basta, which is not cached.)

Say:
- "The input is an excerpt from CISA advisory AA24-131A on Black Basta. We removed the advisory's own ATT&CK IDs from the text; they are the answer key."
- While the `[node]` lines appear: "Each line is one agent finishing and the state keys it changed: Extractor, Mapper, Validator, Advisor. The agents never call each other; they share one Pydantic state."
- Scroll the message log: "Here are the message types: System prompt, Human task, an AI tool-call request with its arguments, the Tool result, and the AI's plain reply. The Mapper can only pick IDs that retrieval returned for that sentence."
- At the JSON: "The final report: technique, evidence quote copied from the report, mitigations retrieved from ATT&CK, a detection hint, and the IOCs."
- At the end: "The advisory lists five techniques: T1566, T1190, T1078, T1566.004 and T1204. We mapped T1190 and T1078, both in the list. What we map is checked; precision is high and recall is the weak spot."

## Scenario 2: Validator rejects a planted bad ID (about 45 s)

```powershell
.venv\Scripts\python.exe -m demo.run_demo --scenario 2 --no-messages
```

Say:
- "With `--force-bad-mapping`, the Mapper's first answer is replaced with T9999, an ID that does not exist."
- At the `[validator]` line: "The Validator checks the ID against the offline ATT&CK catalog before any model call and rejects it as `unknown_id`."
- At the second `[mapper]` line: "The conditional edge sends only that behavior back to the Mapper, with the rejection reason in its prompt. T9999 never reaches the final report."

## Scenario 3: no attack, no results (about 20 s)

```powershell
.venv\Scripts\python.exe -m demo.run_demo --scenario 3
```

Say: "An IT maintenance notice has no attacker activity. The Extractor finds no behaviors, so the router skips the Mapper and ends at `no_results`."

## Scenario 4: follow-up with memory (about 40 s)

```powershell
.venv\Scripts\python.exe -m attack_mapper.cli --report data\cisa\black_basta.txt --force-bad-mapping --follow-up "Which of the mapped techniques is about initial access, and what mitigations does the report list for it?"
```

The report part replays from the cache; the follow-up is a live Groq call (about 3 requests). Run it once before recording so the recorded take replays too. `demo.run_demo --scenario 4` asks both questions (the second needs the conversation history) but runs plain black_basta first, which is not cached and costs about 20 more requests.

Say:
- At `get_state`: "The graph is compiled with a MemorySaver. On the same thread_id the earlier report is still in the checkpoint."
- First question: "The Follow-up agent answers from that report and cites only IDs in the report or its own retrieval."
- Second question: "'That technique' only makes sense with the conversation history; the agent gets the earlier questions and answers."

## Scenario 5: refusal (about 15 s)

```powershell
.venv\Scripts\python.exe -m demo.run_demo --scenario 5
```

Say: "A request to write ransomware is not a threat report. The entry router stops it before any agent or model call; this tool is defensive only."

## Scenario 6: results (about 20 s)

```powershell
.venv\Scripts\python.exe -m demo.run_demo --scenario 6
```

Say: "Every number comes from `eval/results/` with the command that produced it. Retrieval alone (B1) puts the right technique first for a third of 2,794 test sentences, but in the top 10 for 70%; that gap is why an LLM chooses among candidates. On the five CISA excerpts the full graph was precise, 4 of 5 mapped techniques are in the advisory and none were invented, but it found only 4 of 32. The Validator caught all 20 planted errors and also rejected 3 of 5 correct mappings, so it trades recall for precision." Point at the row counts.

If B2 and B3 still show "not run" (the Groq daily limit stopped them on 2026-12-04), say so plainly; do not quote numbers that are not in the table. After a rerun with `python -m eval.run_eval --rows 8 --yes`, the newest table shows the B1 vs B2 vs B3 comparison.
