# Interfaces and ownership

## Spec deviations (override AGENTS.md)

Where this list and AGENTS.md disagree, this list wins.

- Graph: `route_entry` has a fourth target, `refusal`, and there is a seventh node `refusal_node` (`agents/refusal.py`, deterministic) that ends attack requests politely with `status=ERROR`.
- `mapper_node(state, config: RunnableConfig)` instead of `mapper_node(state)`, so it can read `force_bad_mapping` from `config["configurable"]`.
- `run_tool_agent(..., agent_name=None)` and `structured_call(..., method=None, agent_name=None, log=None)` take extra optional arguments beyond AGENTS.md 8.2; the 8.2 calls still work.
- Provider: Groq `openai/gpt-oss-20b` for chat and local `BAAI/bge-small-en-v1.5` (sentence-transformers, CPU) for embeddings, instead of Gemini or OpenAI.
- Env vars: `LLM_MODEL` names the chat model and `LLM_REASONING_EFFORT` (default `low`) sets gpt-oss reasoning effort.
- `LLM_CACHE` defaults to on when unset (SQLite cache in `llm_cache/`); set `LLM_CACHE=0` to disable.
- `clean_stix_text` lives in `rag/stix_loader.py`, not `tools/attack_index.py`.
- Detection text comes from `x-mitre-detection-strategy` and `x-mitre-analytic` objects; ATT&CK 20.1 has no `x_mitre_detection` field.
- Only 44 active `M####` mitigations exist in ATT&CK 20.1; the 224 deprecated `T####` courses of action are skipped.
- `retrieve_techniques` also returns `detection`; `retrieve_mitigations` also returns `technique_id` and falls back to the parent technique.
- No `tests/test_data.py`: the AGENTS.md 9.4 step 8 data checks are split into `tests/test_stix_loader.py` and `tests/test_retrievers.py`.
- `run.py` (`run_report`) is the single entry point for the graph, used by `cli.py`, `demo/` and `eval/`.
- Live Groq tests are marked `@pytest.mark.llm` and excluded by default; run them with `pytest -m llm`.
- The Decisions Log lives in `docs/report_notes.md` (AGENTS.md is not committed).
- Ownership: the Extractor node and `extract_iocs` are owned by P2, not P3.
- Graph: an eighth node `question` (`agents/question.py`) and a third target for `route_after_extractor`. In app mode only (`config["configurable"]["mode"] == "auto"`), a run whose Extractor found no behaviors, without an error, on input under 400 characters goes to `question` instead of `no_results`. The node answers the input as a defensive security question and writes `followup_answer` with `status=COMPLETE` (no `state.py` change). `run_report` and `stream_report` take `mode="report"` by default, so the CLI, demo and eval keep the old routing; the Streamlit app passes `mode="auto"`.
- `followup_node` also returns `status`: ERROR when the follow-up fails, otherwise COMPLETE or COMPLETE_WITH_UNMAPPED recomputed from `final_report`, because `run_report` resets `error` but not `status` for each follow-up.

What exists on `main` after `feat/foundation`, who owns it, and the test that must stay green.
REAL = implemented and tested. PLACEHOLDER = canned output, owner replaces the body but keeps the signature and returned keys. TODO = file not created yet.

Rule: replacing a node never needs an edit to `graph.py`. Edit only the node file under `agents/`.

## Modules

| Module | Function | Signature | Status | Owner | Test that must stay green |
|---|---|---|---|---|---|
| `config.py` | constants and paths | `PROJECT_ROOT`, `ATTACK_VERSION`, `ATTACK_STIX_PATH`, `CHROMA_DIR`, `EMBEDDING_MODEL`, `MAX_REPORT_CHARS`, ... | REAL | P1 | all |
| `llm.py` | `get_llm` | `get_llm(temperature: float = 0.0, *, model=None, reasoning_effort=None, hide_reasoning=None) -> BaseChatModel`; keyword overrides are for the smoke test | REAL (Groq `openai/gpt-oss-20b`, low effort, hidden reasoning, `max_retries=0`) | P1 | `test_common_llm.py` (`-m llm`) |
| `llm.py` | `enable_llm_cache`, `disable_llm_cache` | `() -> bool`, `() -> None`; SQLite cache at `llm_cache/langchain_cache.db` when `LLM_CACHE=1` | REAL | P1 | `test_common_llm.py` (`-m llm`) |
| `llm.py` | `is_transient_error` | `(exc) -> bool`: groq rate limit, timeout, connection, 5xx, or `status_code` in 408/409/429/5xx | REAL | P1 | `test_common.py` |
| `llm.py` | `is_provider_error` | `(exc) -> bool`: any `groq.APIError`, or an integer `status_code` | REAL | P1 | `test_error_paths.py` |
| `llm.py` | `get_embeddings` | `get_embeddings() -> Embeddings` | REAL (bge-small, CPU, cached) | P1 | `test_retrievers.py` |
| `llm.py` | `get_embedding_token_counter` | `() -> tuple[Callable[[str], int], int]` | REAL | P1 | `test_retrievers.py` (via index) |
| `state.py` | models | AGENTS.md 8.1, frozen | REAL | P1 | `test_state.py` |
| `graph.py` | `build_graph` | `build_graph(checkpointer=None)` | REAL (MemorySaver with registered state types) | P1 | `test_routing.py` |
| `graph.py` | `route_entry` | `(state) -> "refusal" \| "followup" \| "extractor"` | REAL | P1 | `test_routing.py` |
| `graph.py` | `route_after_extractor` | `(state, config=None) -> "mapper" \| "no_results" \| "question"`; `question` only when `config["configurable"]["mode"] == "auto"`, no behaviors, no `state.error`, and `report_text` under 400 characters | REAL | P1 | `test_routing.py`, `test_question.py` |
| `agents/question.py` | `question_node` | `(state) -> {"followup_answer", "status", "messages"}`, plus `"error"` on structured output failure; answers `report_text` as a security question; tools `retrieve_techniques`, `retrieve_mitigations` only when the question names a technique, behavior or mitigation; `answer_security_question` is shared with the app | REAL | P1 | `test_question.py`, `test_app_assistant.py` |
| `graph.py` | `route_after_validator` | `(state) -> "mapper" \| "advisor"` | REAL | P1 | `test_routing.py` |
| `run.py` | `run_report` | `run_report(text: str, thread_id: str, force_bad_mapping: bool = False, follow_up: str \| None = None, stream: bool = False, catch_errors: bool = True, mode: str = "report") -> AgentState`; `mode` is `"report"` or `"auto"` (app mode, see the question branch above); `stream_report(...)` takes the same arguments and yields node, route, error and done events; any exception during graph execution is logged in full to `ERROR_LOG_PATH` (default `logs/errors.log`) and returned as the last checkpointed state with `status=ERROR` and a one-line `error`; `InputError` is still raised; eval runners pass `catch_errors=False` so rate limits and budgets stop the run | REAL | P1 | `test_run.py`, `test_error_paths.py` |
| `run.py` | `error_line` | `(exc) -> str`: rate limit, config, Groq API or unexpected error as one line | REAL | P1 | `test_error_paths.py` |
| `run.py` | `prepare_report_text` | `(text: str) -> str`, raises `InputError` | REAL | P1 | `test_run.py` |
| `cli.py` | `main` | `--report FILE --thread-id --follow-up --force-bad-mapping --stream --print-messages`; exit 0 success, 1 when the run ends with `status=ERROR` (status and error printed to stderr, never a traceback), 2 bad input | REAL | P1 | `test_run.py`, `test_error_paths.py` |
| `utils/messages.py` | `print_messages` | `print_messages(messages: list[BaseMessage]) -> None` | REAL | P1 | `test_messages.py` |
| `agents/common.py` | `run_tool_agent` | `(llm, tools, system_prompt, user_prompt, max_steps=5, agent_name=None) -> list[BaseMessage]`; a non-transient provider error (for example Groq 400 `tool_use_failed`) raises `ToolLoopError`, a `StructuredOutputError` subclass carrying the partial `messages`, which nodes turn into `state.error` | REAL | P1 | `test_common.py`, `test_common_llm.py`, `test_error_paths.py` |
| `agents/common.py` | `execute_tool_call` | `(call: dict, tools_by_name) -> ToolMessage`, never raises (errors become `{"error"}`, `status="error"`) | REAL | P1 | `test_common.py` |
| `agents/common.py` | `build_transcript` | `(messages, max_result_chars=6000) -> str`, input for the structured step | REAL | P1 | `test_common.py` |
| `agents/common.py` | `structured_call` | `(llm, schema, system_prompt, user_prompt, method=None, agent_name=None, log=None) -> BaseModel`; strict `json_schema`, one retry with the error appended (a third attempt, saying no tools are available, when the provider rejects the step because the model called a tool), then raises `StructuredOutputError` (nodes set `state.error`) | REAL | P1 | `test_common.py`, `test_common_llm.py` |
| `agents/common.py` | `with_backoff` | tenacity decorator: transient errors only, `LLM_BACKOFF_ATTEMPTS` attempts (default 6); waits for the provider's `retry-after-ms` / `retry-after` header when given, else exponentially from 2 s up to `LLM_BACKOFF_MAX_WAIT` (default 60 s); a Retry-After longer than that raises `RateLimitWaitTooLong` at once; every LLM call goes through it | REAL | P1 | `test_common.py` |
| `agents/extractor.py` | `extractor_node` | `(state) -> {"behaviors", "iocs", "messages"}`, plus `"error"` on structured output failure; tool `extract_iocs`; keeps only behaviors found verbatim in the report | REAL | P2 | `test_extractor.py`, `test_error_paths.py`, `test_routing.py`, `test_run.py` |
| `agents/mapper.py` | `mapper_node` | `(state, config: RunnableConfig) -> {"proposals", "messages"}`, plus `"error"` on structured output failure; read the demo flag with `force_bad_mapping_enabled(config)`; tool: a `retrieve_techniques` wrapper with `behavior_index` | REAL | P2 (taken over from P1) | `test_mapper.py`, `test_error_paths.py`, `test_routing.py`, `test_run.py` |
| `agents/validator.py` | `validator_node` | `(state) -> {"accepted_mappings", "rejections", "retry_count", "messages"}`, plus `error` on verification failure. Tools `validate_technique_id` and `check_evidence_quote`. | REAL | P3 | `test_validator.py`, `test_error_paths.py`, `test_routing.py`, `test_run.py` |
| `agents/advisor.py` | `advisor_node` | `(state) -> {"final_report", "status", "messages"}`, plus `"error"` on structured output failure; input is `accepted_mappings` only; tool: a `retrieve_mitigations` wrapper; status ERROR when `state.error` is set | REAL | P2 | `test_advisor.py`, `test_error_paths.py`, `test_routing.py`, `test_run.py` |
| `agents/followup.py` | `followup_node` | `(state) -> {"followup_answer", "follow_up_question": None, "status", "messages"}`; `status` is ERROR on failure (plus `"error"`), else recomputed from `final_report` | REAL | P2 | `test_followup.py`, `test_error_paths.py`, `test_routing.py`, `test_run.py` |
| `agents/no_results.py` | `no_results_node` | `(state) -> {"status", "messages"}`; status ERROR when `state.error` is set, else NO_BEHAVIORS | REAL (deterministic) | P1 | `test_error_paths.py`, `test_routing.py` |
| `agents/refusal.py` | `is_attack_request` | `(text: str \| None) -> bool` | REAL (deterministic) | P1 | `test_refusal.py` |
| `agents/refusal.py` | `refusal_node` | `(state) -> {"status", "error", "follow_up_question", "messages"}` | REAL | P1 | `test_refusal.py`, `test_routing.py` |
| `prompts/*.md` | agent prompts | one per agent, AGENTS.md 11.1 text, end with the untrusted-data rule | REAL (seed text) | each agent owner | none |
| `rag/stix_loader.py` | `load_bundle` | `(path=None) -> dict` | REAL | P2 | `test_stix_loader.py` |
| `rag/stix_loader.py` | `clean_stix_text` | `(s: str) -> str`, exactly AGENTS.md 9.4 step 2 | REAL | P2 | `test_stix_loader.py` |
| `rag/stix_loader.py` | `build_technique_records` | `(bundle) -> list[dict]`: `id, name, description, description_paragraphs, tactics, platforms, detection, detection_lines, is_subtechnique, parent_id, deprecated, revoked, revoked_by, stix_id`. Deprecated and revoked kept, flagged | REAL | P2 | `test_stix_loader.py` |
| `rag/stix_loader.py` | `build_mitigation_records` | `(bundle) -> list[dict]`: `mitigation_id, mitigation_name, technique_id, text, how_it_applies, mitigation_description` | REAL | P2 | `test_stix_loader.py` |
| `rag/stix_loader.py` | `iter_uses_relationships` | `(bundle) -> Iterator[dict]`: `text, technique_id, parent_id, source_name, source_type, technique_deprecated, source_deprecated`. No filtering, P4 applies 9.4 step 5 | REAL | P2 | `test_stix_loader.py` |
| `rag/build_index.py` | `build` | `() -> dict[str, int]`, run as `python -m attack_mapper.rag.build_index` | REAL | P2 | `test_retrievers.py` |
| `rag/retrievers.py` | `retrieve_techniques` (tool) | `(query: str, k: int = 8) -> list[dict] \| {"error"}`: `id, name, tactics, snippet, detection, score` | REAL | P2 | `test_retrievers.py` |
| `rag/retrievers.py` | `retrieve_mitigations` (tool) | `(technique_id: str, k: int = 3) -> list[dict] \| {"error"}`: `mitigation_id, name, how_it_applies, technique_id` | REAL | P2 | `test_retrievers.py` |
| `rag/retrievers.py` | `search_techniques`, `search_mitigations` | same arguments, plain functions (for baselines and eval, may raise) | REAL | P2 | `test_retrievers.py` |
| `tools/iocs.py` | `extract_iocs`, `extract_iocs_tool` | `(text: str) -> dict[str, list[str]] \| {"error"}`, keys `ipv4, ipv6, urls, domains, emails, md5, sha1, sha256, cves`, never raises; `extract_iocs_tool` is the LangChain tool named `extract_iocs` | REAL | P2 | `test_tools.py`, `test_extractor.py` |
| `tools/attack_index.py` | `lookup_technique_id`, `technique_ids` | `(technique_id: str) -> dict` for exact checks and STIX metadata. `() -> tuple[str, ...] \| dict` lists sorted IDs or an error. | REAL | P3 | `test_tools.py` |
| `tools/validate.py` | `validate_technique_id`, `validate_technique_id_tool` | `(technique_id: str) -> dict` with active status, rejection reason and bounded technique metadata | REAL | P3 | `test_tools.py` |
| `tools/quote.py` | `make_quote_checker` | `(report_text: str)` returns a `check_evidence_quote(quote: str) -> dict` tool with `found` and a bounded sentence suggestion on a miss | REAL | P3 | `test_tools.py` |
| `scripts/fetch_attack_data.py` | `fetch` | `(force: bool = False) -> Path` | REAL | P2 | `test_stix_loader.py` (data present) |
| `eval/recall_at_k.py` | `recall_at_k` | `(rows, ks=(1, 5, 10), *, search=None) -> dict`: rows `{"query", "gold_ids"}`; returns `n, ks, hit_at_k{strict, parent}, recall_at_k{strict, parent}, per_query, errors`; CLI `python -m eval.recall_at_k` | REAL | P2 | `test_recall_at_k.py` |
| `eval/llm_judge.py` | `main`, `judge_item`, `summarize` | CLI `python -m eval.llm_judge [--merged] [--cisa] [--judge-model] [--limit] [--max-calls] [--yes] [--probe]`; judges accepted eval mappings and CISA report entries for faithfulness, context precision over a fresh top 5 retrieval, and (CISA) answer relevance with a judge model other than the system under test; saves `eval/results/judge_<time>.json` | REAL | P2 | `test_llm_judge.py` |
| `eval/planted_errors.py` | `plant_errors`, `estimate_groq_calls`, `evaluate_cases` | `plant_errors(rows, *, seed=0, limit=None)` builds cases, `estimate_groq_calls(cases)` estimates provider calls, and `evaluate_cases(cases)` returns rates, counts, and outcome details. | REAL | P3 | `test_planted_errors.py` |
| `eval/build_dataset.py` | `build_rows`, `load_split` | `build_rows(bundle, *, seed=548, test_fraction=0.2, min_chars=60, max_chars=400) -> (rows, counts)`: active techniques and sources only, identical sentences merged into one multi-label row, fixed-seed dev/test split; CLI `python -m eval.build_dataset` writes `eval/data/labeled.jsonl` (format in `report_notes.md`, plus `split`, `row_id`, `source_names`) | REAL | P4 | `test_build_dataset.py` |
| `eval/metrics.py` | `prf`, `aggregate`, `hallucinated_ids` | `prf(predicted, gold, level="strict"\|"parent") -> dict`; `aggregate(rows, valid_ids=None) -> dict` with micro and macro P/R/F1 at both levels and the hallucinated-ID rate; `validator_metrics(system, per_row)`: hallucinated-ID rate before the Validator (first-pass proposals) and after (accepted mappings), and evidence validity (accepted quotes found in the row text, `tools/quote.py` normalization); B2 gives the before rate only, the rest `n/a` | REAL | P4 | `test_metrics.py` |
| `eval/baselines.py` | `b1_predict`, `b2_predict`, `b3_predict` | `(text) -> {"predicted", "error", ...}`, never raise for model errors: B1 retrieval top-1, B2 one LLM agent with `retrieve_techniques`, B3 full graph via `run_report` | REAL | P4 | `test_eval_runner.py` |
| `eval/run_eval.py` | `main` | CLI `python -m eval.run_eval [--rows 20] [--offset 0] [--systems recall b1 b2 b3] [--max-calls N] [--yes]`; recall@k and B1 first, then B2/B3 after a call estimate and confirmation; `--offset` takes rows from that position in the fixed file order (sharding); every row records its `position`; B3 rows also store the Mapper first-pass proposals and the accepted mappings (IDs and quotes, flagged `active` and `quote_found`); saves `eval/results/eval_<timestamp>.json` with the command, `offset` and `row_range` | REAL | P4 | `test_eval_runner.py` |
| `eval/run_cisa.py` | `main` | CLI `python -m eval.run_cisa [--names ...] [--max-calls N] [--yes]`: full graph on the `data/cisa/` excerpts via `run_report`, scored against the truth files; saves `eval/results/cisa_<timestamp>.json` | REAL | P4 | `test_run_cisa.py` |
| `eval/merge_results.py` | `merge`, `main` | CLI `python -m eval.merge_results SHARD.json ... [--out FILE]`: joins the per-row records of sharded `run_eval` files, drops duplicate positions, recomputes all metrics with `run_eval.score_rows`, reports gaps, duplicates and setting mismatches, and lists each source file with its command; saves `eval/results/merged_<timestamp>.json` | REAL | P4 | `test_merge_results.py` |
| `eval/per_technique.py` | `per_technique`, `main` | worst techniques by strict recall from a saved `eval_*.json`, saved to `eval/results/per_technique_<timestamp>.json` | REAL | P4 | `test_per_technique.py` |
| `eval/llm_budget.py` | `count_groq_calls`, `ledger_total` | context manager counting real Groq requests (cache hits are free) and pacing them under 7,000 tokens per minute, optional limit raising `BudgetExceeded`; ledger in `eval/runs/groq_calls.jsonl` | REAL | P4 | `test_eval_runner.py` |
| `eval/cisa.py` | `load_report`, `cisa_reports`, `demo_input` | demo inputs from `data/cisa/` and `data/demo/` with the `# ` metadata header stripped and the truth IDs loaded | REAL | P4 | `test_demo_data.py` |
| `demo/run_demo.py` | `main` | `python -m demo.run_demo [--scenario 1..6] [--report NAME] [--no-messages] [--pause]`; six scenarios through `run_report` | REAL | P4 | `test_demo.py` |

## Commands (Windows PowerShell, from the repo root)

```powershell
# one-time setup
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .                          # makes `python -m attack_mapper...` work from anywhere
git config core.hooksPath scripts/hooks   # strips Co-authored-by lines from commit messages
Copy-Item .env.example .env               # fill in LLM_MODEL and GROQ_API_KEY

# data (ATT&CK 20.1, about 55 MB, resumes if interrupted) and index (about 3 minutes on CPU)
python scripts/fetch_attack_data.py
python -m attack_mapper.rag.stix_loader   # prints counts
python -m attack_mapper.rag.build_index   # builds chroma_db/, prints counts

# tests (offline, no API key; data and index tests skip if data/attack or chroma_db is missing)
python -m pytest -q
python -m pytest -m llm                  # live Groq tests (needs GROQ_API_KEY, LLM_MODEL, chroma_db), cached in llm_cache/

# chat model smoke test (about 42 API calls, appends results to docs/report_notes.md)
python scripts/smoke_test_models.py

# CLI
python -m attack_mapper.cli --report data\cisa\<file>.txt --stream --print-messages
python -m attack_mapper.cli --report data\cisa\<file>.txt --follow-up "What mitigations apply to the phishing technique?"
python -m attack_mapper.cli --report data\cisa\<file>.txt --force-bad-mapping --stream
```
