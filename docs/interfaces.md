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
| `llm.py` | `get_embeddings` | `get_embeddings() -> Embeddings` | REAL (bge-small, CPU, cached) | P1 | `test_retrievers.py` |
| `llm.py` | `get_embedding_token_counter` | `() -> tuple[Callable[[str], int], int]` | REAL | P1 | `test_retrievers.py` (via index) |
| `state.py` | models | AGENTS.md 8.1, frozen | REAL | P1 | `test_state.py` |
| `graph.py` | `build_graph` | `build_graph(checkpointer=None)` | REAL (MemorySaver with registered state types) | P1 | `test_routing.py` |
| `graph.py` | `route_entry` | `(state) -> "refusal" \| "followup" \| "extractor"` | REAL | P1 | `test_routing.py` |
| `graph.py` | `route_after_extractor` | `(state) -> "mapper" \| "no_results"` | REAL | P1 | `test_routing.py` |
| `graph.py` | `route_after_validator` | `(state) -> "mapper" \| "advisor"` | REAL | P1 | `test_routing.py` |
| `run.py` | `run_report` | `run_report(text: str, thread_id: str, force_bad_mapping: bool = False, follow_up: str \| None = None, stream: bool = False) -> AgentState` | REAL | P1 | `test_run.py` |
| `run.py` | `prepare_report_text` | `(text: str) -> str`, raises `InputError` | REAL | P1 | `test_run.py` |
| `cli.py` | `main` | `--report FILE --thread-id --follow-up --force-bad-mapping --stream --print-messages` | REAL | P1 | `test_run.py` (same code path) |
| `utils/messages.py` | `print_messages` | `print_messages(messages: list[BaseMessage]) -> None` | REAL | P1 | `test_messages.py` |
| `agents/common.py` | `run_tool_agent` | `(llm, tools, system_prompt, user_prompt, max_steps=5, agent_name=None) -> list[BaseMessage]` | REAL | P1 | `test_common.py`, `test_common_llm.py` |
| `agents/common.py` | `execute_tool_call` | `(call: dict, tools_by_name) -> ToolMessage`, never raises (errors become `{"error"}`, `status="error"`) | REAL | P1 | `test_common.py` |
| `agents/common.py` | `build_transcript` | `(messages, max_result_chars=6000) -> str`, input for the structured step | REAL | P1 | `test_common.py` |
| `agents/common.py` | `structured_call` | `(llm, schema, system_prompt, user_prompt, method=None, agent_name=None, log=None) -> BaseModel`; strict `json_schema`, one retry with the error appended, then raises `StructuredOutputError` (nodes set `state.error`) | REAL | P1 | `test_common.py`, `test_common_llm.py` |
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
| `eval/planted_errors.py` | `plant_errors`, `estimate_groq_calls`, `evaluate_cases` | `plant_errors(rows, *, seed=0, limit=None)` builds cases, `estimate_groq_calls(cases)` estimates provider calls, and `evaluate_cases(cases)` returns rates, counts, and outcome details. | REAL | P3 | `test_planted_errors.py` |
| `eval/` | `build_dataset.py`, `metrics.py`, `run_eval.py`, `baselines.py` | AGENTS.md 10; `build_dataset.py` writes `eval/data/labeled.jsonl` in the format in `report_notes.md` | TODO | P4 | add `test_metrics.py` |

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
