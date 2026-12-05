# Architecture

One LangGraph `StateGraph` over a shared Pydantic state (`AgentState`). Each agent is a node that reads the fields it needs from the state and returns a partial update. Every message an agent produces (system prompt, task, tool call requests, tool results, final answer) is appended to `state.messages`, which serves as the audit log. A `MemorySaver` checkpointer keeps each thread's state between calls, so follow-up questions run on the same `thread_id`.

## Graph routing

```
START -> route_entry
           refusal    request for offensive help (deterministic check, no LLM) -> END
           followup   follow-up question on a thread that already has a final report -> END
           extractor  new report
extractor -> route_after_extractor
           mapper     at least one behavior found
           no_results no behaviors (or the Extractor failed) -> END
           question   app mode only: short input with no behaviors, answered as a security question -> END
mapper -> validator -> route_after_validator
           mapper     rejections and retry_count < max_retries (only rejected behaviors are re-mapped)
           advisor    all accepted, or retries exhausted -> END
```

`max_retries` defaults to 2. The `question` branch is used only when the Streamlit app runs the graph with `mode="auto"`; the CLI, demo and evaluation use `mode="report"`.

## Modules

Paths are relative to `src/attack_mapper/` unless they start with another top-level folder.

| Module | Responsibility | Key functions |
|---|---|---|
| `config.py` | Environment variables, constants and paths | `PROJECT_ROOT`, `ATTACK_STIX_PATH`, `CHROMA_DIR`, `EMBEDDING_MODEL`, `MAX_REPORT_CHARS` |
| `llm.py` | Provider factory (Groq chat model, local embeddings) and the LLM disk cache; the only module that imports a provider package | `get_llm`, `get_embeddings`, `enable_llm_cache`, `is_transient_error` |
| `state.py` | Pydantic state and the structured output schemas | `AgentState`, `ExtractionResult`, `MappingBatch`, `ValidationReport`, `FinalReport`, `FollowupAnswer` |
| `graph.py` | Graph builder, the three routing functions, checkpointer | `build_graph`, `route_entry`, `route_after_extractor`, `route_after_validator` |
| `run.py` | Single entry point for running the graph: input checks, streaming, error logging | `run_report`, `stream_report`, `prepare_report_text` |
| `cli.py` | Command line interface | `main` (`--report`, `--follow-up`, `--force-bad-mapping`, `--stream`, `--print-messages`) |
| `agents/common.py` | Tool loop, structured output with retry, backoff on rate limits | `run_tool_agent`, `structured_call`, `execute_tool_call`, `with_backoff` |
| `agents/extractor.py` | Splits the report into verbatim attacker behaviors and collects IOCs | `extractor_node` |
| `agents/mapper.py` | Maps each behavior to one retrieved ATT&CK technique; re-maps rejected behaviors on retry | `mapper_node`, `check_proposals` |
| `agents/validator.py` | Checks each mapping: ID exists and is active, quote is in the report, quote fits the technique | `validator_node` |
| `agents/advisor.py` | Retrieves mitigations and detection text for accepted mappings and writes the final report | `advisor_node`, `build_entries` |
| `agents/followup.py` | Answers follow-up questions from the final report, retrieval and conversation history | `followup_node` |
| `agents/question.py` | Answers a short defensive security question (app mode) | `question_node`, `answer_security_question` |
| `agents/refusal.py` | Entry safety check for requests for offensive help | `is_attack_request`, `refusal_node` |
| `agents/no_results.py` | Ends a run with no behaviors | `no_results_node` |
| `prompts/*.md` | One system prompt per agent, each ending with the untrusted-data rule | |
| `tools/iocs.py` | Regex IOC extractor (IPs, domains, URLs, emails, hashes, CVEs, defanged forms) | `extract_iocs` |
| `tools/attack_index.py` | Offline ATT&CK ID index, including deprecated and revoked entries | `lookup_technique_id`, `technique_ids` |
| `tools/validate.py` | Technique ID validation tool | `validate_technique_id` |
| `tools/quote.py` | Verbatim evidence quote checker bound to the report text | `make_quote_checker` |
| `rag/stix_loader.py` | Parses the ATT&CK STIX bundle into technique, mitigation and procedure records | `load_bundle`, `clean_stix_text`, `build_technique_records`, `build_mitigation_records` |
| `rag/build_index.py` | Builds the Chroma collections `attack_techniques` and `attack_mitigations` | `build` |
| `rag/retrievers.py` | Vector RAG tools over the index | `retrieve_techniques`, `retrieve_mitigations`, `search_techniques` |
| `utils/messages.py` | Prints the message log by type | `print_messages`, `format_message` |
| `app/` | Streamlit chat interface over the same graph | `streamlit_app.py`, `assistant.py`, `components.py`, `store.py` |
| `demo/run_demo.py` | Six demo scenarios in the terminal | `main` |
| `eval/` | Dataset builder, baselines (B1, B2, B3), metrics, evaluation runners, LLM judge | `build_dataset`, `run_eval`, `run_cisa`, `recall_at_k`, `planted_errors`, `llm_judge`, `merge_results`, `per_technique` |
| `scripts/` | ATT&CK download and chat model smoke test | `fetch_attack_data.py`, `smoke_test_models.py` |

## Agent toolsets

| Agent | Tools | Structured output |
|---|---|---|
| Extractor | `extract_iocs` | `ExtractionResult` |
| Mapper | `retrieve_techniques` | `MappingBatch` |
| Validator | `validate_technique_id`, `check_evidence_quote` | `ValidationReport` |
| Advisor | `retrieve_mitigations` (detection text from a `retrieve_techniques` lookup) | `FinalReport` |
| Follow-up | `retrieve_techniques`, `retrieve_mitigations` | `FollowupAnswer` |
