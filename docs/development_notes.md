# Development notes

Engineering notes and decisions behind the system. The final report is submitted separately. Every number here has the command that produced it.

## ATT&CK data (2026-11-29)

Source: MITRE ATT&CK Enterprise STIX 2.1, version **20.1** (index.json modified 2026-11-05), file `enterprise-attack/enterprise-attack-20.1.json` from github.com/mitre-attack/attack-stix-data.

Command: `python -m attack_mapper.rag.stix_loader`

| Count | Value |
|---|---|
| attack-pattern objects (all) | 867 |
| Active techniques (parents) | 227 |
| Active sub-techniques | 479 |
| Deprecated or revoked techniques (kept in the offline ID index, flagged) | 161 (149 revoked, 12 deprecated) |
| Active techniques with detection text | 706 of 706 |
| Active mitigations (M####) | 44 |
| `mitigates` pairs (both sides active) | 1477 |
| `uses` relationships targeting a technique (procedure examples) | 17636 |

### Notes on the ATT&CK 20.1 data model

- `x_mitre_detection` is gone from attack-pattern objects (0 of 867). Since ATT&CK v18, detection guidance lives in `x-mitre-detection-strategy` objects (708) linked to techniques by `detects` relationships (706, exactly one per active technique). Each strategy lists `x_mitre_analytic_refs` pointing to `x-mitre-analytic` objects (1773) with per-platform descriptions. Our `detection` field is built from those analytic descriptions, formatted `[Platform] text`.
- 224 of 268 `course-of-action` objects are deprecated legacy mitigations with `T####` ids. Only 44 active `M####` mitigations remain. Deprecated ones are skipped.
- No `mitigates` or `uses` relationship touches a revoked or deprecated object in 20.1, and no relationship has a dangling reference.
- Other properties hold as expected: ids in `external_references` (`source_name == "mitre-attack"`), `x_mitre_is_subtechnique` agrees with the dot in the id for all 867, tactics in `kill_chain_phases` (all `kill_chain_name == "mitre-attack"`), technique ids unique.
- Cleaning: after `clean_stix_text`, no `Citation:`, `](http`, `<code>` or `<br>` remain in any corpus. Backticks (inline code, about 1100 in technique descriptions) and a few `**bold**` markers are left as is, because `clean_stix_text` does not strip them.

## Vector index (2026-11-29)

Embedding model: `BAAI/bge-small-en-v1.5` (384 dimensions, max 512 tokens per its `sentence_bert_config.json`), local, CPU, normalized vectors. Chroma persistent at `chroma_db/`, cosine space.

Command: `python -m attack_mapper.rag.build_index` (run twice, identical counts both times, so it is idempotent; about 3 minutes on CPU)

| Count | Value |
|---|---|
| Techniques indexed (active only) | 706 |
| Technique chunks | 859 |
| Techniques split into more than one chunk (over 512 tokens) | 149 |
| Mitigation documents (one per mitigates pair) | 1477 |
| Mitigation documents over the token limit | 0 |

Chunking: every chunk starts with `{id} {name} | Tactics: ... | Platforms: ...`, then description paragraphs and detection lines packed under 512 tokens (counted with the model's own tokenizer).
Leakage rule: no `uses` sentence is indexed; `tests/test_retrievers.py` checks that 3 random procedure sentences (seed 42) have no verbatim copy and no near-exact match (cosine below 0.95) in the index.

### Retrieval decisions on hand-picked queries (not the eval set)

Rank of the expected technique in `search_techniques` results:

| Query | Expected | Plain query | With bge query instruction |
|---|---|---|---|
| Word document with malicious macro | T1566.001 | not in top 10 | not in top 10 |
| The malware copied itself into the Startup folder so it would run at every login. | T1547.001 | 4 | 1 |
| The actor dumped credentials from LSASS process memory. | T1003.001 | 2 | 1 |
| They created a scheduled task to execute the payload every day. | T1053.005 | 2 | 2 |
| The attackers encrypted files on the victim's systems and demanded a ransom. | T1486 | 1 | 1 |
| The actor used PowerShell to download and run a script. | T1059.001 | 1 | 1 |
| Data was exfiltrated to a cloud storage account. | T1567.002 | 1 | 1 |

Decision: use the bge query instruction `Represent this sentence for searching relevant passages: ` on queries only.

Chunk size experiment (same queries, with instruction): 512 tokens (859 chunks) vs 256 (1667 chunks) vs 128 (3850 chunks). All other queries stayed at rank 1 or 2; the macro query ranked not found / 17 / not found, and the example sentence "The actor emailed staff a Word file containing a malicious macro." ranked 14 / 10 / 29. Decision: keep 512, smaller chunks do not help.

Known limitation: "Word document with malicious macro" does not return T1566.001 in the top 5. The query has no email or phishing words, and the top results are Office Template Macros (T1137.001) and Malicious File (T1204.002), which are defensible. "Spearphishing email with a malicious Word document attachment" returns T1566.001 at rank 1. The test is kept as xfail so the limitation stays visible. It matters for the Mapper: it should search with the full behavior sentence and may need a second, reworded query.

## Chat model smoke test (2026-11-30)

Command: `python scripts/smoke_test_models.py` (temperature 0, LLM cache off, 10 trials per step, pace 3.0 s between calls)

(a) = bind_tools call must request retrieve_techniques with a query sharing a content word with the behavior. (b) = with_structured_output(MappingBatch) must parse; two behaviors per trial, top 5 local retrieval candidates each. Methods tried in order json_schema strict, json_schema, function_calling, stopping at the first 10/10.

Reasoning probe:
- openai/gpt-oss-20b: reasoning_format accepted, no reasoning text in the response
- openai/gpt-oss-120b: reasoning_format accepted, no reasoning text in the response

| Model | Effort | Step | Method | Pass | Mean latency (s) | Mean tokens | Total tokens | Notes |
|---|---|---|---|---|---|---|---|---|
| openai/gpt-oss-20b | low | (a) bind_tools | - | 10/10 | 0.37 | 359 | 3592 | - |
| openai/gpt-oss-20b | low | (b) structured | json_schema strict | 10/10 | 0.60 | 1165 | 11652 | IDs within candidates 10/10 |
| openai/gpt-oss-120b | low | (a) bind_tools | - | 10/10 | 0.42 | 367 | 3674 | - |
| openai/gpt-oss-120b | low | (b) structured | json_schema strict | 10/10 | 0.84 | 1211 | 12112 | IDs within candidates 10/10 |

| Model | Effort | (a)+(b) best | Best method | Reasoning hidden via | Verdict (>= 19/20) |
|---|---|---|---|---|---|
| openai/gpt-oss-20b | low | 20/20 | json_schema strict | reasoning_format | PASS |
| openai/gpt-oss-120b | low | 20/20 | json_schema strict | reasoning_format | PASS |

Total API calls made: 42

Winner (cheapest model at >= 19/20): ('openai/gpt-oss-20b', 'low', 'json_schema strict', 'reasoning_format')

## Labeled eval data format (input for eval/recall_at_k.py and eval/build_dataset.py)

File: `eval/data/labeled.jsonl`, UTF-8, one JSON object per line, blank lines ignored.

```json
{"query": "<one procedure example sentence>", "gold_ids": ["T1566.001"]}
```

- `query`: non-empty string. Queries come from ATT&CK procedure example (`uses`) sentences, taken from `rag.stix_loader.iter_uses_relationships(bundle)` (the `text` field).
- `gold_ids`: non-empty list of technique IDs (`T####` or `T####.###`), normally that relationship's `technique_id`. Upper or lower case is accepted; duplicates are removed.
- Extra keys (for example `source_name`, `technique_deprecated`) are allowed and ignored.
- Leakage rule: these `uses` sentences are the eval queries and must never appear in the Chroma index. `build_index.py` indexes only technique descriptions, detection text and mitigations, and `tests/test_retrievers.py::test_leakage_procedure_examples_not_indexed` checks it.

Command: `python -m eval.recall_at_k [--data eval/data/labeled.jsonl] [--ks 1 5 10]`. It prints the table and saves `eval/results/recall_at_k_<timestamp>.json` with the command, date, ATT&CK version and embedding model. With no data file it says so and exits 0.

### Planted-error evaluation

`python -m eval.planted_errors --data eval/data/labeled.jsonl --limit 5 --seed 0` reads the labeled JSONL rows described above. The first gold ID supplies the clean mapping and every listed gold ID is excluded from semantic negatives. The default evidence and report text are the query sentence. A row can also specify `report_text`, `evidence_quote`, and a manually labeled `semantic_mismatch_id`. Without an explicit negative label, an active technique from a different parent family with disjoint tactics is used as a heuristic negative. For a reportable semantic accuracy measurement, review or supply the negative labels against the source sentences. The result identifies the label source for each semantic case.

Other evaluation code can call `plant_errors(rows, seed=0, limit=None)`, `estimate_groq_calls(cases)`, and `evaluate_cases(cases)` from `eval.planted_errors`. The caller should ask for quota approval before calling `evaluate_cases`. Each input row yields a clean control plus one case for each of the four rejection reasons. The estimate allows three tool-loop calls and two structured attempts for each clean or semantic case, before cache hits and provider backoff. The three deterministic corruptions require no model call.

A catch requires the expected rejection reason. The false rejection rate counts rejected clean controls over evaluated clean controls. Execution failures are tracked separately and excluded from denominators. A null rate indicates that no cases of that type were evaluated. On a long Groq rate limit the CLI saves the cases completed so far. Results in `eval/results/` include the command, argument vector, seed, counts, and observed reasons.

## Decisions Log

| Date | Decision | Evidence |
|---|---|---|
| 2026-11-30 | Chat model `openai/gpt-oss-20b` on Groq (`LLM_MODEL`), reasoning effort `low`, reasoning hidden with `reasoning_format="hidden"`, structured output `with_structured_output(method="json_schema", strict=True)`. 20b is the cheaper model and scored 20/20 at the lowest effort; 120b also scored 20/20 but was slower (0.84 s vs 0.60 s per structured call) and costs more. | Chat model smoke test (2026-11-30) above, 42 API calls |
| 2026-12-01 | Extractor keeps only behaviors whose sentence appears verbatim in the report (whitespace-insensitive), drops duplicates and renumbers from 0. Dropped sentences are listed in the Extractor's last message, so the Validator's quote check always has real text to match. | `tests/test_extractor.py` |
| 2026-12-01 | IOCs in state come from `extract_iocs` run on the full report text. The model still calls the tool in its loop (shown in the audit log), but the stored IOCs do not depend on it copying up to 20k characters into the tool call correctly. | `tests/test_extractor.py::test_iocs_come_from_full_text_even_if_tool_args_are_truncated` |
| 2026-12-01 | `extract_iocs` is regex based: IPv4 with octet check, IPv6 checked with `ipaddress`, URLs, domains, emails, MD5/SHA1/SHA256 by exact length, CVE ids. Defanged forms (`hxxp`, `[.]`, `[@]`) are refanged first. Names ending in a file extension (`invoice.docx`, `cmd.exe`) are not counted as domains. Known limit: a missing space after a period (`attack.The`) can still look like a domain. | `tests/test_tools.py` |
| 2026-12-01 | An empty report returns no behaviors without calling the LLM, so it routes to `no_results`. A `StructuredOutputError` sets `state.error` and returns no behaviors instead of crashing the run. | `tests/test_extractor.py` |
| 2026-12-01 | Mapper uses its own `retrieve_techniques` wrapper that adds a `behavior_index` argument and calls the shared RAG tool unchanged. It records which IDs were retrieved for which behavior, and any proposed ID not retrieved for that behavior is dropped and listed in the Mapper's last message. Technique names are taken from the retrieval result, not the model. The wrapper returns 5 candidates by default without the `detection` field: with 8 candidates and detection text, one Mapper call on two behaviors requested about 3,800 tokens and hit the Groq free tier limit of 8,000 tokens per minute. | `tests/test_mapper.py`, live run 2026-12-01 (429 rate limit) |
| 2026-12-01 | Mapper searches with the full behavior sentence first and may make one reworded second search, because short queries retrieve badly (see the macro example above). Behaviors whose first search was not their full sentence are flagged in the Mapper's last message. | `prompts/mapper.md`, `tests/test_mapper.py` |
| 2026-12-01 | On retry the Mapper re-maps only rejected behaviors that have no accepted mapping, with each rejection reason and detail in the prompt. An ID rejected as `unknown_id`, `deprecated_id` or `semantic_mismatch` cannot be proposed again for that behavior; a `quote_not_found` retry may keep the ID with a fixed quote. | `tests/test_mapper.py::test_retry_maps_only_rejected_behaviors_with_reasons` |
| 2026-12-01 | Mapper keeps one technique per behavior (highest confidence). This caps recall when one sentence shows two techniques, because the second one is dropped. | `tests/test_mapper.py::test_one_technique_per_behavior_keeps_highest_confidence` |
| 2026-12-01 | `force_bad_mapping` (demo only, off by default) replaces the first proposal with the non-existent ID `T9999` on the first pass only, after the retrieval checks so it is not dropped. The Validator then rejects it as `unknown_id` and the retry maps that behavior normally. | `tests/test_mapper.py::test_force_bad_mapping_plants_id_on_first_pass_and_it_survives_the_checks` |
| 2026-12-01 | Advisor works from `state.accepted_mappings` only. The model writes only the mitigation wording, detection hints and summary; technique IDs, names, quotes, confidence, IOCs and unmapped behaviors are copied from state, so the report cannot add or alter a technique the Validator did not accept. Entries for other IDs are dropped and flagged. | `tests/test_advisor.py::test_unretrieved_mitigations_and_unaccepted_entries_are_dropped` |
| 2026-12-01 | Advisor uses its own `retrieve_mitigations` wrapper that accepts only accepted technique IDs and records which mitigation IDs came back for each. A mitigation whose `M####` was not retrieved for that technique is dropped and flagged; kept ones are rewritten as `M#### <retrieved name>: <model text>`. | `tests/test_advisor.py` |
| 2026-12-01 | Tactics and detection text come from a direct `retrieve_techniques` lookup per accepted ID, keeping only the result with the exact same ID; `detection_hint` is set to null when no detection text was found. This costs no LLM tool call. | `tests/test_advisor.py::test_detection_hint_is_none_when_no_detection_was_retrieved` |
| 2026-12-01 | Advisor token budget: `how_it_applies` is cut to 200 characters and detection text to 250, about 2,000 to 2,500 tokens in total for 5 accepted mappings. A report with 15 or more accepted mappings can still reach the Groq free tier limit of 8,000 tokens per minute. | `tests/test_advisor.py::test_normal_report_with_fake_llm` |
| 2026-12-01 | Status: `COMPLETE` when every behavior has an accepted mapping, else `COMPLETE_WITH_UNMAPPED`; `ERROR` when `state.error` was already set by an earlier agent or the Advisor's own structured output fails (then `final_report` is null). No accepted mappings returns a valid empty report without calling the LLM. | `tests/test_advisor.py` |
| 2026-12-01 | Follow-up (guideline F2, conversation history): a follow-up is a later `run_report(..., follow_up=...)` call on the same `thread_id`, so `final_report` and all earlier messages come back from the MemorySaver checkpoint. Each follow-up logs its question and answer as two messages marked `additional_kwargs={"followup_turn": ...}`, which makes the conversation recoverable from the shared audit log. | `tests/test_followup.py::test_second_follow_up_on_the_same_thread_sees_the_first` |
| 2026-12-01 | Follow-up history: the prompt gets only the marked turns after the latest Advisor message (so questions about an older report on the same thread do not leak in), trimmed to the last 6 messages (3 question and answer pairs). Trimming applies to the prompt only; nothing is removed from `state.messages`. | `tests/test_followup.py::test_history_trimmed_to_last_6_messages_in_prompt_while_state_keeps_all` |
| 2026-12-01 | Follow-up IDs: allowed technique and mitigation IDs are those in `final_report` plus those returned by its own `retrieve_techniques` and `retrieve_mitigations` wrappers in the same call (snippets and `how_it_applies` cut to 200 characters). Unallowed IDs are dropped from `cited_technique_ids` and replaced with `[unverified ID removed]` in the answer text, and flagged. A parent ID such as T1566 counts as unverified when only T1566.001 is in the report. | `tests/test_followup.py::test_ids_not_in_report_or_retrieval_are_dropped` |
| 2026-12-01 | Follow-up without a `final_report` on the thread answers that there is no earlier report, without calling the LLM (a fallback: `route_entry` and `run_report` already prevent this case). The refusal check stays at graph entry; the prompt still forbids attack instructions and treats both the report and the question as untrusted. | `tests/test_followup.py::test_no_earlier_report_never_calls_the_llm` |
| 2026-12-01 | Fixed: `no_results` returns `status=ERROR` and names the error when `state.error` is set, so an Extractor failure no longer ends as `NO_BEHAVIORS`. Every node error path (Extractor, Mapper first pass and retry, Advisor, Follow-up) now ends the run with `status=ERROR` and no exception, without changes to `graph.py` or `state.py`. | `tests/test_error_paths.py` |
| 2026-12-01 | Follow-up status: a failed follow-up returns `status=ERROR`; a successful one returns `COMPLETE` or `COMPLETE_WITH_UNMAPPED` recomputed from `final_report`. `run_report` resets `error` but not `status` for each follow-up, so without this an earlier failed follow-up would leave the thread at ERROR. | `tests/test_error_paths.py::test_followup_error_then_success_on_the_same_thread` |
| 2026-12-01 | `with_backoff` now retries rate limits and transient errors up to `LLM_BACKOFF_ATTEMPTS` (default 6, was 3) and waits up to `LLM_BACKOFF_MAX_WAIT` (default 60 s, was 30), because a cold full run plus follow-ups uses about 7,000 to 8,000 of Groq's 8,000 free tier tokens per minute and 3 attempts gave up. It waits for Groq's `retry-after-ms` or `retry-after` header when present, else exponentially. A Retry-After longer than the max wait is not retried: it raises `RateLimitWaitTooLong` at once, saying the rate limit needs about N seconds (likely the daily limit). Worst case one LLM call now waits about 5 minutes before giving up. | `tests/test_common.py` (Retry-After, cap and attempt tests) |
| 2026-12-01 | Retrieval metrics in `eval/recall_at_k.py`, per cutoff k (default 1, 5, 10), one `search_techniques` call per row with k = max(ks). **hit@k**: 1 if any gold ID is in the top k, averaged over rows. **recall@k**: the fraction of a row's gold IDs found in the top k, averaged over rows. **Strict** compares IDs exactly; **parent-level** also accepts the parent of a gold sub-technique (gold T1566.001 matches T1566), but not a sibling (T1566.002) and not a sub-technique for a parent gold. A search error counts as a miss and is listed. | `tests/test_recall_at_k.py` |
| 2026-12-03 | Build the exact-ID index from the shared STIX loader and keep historical records. | `tests/test_tools.py::test_attack_index_keeps_historical_techniques` |
| 2026-12-03 | Normalize ID case while requiring an exact parent or sub-technique identifier. | `tests/test_tools.py::test_attack_index_reads_active_subtechnique_and_parent` |
| 2026-12-03 | Cache the catalog per process and return a fresh tactics list so caller edits cannot mutate it. | `tests/test_tools.py::test_attack_index_parses_once_and_returns_independent_records` |
| 2026-12-03 | Report a missing or unreadable STIX bundle separately from an unknown technique. | `tests/test_tools.py::test_attack_index_reports_missing_data_separately_from_unknown_id`, `test_attack_index_handles_a_corrupt_bundle` |
| 2026-12-03 | Use the graph's `deprecated_id` reason for revoked and deprecated entries, with the recorded replacement when available. | `tests/test_tools.py::test_validate_technique_id_status` |
| 2026-12-03 | Fold whitespace and preserve case when comparing quotes against the original report. | `tests/test_tools.py::test_quote_checker_compares_whitespace_but_preserves_case` |
| 2026-12-03 | Return the closest sentence on a miss and cap its returned length. The ID tool includes the description and omits detection text. | `tests/test_tools.py::test_quote_checker_handles_invalid_report_and_caps_suggestion`, `test_validate_technique_id_status` |
| 2026-12-03 | Handle bad arguments at the tool boundary with an error response. | `tests/test_tools.py::test_validation_tool_handles_malformed_arguments`, `test_quote_checker_returns_error_for_invalid_quotes` |
| 2026-12-03 | Decide ID and quote rejections before any model call, then omit the model call when no candidates remain. | `tests/test_validator.py::test_deterministic_rejections_override_model_indices`, `test_empty_and_deterministic_only_passes_skip_model` |
| 2026-12-03 | Bind semantic rejections to the proposed behavior index and exact technique ID. An omitted semantic verdict stops acceptance. | `tests/test_validator.py::test_model_only_controls_exact_semantic_verdicts`, `test_missing_semantic_verdict_fails_closed` |
| 2026-12-03 | Retain earlier accepted mappings and replace current rejections. The existing router retries after rejecting the planted ID. | `tests/test_validator.py::test_cli_rejects_planted_id_then_recovers_while_keeping_earlier_acceptance` |
| 2026-12-03 | Return a validation error after two failed structured attempts and preserve accepted mappings from previous passes. | `tests/test_validator.py::test_structured_output_failure_preserves_prior_acceptances`, `tests/test_error_paths.py::test_validator_structured_failure_ends_with_error_and_no_acceptances` |
| 2026-12-03 | Generate a clean control and one corruption per rejection reason for each selected row using a seeded random generator. | `tests/test_planted_errors.py::test_seeded_cases_have_one_intended_error_and_limit_is_by_row` |
| 2026-12-03 | Allow explicit wrong-technique labels and identify tactic-disjoint heuristic negatives in each result. | `tests/test_planted_errors.py::test_optional_multi_sentence_report_and_curated_negative_are_supported` |
| 2026-12-03 | Call the actual Validator and score an exact reason match. Record errors separately and retain completed cases on a long rate limit. | `tests/test_planted_errors.py::test_actual_validator_measures_all_four_reasons_and_clean_controls`, `test_long_rate_limit_returns_completed_cases` |
| 2026-12-03 | Expose `plant_errors`, `estimate_groq_calls`, and `evaluate_cases` for the evaluation runner. The standalone CLI prompts before using quota and records replay arguments. | `tests/test_planted_errors.py::test_cli_prints_estimate_and_needs_explicit_consent`, `test_cli_writes_reproducible_results_after_consent` |
| 2026-12-03 | Describe node return keys separately from router decisions so the graph and state contracts can be checked against the code. | `src/attack_mapper/graph.py`, `tests/test_routing.py`, `tests/test_error_paths.py` |
| 2026-12-03 | Distinguish tools used for model calls from direct checks in the tool descriptions, including the Extractor's whole-report IOC inventory. | `tests/test_extractor.py::test_iocs_come_from_full_text_even_if_tool_args_are_truncated`, `tests/test_validator.py::test_valid_mapping_is_accepted_with_a_tool_audit_log` |
| 2026-12-03 | Describe structured output and its single validation retry independently of provider backoff. | `src/attack_mapper/agents/common.py`, `tests/test_common.py` |
| 2026-12-03 | Document the Validator prompt with both the deterministic gates and the untrusted-data safeguard. | `src/attack_mapper/prompts/validator.md`, `tests/test_validator.py` |
| 2026-12-04 | CISA demo excerpts: five Technical Details excerpts from public advisories AA23-136A, AA24-109A, AA23-061A, AA23-320A, AA24-131A. The inline `[T####]` markers are removed from the input text and become the truth labels in `<name>.truth.json`, so the system cannot read the answer from the report. | `data/cisa/SOURCES.md`, `tests/test_demo_data.py` |
| 2026-12-04 | Truth IDs are expressed in ATT&CK Enterprise 20.1. ID replacement: blacksuit (AA23-061A) lists `T1562.001 -> T1685` (T1562.001 Disable or Modify Tools is revoked in 20.1, replaced by T1685 with the same name). Exclusion: scattered_spider (AA23-320A) lists T1660 (Phishing in ATT&CK for Mobile), which is not an Enterprise technique, so it is not a truth label. Both are recorded in the truth files (`replacements`, `remapped`, `excluded_ids`). | `data/cisa/blacksuit.truth.json`, `data/cisa/scattered_spider.truth.json`, `tests/test_demo_data.py::test_truth_ids_exist_in_attack_catalog` |
| 2026-12-04 | Labeled dataset: 13,968 procedure-example rows (2,794 test, 11,174 dev, seed 548, test fraction 0.2), active techniques and sources only, 60 to 400 characters, identical sentences merged into multi-label rows. | `eval/results/dataset_20261204-013556.json`, `tests/test_build_dataset.py` |
| 2026-12-04 | Validator: a proposal that passed the deterministic checks but got no semantic verdict from the model is rejected on its own, as `semantic_mismatch` with detail "no semantic verdict returned". Earlier accepted mappings and the other verdicts of the pass stand, and the retry loop runs as for any rejection. Before, it set `state.error` and dropped the whole pass: a live black_basta run ended with `error` and 0 techniques because the model skipped one behavior. Consequence: the Mapper does not propose the same ID for that behavior again, as with any `semantic_mismatch`. Replaces "An omitted semantic verdict stops acceptance" (2026-12-03). | `tests/test_validator.py::test_missing_semantic_verdict_fails_closed`, `test_partial_verdicts_keep_earlier_and_other_decisions` |
| 2026-12-04 | Groq requests are counted by wrapping the SDK's `create` method in eval and demo code (cache hits are free and not counted) and paced to stay under 7,000 tokens per minute. Without pacing, a demo run made 112 requests of which 60 were 429 rate-limit retries. | `eval/llm_budget.py`, `eval/runs/groq_calls.jsonl` (local ledger) |
| 2026-12-05 | `structured_call`: when Groq rejects the structured step with a 400 because the model called a tool ("Tool choice is none, but model called a tool", `tool_use_failed`), the retry prompt now says that no tools are available, that all tool results are already in the transcript, and to reply only with the JSON object for the schema, and one extra attempt (3 in all) is allowed while that keeps happening. Before, the generic "failed validation" retry made the model repeat the tool call: in `run_cisa` on 2026-12-05 the Validator failed twice this way and black_basta ended as `error`. Other failures still stop after 2 attempts. | `tests/test_common.py` (tool-call rejection tests) |
| 2026-12-05 | LLM-as-judge evaluation (`eval/llm_judge.py`) uses a different model from the system under test: `llama-3.3-70b-versatile` on Groq by default (`JUDGE_MODEL` or `--judge-model`), falling back to `openai/gpt-oss-120b` if it is unavailable, and recording which judge ran. The system under test is `openai/gpt-oss-20b`; grading with the same model invites self-agreement. Llama uses function-calling structured output; the gpt-oss fallback uses strict JSON schema. The reported run (`judge_20261205-032009.json`) used `qwen/qwen3.8-27b` (a Groq preview model), chosen with `--judge-model`, with function-calling structured output; `llama-3.3-70b-versatile` stays the code default. | `tests/test_llm_judge.py`, `eval/results/judge_20261205-032009.json` |
| 2026-12-05 | Judge questions per item (14 accepted eval mappings, 10 CISA report entries), each a yes or no with a one-sentence reason. **Faithfulness**: is the mapping supported by the source text (the eval row, or the CISA paragraph containing the quote) and the technique definition, with no outside knowledge. **Context precision**: retrieval is re-run with `search_techniques(query, k=5)` and the judge lists which of the 5 candidate IDs are relevant (precision = relevant / 5; IDs outside the 5 are dropped and recorded); the no-LLM check "accepted ID in top 5" is reported too. **Answer relevance** (CISA only): do the mitigations and detection hint address the technique. Limits: one judge model with its own biases; yes or no is coarse; faithfulness sees only the given text; context precision judges a fresh top 5, not the Mapper's exact tool results; answer relevance checks topical fit, not whether a mitigation is correct or complete. | `tests/test_llm_judge.py` |

## Open issues

- Advisor's detection and tactics lookup uses a semantic search on `"<id> <name>"` filtered by exact ID. It could use the offline ID index in `tools/attack_index.py` instead, so a technique that does not rank in the top 10 still gets its detection text.
