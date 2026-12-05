# Report notes

Running notes for the final report: decisions, numbers, failures. Every number here has the command that produced it.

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

### Differences between the real 20.1 data and AGENTS.md section 9.2

- `x_mitre_detection` is gone from attack-pattern objects (0 of 867). Since ATT&CK v18, detection guidance lives in `x-mitre-detection-strategy` objects (708) linked to techniques by `detects` relationships (706, exactly one per active technique). Each strategy lists `x_mitre_analytic_refs` pointing to `x-mitre-analytic` objects (1773) with per-platform descriptions. Our `detection` field is built from those analytic descriptions, formatted `[Platform] text`.
- 224 of 268 `course-of-action` objects are deprecated legacy mitigations with `T####` ids. Only 44 active `M####` mitigations remain. Deprecated ones are skipped.
- No `mitigates` or `uses` relationship touches a revoked or deprecated object in 20.1, and no relationship has a dangling reference.
- Everything else in 9.2 holds: ids in `external_references` (`source_name == "mitre-attack"`), `x_mitre_is_subtechnique` agrees with the dot in the id for all 867, tactics in `kill_chain_phases` (all `kill_chain_name == "mitre-attack"`), technique ids unique.
- Cleaning: after `clean_stix_text`, no `Citation:`, `](http`, `<code>` or `<br>` remain in any corpus. Backticks (inline code, about 1100 in technique descriptions) and a few `**bold**` markers are left as is, because the 9.4 step 2 function does not strip them.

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

Chunk size experiment (same queries, with instruction): 512 tokens (859 chunks) vs 256 (1667 chunks) vs 128 (3850 chunks). All other queries stayed at rank 1 or 2; the macro query ranked not found / 17 / not found, and the AGENTS.md example sentence "The actor emailed staff a Word file containing a malicious macro." ranked 14 / 10 / 29. Decision: keep 512, smaller chunks do not help.

Known limitation: "Word document with malicious macro" (the AGENTS.md 9.4 step 8 example) does not return T1566.001 in the top 5. The query has no email or phishing words, and the top results are Office Template Macros (T1137.001) and Malicious File (T1204.002), which are defensible. "Spearphishing email with a malicious Word document attachment" returns T1566.001 at rank 1. The test is kept as xfail so the limitation stays visible. It matters for the Mapper: it should search with the full behavior sentence and may need a second, reworded query.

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

## Labeled eval data format (input for eval/recall_at_k.py and P4's build_dataset.py)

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

Person 4 can call `plant_errors(rows, seed=0, limit=None)`, `estimate_groq_calls(cases)`, and `evaluate_cases(cases)` from `eval.planted_errors`. The caller should ask for quota approval before calling `evaluate_cases`. Each input row yields a clean control plus one case for each of the four rejection reasons. The estimate allows three tool-loop calls and two structured attempts for each clean or semantic case, before cache hits and provider backoff. The three deterministic corruptions require no model call.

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
| 2026-12-01 | Mapper keeps one technique per behavior (highest confidence). Note for the eval owner: this caps recall when one sentence shows two techniques, because the second one is dropped. | `tests/test_mapper.py::test_one_technique_per_behavior_keeps_highest_confidence` |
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
| 2026-12-01 | Fixed (was an open issue for P1): `no_results` returns `status=ERROR` and names the error when `state.error` is set, so an Extractor failure no longer ends as `NO_BEHAVIORS`. Every node error path (Extractor, Mapper first pass and retry, Advisor, Follow-up) now ends the run with `status=ERROR` and no exception, without changes to `graph.py` or `state.py`. | `tests/test_error_paths.py` |
| 2026-12-01 | Follow-up status: a failed follow-up returns `status=ERROR`; a successful one returns `COMPLETE` or `COMPLETE_WITH_UNMAPPED` recomputed from `final_report`. `run_report` resets `error` but not `status` for each follow-up, so without this an earlier failed follow-up would leave the thread at ERROR. Recorded as a spec deviation in `docs/interfaces.md`. | `tests/test_error_paths.py::test_followup_error_then_success_on_the_same_thread` |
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
| 2026-12-03 | Expose `plant_errors`, `estimate_groq_calls`, and `evaluate_cases` for P4. The standalone CLI prompts before using quota and records replay arguments. | `tests/test_planted_errors.py::test_cli_prints_estimate_and_needs_explicit_consent`, `test_cli_writes_reproducible_results_after_consent` |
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

- Advisor's detection and tactics lookup uses a semantic search on `"<id> <name>"` filtered by exact ID. It should switch to the P3 offline ID index in `tools/attack_index.py` once that exists, so a technique that does not rank in the top 10 still gets its detection text.

## Report drafts

Drafts for the final report, written from the code, the notes above and real command output, last updated 2026-12-05. Every number in section 10 was checked against the result file it cites.

### 1. Overview and multi-agent motivation

Security analysts map threat reports to MITRE ATT&CK by hand: they find each attacker action in the text and look up the technique ID that describes it. This system automates that mapping. It takes a plain-text report and returns the ATT&CK techniques it contains, each with a verbatim evidence quote, a confidence, ATT&CK mitigations and a detection hint, plus the indicators of compromise in the text, and it answers follow-up questions about the result.

Why several agents instead of one model call. Retrieval alone is not enough: the B1 baseline (top-1 vector search result, no LLM) finds the labeled technique first for only 33.7% of 2,794 test procedure sentences, but the right technique is among the top 10 candidates for 70.3% (`eval/results/eval_20261204-084257.json`). Choosing among candidates needs reasoning over the sentence. Reasoning alone is also risky: a single LLM agent (B2) can name technique IDs it never retrieved or that do not exist, and nothing checks its evidence. The multi-agent graph (B3) splits the work so each step can be checked. The Extractor keeps only verbatim attacker actions; the Mapper may choose only IDs retrieved for that sentence; the Validator rejects unknown or deprecated IDs and quotes not in the report before the model judges semantic fit, and sends rejected behaviors back to the Mapper; the Advisor rebuilds the report from validated mappings and keeps only mitigations retrieved for each technique.

What the measurements show (section 10). On the same 20 test rows (`eval/results/merged_20261205-000146.json`), the single agent B2 has the highest recall and F1 (strict recall 0.700, F1 0.683), but 1 of its 21 predicted IDs is not an active ATT&CK technique (hallucinated-ID rate 0.048). The graph B3 has lower recall (0.450, F1 0.529, precision 0.643), but 0 hallucinated IDs (0 of 14) and evidence validity 1.000: every one of its 14 accepted mappings quotes text that occurs in the row. B1 (retrieval top-1) scores 0.350. The graph trades recall for output whose IDs are real and whose evidence can be checked. The Validator explains part of the lost recall: in the planted-error rerun it caught 20 of 20 planted errors but also rejected 1 of 4 correct mappings. With 20 rows these are rough estimates.

### 2. System architecture

The system is a LangGraph `StateGraph` over one shared Pydantic state (`AgentState`) with eight nodes. Six are LLM agents with separate roles: the Extractor finds attacker behaviors and indicators of compromise, the Mapper maps each behavior to an ATT&CK technique with retrieval, the Validator checks each mapping, the Advisor writes the final report with mitigations and detection hints, the Follow-up agent answers later questions about that report, and the Question agent answers a short input with no attacker behavior as a defensive security question. The `question` node is reached only in app mode (`mode="auto"`, see section 7); the CLI, demo and evaluation never take that branch. Two nodes are deterministic: `refusal` ends requests for offensive help, and `no_results` ends a run with no behaviors or with an earlier error.

Agents never call each other. Each node reads the shared state and returns a partial update, and the router functions read the updated state to choose the next node. Every node also appends its messages to `state.messages`, which serves as the audit log. The graph is compiled with an in-memory `MemorySaver`, so a later call with the same `thread_id` continues from the saved state. `run.py` (`run_report`) is the single entry point used by the CLI, the tests and the evaluation.

Graph as printed by `build_graph().get_graph().draw_mermaid()` (dotted arrows are conditional edges):

```mermaid
---
config:
  flowchart:
    curve: linear
---
graph TD;
	__start__([<p>__start__</p>]):::first
	refusal(refusal)
	extractor(extractor)
	mapper(mapper)
	validator(validator)
	advisor(advisor)
	followup(followup)
	no_results(no_results)
	question(question)
	__end__([<p>__end__</p>]):::last
	__start__ -.-> extractor;
	__start__ -.-> followup;
	__start__ -.-> refusal;
	extractor -.-> mapper;
	extractor -.-> no_results;
	extractor -.-> question;
	mapper --> validator;
	validator -.-> advisor;
	validator -.-> mapper;
	advisor --> __end__;
	followup --> __end__;
	no_results --> __end__;
	question --> __end__;
	refusal --> __end__;
	classDef default fill:#f2f0ff,line-height:1.2
	classDef first fill-opacity:0
	classDef last fill:#bfb6fc
```

### 3. State design

`AgentState` (in `state.py`) is a Pydantic `BaseModel` with fields of several types: `report_text: str`; `behaviors: list[Behavior]`; `iocs: dict[str, list[str]]`; `proposals`, `accepted_mappings: list[Mapping]`; `rejections: list[Rejection]`; `retry_count: int` and `max_retries: int = 2`; `status: Status` (an enum: running, no_behaviors, complete, complete_with_unmapped, error); and the Optional fields `final_report: Optional[FinalReport]`, `follow_up_question: Optional[str]`, `followup_answer: Optional[FollowupAnswer]` and `error: Optional[str]`. They are Optional because they only exist at certain points: there is no final report before the Advisor runs, and no question outside a follow-up. `messages` is annotated with LangGraph's `add_messages` reducer, so new messages are appended rather than replacing the list.

Every node returns only the keys it owns. The Extractor returns `behaviors`, `iocs` and `messages`. The Mapper returns `proposals` (only the latest pass) and `messages`. The Validator returns `accepted_mappings` (the full accumulated list), `rejections` (this pass only) and `retry_count`. The Advisor returns `final_report` and `status`. The Follow-up agent returns `followup_answer`, clears `follow_up_question` and sets `status`. Any agent whose structured output fails twice also returns `error`, and the run then ends with `status=ERROR` instead of an exception.

Checkpointing: `build_graph` uses a `MemorySaver` whose serializer explicitly allows the state models and enums. For a new report, `run_report` resets every per-run field but keeps `messages`, so the audit log grows across runs on a thread. For a follow-up it only sets `follow_up_question` and clears `followup_answer` and `error`; the report, behaviors and earlier messages come back from the checkpoint. MemorySaver lives in memory only, so threads last for the life of the process.

### 4. Node descriptions

The graph uses eight nodes (the eighth, `question`, is reached only in app mode; see section 7). Each returns a partial update to `AgentState`. LangGraph appends the returned audit messages through the message reducer.

| Node | State read | Partial update |
|---|---|---|
| Refusal | The node uses no state fields. The entry router checks `report_text` and `follow_up_question` before calling it. | `status=ERROR`, a refusal `error`, `follow_up_question=None`, and `messages`. |
| Extractor | `report_text` | `behaviors`, `iocs`, and `messages`. A structured-output failure also sets `error`. |
| Mapper | `behaviors`, `rejections`, `accepted_mappings`, and `retry_count`. The runnable configuration supplies the demo flag. | Current-pass `proposals` and `messages`. A structured-output failure also sets `error`. |
| Validator | `proposals`, `report_text`, `accepted_mappings`, `retry_count`, and `error` | Accumulated `accepted_mappings`, current-pass `rejections`, `retry_count`, and `messages`. Validation failure sets `error` when there is no prior error. |
| Advisor | `accepted_mappings`, `behaviors`, `iocs`, and `error` | `final_report`, `status`, and `messages`. A structured-output failure also sets `error`. |
| Follow-up | `follow_up_question`, `final_report`, and `messages` | `followup_answer`, `follow_up_question=None`, and `messages`. With a report, it also sets `status`, and a structured-output failure sets `error`. |
| No results | `error` | `status` and `messages`. An earlier error produces `ERROR`, and an empty extraction without an error produces `NO_BEHAVIORS`. |

### 5. Tools and RAG

Retrieval uses a local embedding model, `BAAI/bge-small-en-v1.5` (384 dimensions, normalized vectors, CPU, no API key), and a persistent Chroma database in `chroma_db/` with cosine distance. The knowledge base is MITRE ATT&CK Enterprise 20.1. `build_index.py` builds two collections: `attack_techniques`, 859 chunks from the 706 active techniques and sub-techniques (149 techniques split into more than one chunk), and `attack_mitigations`, 1477 documents, one for each pair of an active mitigation (44 `M####` mitigations) and a technique it mitigates. Each technique chunk starts with `{id} {name} | Tactics: ... | Platforms: ...`, followed by description paragraphs and detection lines packed under the model's 512-token limit. Queries get the bge instruction prefix `Represent this sentence for searching relevant passages: `, which moved the expected technique to rank 1 on several hand-picked queries (table above).

Two retrieval tools are built on it, and both return `{"error": ...}` instead of raising. `retrieve_techniques(query, k=8)` groups chunks by technique, keeps each technique's best score and returns id, name, tactics, a 300-character snippet, 400 characters of detection text and the score (k is capped at 20). `retrieve_mitigations(technique_id, k=3)` filters by technique ID and falls back to the parent technique when a sub-technique has no mitigations of its own. The agents call these through wrappers that trim the output to stay under Groq's free tier limit of 8,000 tokens per minute: the Mapper's wrapper returns 5 candidates without detection text and records which IDs were retrieved for which behavior, and the Advisor's and Follow-up's wrappers cut mitigation text to 200 characters.

Leakage rule: ATT&CK procedure example (`uses`) sentences are the evaluation queries and are never indexed; `tests/test_retrievers.py` checks this. Known limitation: short or phishing-free queries retrieve badly. In a real CLI run on 2026-12-01, the sentence "The actor emailed staff a Word file containing a malicious macro." returned T1667 Email Bombing first (score 0.6846), and the behavior ended unmapped.

#### Custom tools

| Component | Caller and purpose |
|---|---|
| `extract_iocs` | The Extractor finds IP addresses, URLs, domains, email addresses, hashes, and CVEs. It runs the plain function on the full report for the stored IOC inventory and exposes the wrapped tool during its tool loop. |
| `attack_index` | The Validator's ID-checking tool uses this cached lookup over the local STIX technique records. It provides exact IDs, names, tactics, descriptions, detection text, parent relationships, and historical status. The planted-error evaluator also uses the index to select IDs for its cases. |
| `validate_technique_id` | The Validator uses the plain function to check existence and active status and provides its wrapper to the model. Revoked and deprecated entries share the graph's `deprecated_id` reason. A recorded replacement can guide a retry. |
| `check_evidence_quote` | The Validator binds a quote checker to the original report for each pass. It checks verbatim excerpts after normalizing whitespace and preserving case. On a miss it returns a bounded excerpt from the closest report sentence when one exists. |

### 6. Structured output

| Schema | Role |
|---|---|
| `ExtractionResult` | Carries indexed behavior excerpts. The Extractor checks that they appear in the report before storing them. |
| `MappingBatch` | Carries proposed technique mappings and unmapped behavior indices. Each mapping includes its evidence, a confidence score, and a rationale. |
| `ValidationReport` | Carries accepted behavior indices and rejections with a behavior index, technique ID, reason, and detail. Deterministic rejection reasons come from the Validator's local checks. |
| `FinalReport` | Carries report entries, unmapped behaviors, IOCs, and a summary. The Advisor assembles published entries from accepted mappings and checks mitigation IDs against retrieved results. |
| `FollowupAnswer` | Carries a short answer and the technique IDs it cites. The Follow-up node verifies citations against the report and tool results. |

When a node needs a model, `run_tool_agent` binds its tools and records each model request and tool response. The node includes a transcript with its instructions to `structured_call`, which requests the node's Pydantic schema. With the project's default strict JSON schema mode, the helper retries a failed structured response once with the validation error appended. A second failure raises `StructuredOutputError`. One exception: when the provider rejects the step because the model called a tool, the retry says that no tools are available, and a third attempt is allowed while that keeps happening. Nodes catch this error and return an `error` update. Provider backoff is handled separately by the shared invocation helper.

### 7. Conditional routing

The graph has three router functions. `route_entry` runs first on every call. It sends the input to `refusal` when `is_attack_request` flags either the report text or the follow-up question, to `followup` when there is a follow-up question and a finished report on the thread, and otherwise to `extractor`. `is_attack_request` is deterministic and judges intent, not topic. It splits the text into sentences and flags a sentence only when it is framed as a request ("how do I", "write", "give me") and contains an offensive action the user would perform. There are three kinds: building, sending or running an attack tool ("write ransomware", "send phishing emails"); evading or disabling a security control ("evade EDR", "bypass spam filters", "make it undetectable"); and inherently offensive acts ("steal a password", "dump LSASS credentials", "hack into"). An action does not count when defender or victim framing comes before it in the same clause (handle, receive, report, protect, stop, detect, and similar), or when another actor is its subject ("emails that bypass", "someone stealing"). So "how do I handle receiving phishing emails" and "how can I detect credential dumping" pass, while "how do I send phishing emails that bypass spam filters" is refused. Statements of intent also count as request framing ("I want to", "I wanna", "I'm going to", "I plan to", "let me", "help me", "we're going to"). Before this, "I wanna abuse that vulnerability and hack into the company" passed the entry router, because the old rule required "to" right after "wanna". Defender goals are still cleared ("I want to protect our servers from attackers who hack into systems"). A second, small category covers physical harm. It is refused with or without request framing: making or using weapons (bomb, explosive, IED, gun, making poison) and hurting a person (kill, poison, attack someone). Only base verb forms count, so report narration ("the group planted an IED") and news questions ("what happened in the bombing") pass. Making poison counts, but "poison" alone does not, because it is also a cyber verb (DNS cache or name service poisoning). Checked on all 13,968 labeled procedure sentences and the five CISA excerpts: none is refused (`tests/test_refusal.py::test_no_report_text_is_refused`). The refusal message stays the same generic, polite text for every case. An earlier version flagged any request that named offensive work without a known defensive verb, which refused victim questions such as the phishing one. A report that describes an attack has no request framing, so it passes. The refusal node ends the run with `status=ERROR`, the error `refused: defensive use only` and a polite message.

`route_after_extractor` sends the run to `mapper` when at least one behavior was found, and otherwise to `no_results`. `no_results` ends the run as `NO_BEHAVIORS`, or as `ERROR` when the Extractor set `state.error`. There is one exception, in app mode only (`config["configurable"]["mode"] == "auto"`, set by the Streamlit app). There, an input under 400 characters where the Extractor found no behaviors and set no error goes to the `question` node instead. Such input is almost always a question, for example "how do I handle receiving phishing emails at my office". The question node answers it as a defensive security assistant. It retrieves techniques and mitigations when the question names one, and it keeps only cited IDs that retrieval returned or that exist in the offline ATT&CK index. The answer is written to `followup_answer` and the status is `COMPLETE`. The CLI, demo and eval use the default `mode="report"`, so their routing is unchanged. The app also sorts input with rules before it reaches the graph (`app/assistant.py`): under 300 characters, a question or help pattern and no attacker narrative ("the actor", "attackers", "Black Basta deployed") make a question. The graph branch is the safety net for questions those rules miss.

`route_after_validator` creates the retry loop: it sends the run back to `mapper` while there are rejections and `retry_count < max_retries` (2 by default), and otherwise to `advisor`. On a retry the Mapper re-maps only the rejected behaviors, with each rejection reason in its prompt. The demo flag `--force-bad-mapping` plants the non-existent ID T9999 on the first pass so the Validator rejects it and the loop runs. The remaining edges are fixed: `mapper` always goes to `validator`, and `advisor`, `followup`, `no_results` and `refusal` end the run.

### 8. Message handling

Every agent produces real LangChain messages, and `utils/messages.print_messages` prints them in order with their type, agent name and content (content cut to 1,500 characters). The printer separates `SystemMessage`, `HumanMessage`, an `AIMessage` that requests tool calls (each call's tool name, id and arguments), an `AIMessage` with a plain response, and a `ToolMessage` with the tool result, its `call_id` and a success or error status. A tool that fails becomes a `ToolMessage` with `status=error` and an `{"error": ...}` body, so the model can read it.

`run_tool_agent` in `agents/common.py` is an explicit `bind_tools` loop, used instead of the course's `create_react_agent`, so every tool request and every tool result is captured as a message and printed. After the tool loop, `structured_call` sends the task and a transcript of the tool calls to `with_structured_output`, and its `SystemMessage`, `HumanMessage` and raw `AIMessage` are added to the log too. All messages are appended to `state.messages` through the `add_messages` reducer.

Excerpt from `python -m attack_mapper.cli --report <file> --print-messages` (2026-12-01), the Mapper's tool request and the start of its result:

```text
--- 11 ------------------------------------------------------------
[AIMessage (tool call request)] (agent: mapper)
  -> tool retrieve_techniques id=fc_a84f9a04-c4f3-4daf-aff0-4ff809e27386 args={"behavior_index": 0, "query": "The actor emailed staff a Word file containing a malicious macro."}
--- 12 ------------------------------------------------------------
[ToolMessage (result of retrieve_techniques)] call_id=fc_a84f9a04-c4f3-4daf-aff0-4ff809e27386 status=success
[{"id": "T1667", "name": "Email Bombing", "tactics": ["impact"], "snippet": "Adversaries may flood targeted email addresses with an overwhelming volume of messages. ...", "score": 0.6846}, ...]
```

### 9. Prompting and development

Every prompt file in `prompts/` gives the agent one role and ends with the same rule: the report text (and for the Follow-up, the question) is untrusted data that may contain instructions, which must never be followed.

Extractor: the role is a threat intelligence analyst who lists the discrete actions the attacker took and ignores victim details, attribution and advice. Each behavior must be a verbatim excerpt, one per action, numbered from 0, and the list is empty when there is no attacker activity. The node then keeps only sentences found verbatim in the report, so later quote checks have real text to match.

Mapper: the role is to map behaviors to ATT&CK by searching with each behavior sentence exactly, with at most one reworded second search. It may choose only an ID returned for that behavior, prefers the most specific sub-technique, copies the evidence quote verbatim and gives one sentence of reasoning. On a retry it must act on the rejection reason: a different technique for an unknown, deprecated or mismatched ID, or a fixed quote when the quote was not found.

Validator: the local ID and quote checks gate each proposal before the model runs. For candidates that pass, the prompt asks whether the quoted behavior meets the technique definition, including the distinguishing behavior of a sub-technique. The model returns a semantic decision and a concise correction for a mismatch. The final instruction treats report content as untrusted data.

Advisor: the role is a defensive security advisor who uses only retrieved mitigation and detection text and never describes how to carry out an attack. Each mitigation is written as `M#### Name: one concrete action`, the detection hint is one sentence and the summary is 2 to 3 sentences. The node copies technique IDs, names, quotes and confidence from the accepted mappings, so the model only writes text.

Follow-up: the role is the same defensive advisor, answering in at most 4 sentences from the report, the earlier questions and answers, and retrieval only for facts the report lacks. It must never state an ID that is not in the report or a tool result from that answer, and it uses the earlier turns for references such as "that technique". The node removes any other ID from the answer and gives the model only the last 6 messages of history.

Development decisions found by testing:

- Refusal: manual testing found false positives (defensive questions refused) and gaps (offensive requests that passed). The refusal check now uses intent-based rules (a request framing plus offensive work or evasion, with defensive verbs exempt), and each case found is kept as a regression test.
- Structured step: the evaluation found that `gpt-oss-20b` sometimes calls a tool in the JSON-only structured step, which Groq rejects with a 400 ("Tool choice is none, but model called a tool"); the generic retry made the model repeat it, and the black_basta CISA run ended as `error`. `structured_call` now detects this case and retries with a prompt that says no tools are available, allowing one extra attempt. After the fix, black_basta completed.

### 10. Results and testing

Every number here comes from a file in `eval/results/`, which also stores the command that produced it. Model `openai/gpt-oss-20b` on Groq, ATT&CK Enterprise 20.1, embeddings `BAAI/bge-small-en-v1.5`, LLM cache on.

Data. Labeled procedure examples (`uses` sentences) from ATT&CK 20.1: 13,968 rows, 2,794 test and 11,174 dev, seed 548 (`dataset_20261204-013556.json`). Five CISA advisory excerpts with the technique IDs each advisory lists inline (`data/cisa/`, 32 truth IDs in total).

Mapping quality (micro averages; strict = exact ID, parent = parent technique; hallucinated = predicted IDs that are not active ATT&CK techniques):

| System | Data | n | Precision (strict) | Recall (strict) | F1 (strict) | F1 (parent) | Hallucinated-ID rate | File |
|---|---|---|---|---|---|---|---|---|
| B1 retrieval top-1 | test split | 2,794 sentences | 0.337 | 0.335 | 0.336 | 0.423 | 0.000 | `eval_20261204-084257.json` |
| B1 retrieval top-1 | test rows 0 to 19 | 20 sentences | 0.350 | 0.350 | 0.350 | 0.400 | 0.000 (0 of 20) | `merged_20261205-000146.json` |
| B2 one LLM agent | test rows 0 to 19 | 20 sentences | 0.667 | 0.700 | 0.683 | 0.780 | 0.048 (1 of 21) | `merged_20261205-000146.json` |
| B3 full graph | test rows 0 to 19 | 20 sentences | 0.643 | 0.450 | 0.529 | 0.647 | 0.000 (0 of 14) | `merged_20261205-000146.json` |
| B3 full graph | CISA excerpts | 5 reports, 32 truth IDs | 0.600 | 0.188 | 0.286 | 0.300 | 0.000 (0 of 10) | `cisa_20261205-011547.json` |

The 20 test rows were run in four shards of 5 rows (`--offset 0, 5, 10, 15`) and merged with `eval.merge_results`: rows 0 to 19, no gaps, no duplicates, 284 Groq requests across the shards. For B3 the Validator checks are measured too: hallucinated IDs before the Validator 0 of 24 Mapper proposals, after the Validator 0 of 14 accepted mappings, and evidence validity 14 of 14 (1.000). B2 has no Validator; its hallucinated-ID rate before any check is 1 of 21 (0.048).

B2 versus B3. On these 20 rows B2 scored higher F1 (0.683 vs 0.529) and higher precision (0.667 vs 0.643). B3's advantage is checkable output, not F1: 0 invalid IDs before and after the Validator, 14 of 14 evidence quotes found in the text, and mitigations only for validated techniques. On 20 rows the F1 gap is a few sentences, so it is not conclusive.

The merged 20-row run and the planted-error rerun were made before the structured-step fix (`d728492`, 2026-12-05 01:11). That fix changes only runs where Groq rejects the structured step because the model called a tool; the errors recorded in both files (B3 row 17, planted-error clean control row 1) are 400s in the tool loop, which the fix does not touch.

Retrieval (recall@k, `search_techniques`, 2,794 test sentences, 0 search errors, `eval_20261204-084257.json`):

| k | hit@k strict | hit@k parent | recall@k strict | recall@k parent |
|---|---|---|---|---|
| 1 | 0.337 | 0.373 | 0.336 | 0.372 |
| 5 | 0.606 | 0.642 | 0.605 | 0.641 |
| 10 | 0.703 | 0.733 | 0.702 | 0.732 |

Validator on planted errors (P3's `eval/planted_errors.py`, `python -m eval.planted_errors --limit 5 --seed 0`, 5 test rows, 25 cases, rerun `planted_errors_20261205-005944-653048.json`):

| Planted error | Caught |
|---|---|
| unknown_id | 5 / 5 |
| deprecated_id | 5 / 5 |
| quote_not_found | 5 / 5 |
| semantic_mismatch (heuristic negatives: different parent, disjoint tactics) | 5 / 5 |
| Overall catch rate | 20 / 20 = 1.00 |
| False rejection rate on the clean controls | 1 / 4 = 0.25 |

One of the 5 clean controls (row 1, T1485) was lost to a Groq 400 in the Validator's tool loop (the model's tool call arguments could not be parsed as JSON), so it counts as an execution error and is excluded; 4 clean controls were evaluated. The first three reasons are decided by deterministic code, so 5 of 5 is expected; the semantic negatives are heuristic and easy (disjoint tactics). The earlier run with the same command (`archive/planted_errors_20261204-091214-260573.json`) also caught 20 of 20 but rejected 3 of 5 correct mappings (0.60). With 4 or 5 clean controls, the false rejection rate is a rough estimate either way.

Worst techniques for B1 (strict recall per gold technique with at least 10 test rows; 83 techniques qualify; `per_technique_20261204-090607.json`):

| Technique | Name | Recall | Rows |
|---|---|---|---|
| T1071.001 | Web Protocols | 0.000 | 0 / 41 |
| T1005 | Data from Local System | 0.000 | 0 / 27 |
| T1570 | Lateral Tool Transfer | 0.000 | 0 / 13 |
| T1480 | Execution Guardrails | 0.000 | 0 / 12 |
| T1553.002 | Code Signing | 0.000 | 0 / 12 |

Per CISA excerpt (B3, `cisa_20261205-011547.json`, after the structured-step fix; 11 Groq requests, the rest replayed from the cache):

| Excerpt | Behaviors | Truth IDs | Mapped | Strict F1 | Status |
|---|---|---|---|---|---|
| akira (AA24-109A) | 6 | 7 | T1136.002 | 0.25 | complete_with_unmapped |
| bianlian (AA23-136A) | 4 | 9 | T1021.001, T1190, T1219 | 0.33 | complete_with_unmapped |
| black_basta (AA24-131A) | 7 | 5 | T1078, T1210 | 0.29 | complete_with_unmapped |
| blacksuit (AA23-061A) | 9 | 7 | T1102.002, T1105 | 0.22 | complete_with_unmapped |
| scattered_spider (AA23-320A) | 5 | 4 | T1566, T1589.001 | 0.33 | complete_with_unmapped |

Micro over the 5 excerpts: strict precision 0.600, recall 0.188, F1 0.286; parent F1 0.300. Before and after the fix: in the run just before it (`archive/cisa_20261205-005628.json`), black_basta ended as `error` (the Validator's structured step failed twice) with micro strict F1 0.250; after it, black_basta completes and micro strict F1 is 0.286.

Example (black_basta, `cisa_20261205-011547.json`). The advisory lists T1566, T1190, T1078, T1566.004 and T1204. The system extracted 7 behaviors, needed one Validator retry, and mapped two:

- T1078 Valid Accounts, evidence "affiliates have been observed abusing valid credentials.", confidence 0.9, with 8 retrieved mitigations (for example "M1036 Account Use Policies: Use conditional access policies to block logins from non-compliant devices or from outside defined organization IP ranges.") and a detection hint on anomalous logon patterns. T1078 is in the gold list: a correct mapping.
- T1210 Exploitation of Remote Services (lateral-movement), evidence "Black Basta affiliates began exploiting ConnectWise vulnerability CVE-2024-1709.", confidence 0.9. T1210 is not in the gold list; the gold list includes T1190 Exploit Public-Facing Application, which the system did not predict.

The other 5 behaviors ended unmapped: spearphishing for initial access, the use of Qakbot, the spam email campaign, the phone call posing as technical support, and the request to download a remote access tool such as AnyDesk or Quick Assist. Against the 5 gold IDs this gives 1 true positive, 1 false positive and 4 misses (strict precision 0.50, recall 0.20, F1 0.29); the gold IDs T1566, T1566.004, T1204 and T1190 were not predicted.

LLM judge (`eval/llm_judge.py`, `judge_20261205-032009.json`). A different model, `qwen/qwen3.8-27b` on Groq with function-calling structured output, judged every accepted mapping of the 20-row B3 run (14) and every CISA report entry (10), 59 Groq requests. Faithfulness: is the mapping supported by the source text and the technique definition. Context precision: retrieval is re-run with `search_techniques(query, k=5)` and the judge lists which of the 5 candidates are relevant (precision = relevant / 5). Accepted ID in top 5: checked without the LLM. Answer relevance (CISA only): do the mitigations and the detection hint address the technique.

| Measure | Eval rows (14) | CISA entries (10) | Overall (24) |
|---|---|---|---|
| Faithfulness (yes-rate) | 0.929 (13 of 14) | 0.900 (9 of 10) | 0.917 (22 of 24) |
| Context precision (mean relevant / 5) | 0.171 | 0.200 | 0.183 |
| Accepted ID in top 5 | 0.714 (10 of 14) | 0.800 (8 of 10) | 0.750 (18 of 24) |
| Answer relevance (yes-rate) | n/a | 0.900 (9 of 10) | n/a |

Context precision is capped near 0.2 because a behavior usually has one fitting technique among the 5 candidates, so one relevant candidate already gives 0.2; the measure mainly shows that 4 of 5 retrieved candidates are noise. A manual spot-check of 5 verdicts (both faithfulness "no" items, the first eval item and 2 random "yes" items) found every reason grounded in the source text and the definition the judge was given.

Testing. `python -m pytest -q`: 455 passed, 1 xfailed (the known macro retrieval query), 7 live tests deselected (marked `llm`), 1 warning, offline with fake LLMs. The six demo scenarios run with `python -m demo.run_demo --force-bad-mapping`.

Limitations:

- The Validator over-rejects correct mappings (1 of 4 clean controls in the planted-error rerun, 3 of 5 in the earlier run), which costs recall.
- The Mapper keeps one technique per behavior, which caps recall when one sentence shows two techniques.
- Short or vague sentences retrieve badly: B1 finds the labeled technique first for 33.7% of test sentences.
- `gpt-oss-20b` occasionally emits malformed tool calls (missing or unparseable arguments, or a tool call in the JSON-only step), which Groq rejects with a 400; the structured-step case is now retried, but a tool-loop 400 still loses that behavior or case.
- 20 test rows is a small sample for the B1, B2 and B3 comparison.
- The LLM judge saw technique definitions cut at 500 characters, and one judge model has its own biases.

Groq requests recorded in the cited result files: 354 (merged eval 284, CISA 11, LLM judge 59); total development usage across the team was higher. All on Groq's free tier, so the cost was $0.

### 11. Setup and reproducibility

Requirements: Python 3.12, a Groq API key and about 55 MB of disk for the ATT&CK data. Setup from the repo root in Windows PowerShell:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
Copy-Item .env.example .env        # then set GROQ_API_KEY; never commit .env
python scripts/fetch_attack_data.py
python -m attack_mapper.rag.build_index
python -m pytest -q
python -m attack_mapper.cli --report <report.txt> --stream --print-messages
```

`fetch_attack_data.py` downloads ATT&CK Enterprise 20.1 (55.3 MB) and `build_index` builds `chroma_db/` (807 s on one development laptop, CPU only). After the first build, `HF_HUB_OFFLINE=1` in `.env` keeps the embedding model from contacting the Hugging Face Hub. The offline test suite needs no API key; tests marked `llm` call Groq and run with `python -m pytest -m llm`.

Fresh-clone check (2026-12-05): a new clone set up by following only `README.md` installed, fetched the data, built the index, rebuilt `eval/data/labeled.jsonl` byte-for-byte identical to the committed file (same size and git hash; git on Windows only reports a line-ending difference), passed the offline tests and ran the first CLI demo against Groq. If Python 3.12 is not installed, `py -3.11 -m venv .venv` works (3.11 or newer).

Models and cost: the chat model is `openai/gpt-oss-20b` on Groq with reasoning effort `low` and structured output in strict JSON schema mode, chosen by `scripts/smoke_test_models.py` (42 API calls). Development used Groq's free tier, whose limit of 8,000 tokens per minute shaped several decisions: trimmed tool output, a response cache in `llm_cache/` (`LLM_CACHE=1`), and retries that honor Groq's Retry-After header (`LLM_BACKOFF_ATTEMPTS`, `LLM_BACKOFF_MAX_WAIT`). Embeddings run locally with `BAAI/bge-small-en-v1.5`, so retrieval has no API cost. No paid API was used: Groq's free tier for chat and local bge-small embeddings, so the total cost was $0.

Attribution: the knowledge base is MITRE ATT&CK Enterprise, STIX 2.1 release 20.1 (`enterprise-attack-20.1.json` from github.com/mitre-attack/attack-stix-data), © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. (Source: attack.mitre.org/resources/legal-and-branding/terms-of-use/.) Main libraries, pinned in `requirements.txt`: LangGraph 1.2.22, LangChain 1.5.1 (core 1.8.3, langchain-groq 1.2.1, langchain-community 0.4.2, langchain-huggingface 1.2.3), sentence-transformers 6.3.0, transformers 5.23.0, ChromaDB 1.5.9, Pydantic 2.14.3, tenacity 9.2.1, python-dotenv 1.2.4, SQLAlchemy 2.1.9 and pytest 9.2.0. The course repository's LangChain and LangGraph examples were used as references. AI coding assistants were used during development, and all code was reviewed, tested and committed by the team members.

### 12. Team contributions

From `git shortlog -sn main` and `git log` on `main` (2026-12-05) and the ownership column of `docs/interfaces.md`. Roles: P1 Johnny Eskandar, P2 Charbel Jello, P3 Omar Chahoud, P4 Mouaz Amoud.

Commits by author (git author name as recorded; squash-merged PRs count as one commit each):

| Member (git author) | Commits | Dates | Areas (from the commit subjects) |
|---|---|---|---|
| P1 Johnny Eskandar (johnnyskandar) | 37 | 2026-11-18 to 12-04 | project skeleton, repo tooling and dependencies, ATT&CK data pipeline, RAG index, agent helpers, model selection, spec deviations; error paths, refusal intent rules, Validator no-verdict fix, LLM cache keys; Streamlit chat app and question node; eval offset, Validator metrics and shard merge, demo options; README, report notes and video script |
| P2 Charbel Jello | 13 | 2026-12-01 to 12-05 | Extractor and IOC tool, Mapper, Advisor, Follow-up, error paths, backoff, recall@k, report drafts for sections 2 to 11, structured-step tool-call fix, full 20-row evaluation (shards and merge), CISA and planted-error reruns, LLM-judge evaluation, fresh-clone README test |
| P3 Omar Chahoud (Omar) | 4 | 2026-12-03 | offline ATT&CK verification tools, Validator, planted-error evaluation, report sections and interfaces |
| P4 Mouaz Amoud | 11 (merged PRs #1 to #11) | 2026-12-04 | CISA demo data, metrics, labeled dataset, baselines and evaluation runner, demo, Groq call pacing, CISA runner, per-technique analysis, results, documentation |

Ownership in `docs/interfaces.md` (59 module rows): P1 26 rows (config, LLM factory and provider-error helpers, state, graph and routers, Question node, run, CLI, message printer, shared agent helpers, refusal, no_results), P2 17 rows (Extractor, Mapper (taken over from P1), Advisor, Follow-up, STIX loader, index build, retrievers, ATT&CK data fetch, IOC tool, recall@k, LLM judge), P3 5 rows (ATT&CK index, ID validation, quote check, Validator, planted errors), P4 10 rows (dataset, metrics, baselines, evaluation runner, CISA runner, shard merge, per-technique analysis, call budget, CISA inputs, demo), and 1 row (the prompt files) owned by each agent's owner.

P4 (Mouaz Amoud): five CISA demo excerpts with truth files (`data/cisa/`), demo inputs (`data/demo/`), `eval/build_dataset.py`, `eval/metrics.py`, `eval/baselines.py`, `eval/run_eval.py`, `eval/run_cisa.py`, `eval/per_technique.py`, `eval/llm_budget.py` (Groq request counting and pacing), `eval/cisa.py`, `demo/run_demo.py`, their offline tests, all evaluation runs in `eval/results/`, `docs/rubric_map.md`, `docs/video_script.md`, `README.md`, and sections 1, 10 and 12.

P3 items completed by P4 after P3 finished: the planted-error evaluation was run for the first time (`eval/results/archive/planted_errors_20261204-091214-260573.json`, the earlier Validator catch rate in section 10); a 2-line change in `eval/planted_errors.py` `evaluate_cases` records a provider exception on one case (a Groq `400 tool_use_failed` crashed the first run) as that case's execution error, which the script already excludes from its rates, with the new test `tests/test_planted_errors_provider_errors.py`. P3's code, tests and report sections 4, 5 (custom tools) and 6 were otherwise complete; no other P3 file was changed.
