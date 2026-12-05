# Rubric map

Where each guideline item is implemented, and where it is visible in the demo (`python -m demo.run_demo`, scenarios 1 to 6). Paths are relative to the repo root; functions are given as `file` · `function`.

| Item | What it asks for | Where in the code | Demo moment |
|---|---|---|---|
| A1 | A LangGraph graph | `src/attack_mapper/graph.py` · `build_graph` (8 nodes: refusal, extractor, mapper, validator, advisor, followup, no_results, and question in app mode only) | Scenario 1: the streamed `[node] ...` lines show extractor, mapper, validator, advisor in order |
| A2 | At least three agents with distinct roles | `agents/extractor.py` · `extractor_node` (threat intel analyst), `agents/mapper.py` · `mapper_node` (ATT&CK mapper), `agents/validator.py` · `validator_node` (verifier), `agents/advisor.py` · `advisor_node` (defensive advisor), `agents/followup.py` · `followup_node` (follow-up Q&A) | Scenario 1 message log: each message carries its agent name |
| A3 | Shared state between agents | `src/attack_mapper/state.py` · `AgentState`; agents never call each other, they read and update the state | Scenario 1: `updated: behaviors, iocs, messages` then `proposals`, then `accepted_mappings, rejections, retry_count`, then `final_report, status` |
| A4 | Conditional edges | `graph.py` · `route_entry` (refusal / followup / extractor), `route_after_extractor` (mapper / no_results, or question in app mode), `route_after_validator` (mapper retry / advisor) | Scenario 2 (validator back to mapper), 3 (no_results), 4 (followup branch), 5 (refusal) |
| B1 | Vector RAG | `rag/build_index.py` · `build` (Chroma, `BAAI/bge-small-en-v1.5`, ATT&CK 20.1), `rag/retrievers.py` · `retrieve_techniques`, `retrieve_mitigations` | Scenario 1 log: `ToolMessage (result of retrieve_techniques)` and `retrieve_mitigations` |
| B2 | Two more tools, at least one custom | `tools/iocs.py` · `extract_iocs` (custom regex IOC extractor), `tools/validate.py` · `validate_technique_id` (custom offline ID check), `tools/quote.py` · `make_quote_checker` (custom verbatim quote check) | Scenario 1 log: `extract_iocs`, `validate_technique_id`, `check_evidence_quote` results |
| B3 | Different agents use different toolsets | Extractor: `extract_iocs`. Mapper: `retrieve_techniques` (wrapper with `behavior_index`, `mapper.py` · `RetrievalLog`). Validator: `validate_technique_id`, `check_evidence_quote`. Advisor: `retrieve_mitigations` (`advisor.py` · `MitigationLog`). Follow-up: both retrievers (`followup.py` · `IdLog`) | Scenario 1 log, tool names per agent |
| C1 | State is a Pydantic model | `state.py` · `AgentState(BaseModel)` and the nested models `Behavior`, `Mapping`, `Rejection`, `FinalReport`, `FollowupAnswer` | Scenario 4: `get_state(...)` returns those fields |
| C2 | Several field types, including Optional | `state.py`: `str`, `int`, `list[Behavior]`, `dict[str, list[str]]`, `Status` enum, `Optional[FinalReport]`, `Optional[str]`, `Annotated[list[AnyMessage], add_messages]` | Scenario 3: `final_report` stays `None` |
| C3 | Nodes return partial updates | Every node returns only its own keys, e.g. `extractor_node` returns `behaviors`, `iocs`, `messages`; `validator_node` returns `accepted_mappings`, `rejections`, `retry_count`, `messages` (`docs/report_notes.md` section 4 table) | Scenario 1: each `[node] X updated: ...` line lists only that node's keys |
| C4 | MemorySaver continuity across calls | `graph.py` · `default_checkpointer` (MemorySaver), `run.py` · `run_report(..., follow_up=...)` on the same `thread_id` | Scenario 4: `get_state(thread_id=...)` shows the earlier report, then two follow-up questions on that thread |
| C5 | State changes are shown | `run.py` · `_stream` (`stream_mode="updates"`, prints the keys each node changed); `cli.py --stream` | Scenarios 1, 2, 3, 5 |
| D | Structured output | `agents/common.py` · `structured_call` (`with_structured_output(..., method="json_schema", strict=True)`, one retry with the validation error, and a third attempt when the provider rejects the step because the model called a tool); schemas `ExtractionResult`, `MappingBatch`, `ValidationReport`, `FinalReport`, `FollowupAnswer` in `state.py` | Scenario 1: printed `FinalReport` JSON |
| E1 | Message types are printed | `utils/messages.py` · `print_messages`, `format_message` (SystemMessage, HumanMessage, AIMessage, ToolMessage) | Scenario 1: full message log |
| E2 | AI reply vs tool-call request vs tool result are distinguished | `utils/messages.py` · `format_message`: `[AIMessage (tool call request)]` with tool name, id and arguments; `[ToolMessage (result of ...)] call_id=... status=...`; `[AIMessage (response)]` | Scenario 1: message log labels |
| F1 | Prompts with roles | `src/attack_mapper/prompts/extractor.md`, `mapper.md`, `validator.md`, `advisor.md`, `followup.md`; each ends with the untrusted-data rule | Scenario 1 log: each agent's `SystemMessage` |
| F2 | Conversation history | `agents/followup.py` · `history`, `turn_messages` (marked Q and A turns, last 6 messages in the prompt, nothing removed from state) | Scenario 4: the second question ("For that technique, ...") only makes sense with the first answer |
| F3 | Error handling | `agents/common.py` · `with_backoff` (rate limits, Retry-After), `structured_call` (retry, then `StructuredOutputError`), `execute_tool_call` (tool errors become `{"error": ...}` tool messages); every node sets `state.error` and the run ends with `status=error` (`tests/test_error_paths.py`); `run.py` · `prepare_report_text` (`InputError`) | Scenario 2: the Validator rejection is recovered by the retry loop |
| F4 | Responsible AI | `agents/refusal.py` · `is_attack_request`, `refusal_node`; untrusted-data rule in every prompt; deterministic checks so the model cannot add IDs it did not retrieve (`mapper.py` · `check_proposals`, `advisor.py` · `build_entries`, `followup.py` · `check_answer`) | Scenario 5: refusal |
| G | User interface | `src/attack_mapper/cli.py` (`--report`, `--follow-up`, `--force-bad-mapping`, `--stream`, `--print-messages`); `demo/run_demo.py`; Streamlit chat app `app/streamlit_app.py` (same graph via `run.stream_report`, developer mode shows nodes, messages and checkpoint) | All scenarios; the video is recorded in the app (`docs/video_script.md`) |

## Submission items

S1 to S4 are the course deliverables; S5 and S6 are supporting items the report and README rely on.

| Item | Deliverable | Where |
|---|---|---|
| S1 | Public GitHub repository URL plus a ZIP of the repository | https://github.com/johnnyskandar/multiagent-ttp-mapper; the ZIP is built from `main` at submission |
| S2 | PDF report, at most 6 pages | Written from the drafts in `docs/report_notes.md` (Report drafts, sections 1 to 12) |
| S3 | Screen-recorded demo video, at most 4 minutes | `docs/video_script.md` (recorded in the Streamlit app); `demo/run_demo.py` runs the same scenarios in a terminal |
| S4 | README that reproduces everything locally | `README.md` (Windows and Linux/macOS setup, Groq API key in `.env`, data preparation, index build, tests, run, app, demo, evaluation, APIs and cost, attribution) |
| S5 | Evaluation with saved results | `eval/run_eval.py`, `eval/run_cisa.py`, `eval/recall_at_k.py`, `eval/planted_errors.py`, `eval/per_technique.py`, `eval/llm_judge.py`; numbers and commands in `eval/results/` (superseded runs in `eval/results/archive/`); summary in `docs/report_notes.md` section 10 |
| S6 | Attribution, cost and AI-use disclosure | `README.md` (APIs, cost, MITRE ATT&CK and CISA attribution, libraries); `docs/report_notes.md` section 11 |
