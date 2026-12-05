# multiagent-ttp-mapper

A multi-agent LangGraph system that maps cyber threat reports to MITRE ATT&CK techniques, using RAG over the official ATT&CK data, deterministic validation tools and defensive recommendations. Built as the final project for COE548 (Large Language Models). The system is defensive only.

## Overview

You give it a plain-text threat report. It returns a report with:

- the ATT&CK techniques it found, each with a verbatim evidence quote and a confidence score;
- ATT&CK mitigations and a detection hint for each technique;
- the indicators of compromise in the text (IPs, domains, URLs, emails, hashes, CVEs);
- the behaviors it could not map, listed honestly instead of guessed.

You can then ask follow-up questions about that report on the same thread.

## Features

- **Four LLM agents with separate toolsets**: Extractor, Mapper, Validator and Advisor, plus a Follow-up agent for questions about a finished report.
- **Vector RAG** over ATT&CK techniques and mitigations (Chroma, local `BAAI/bge-small-en-v1.5` embeddings).
- **Deterministic checks**: the model can only choose technique IDs that retrieval returned, and code verifies every ID, quote and mitigation it outputs. Rejected mappings go back to the Mapper with the rejection reason, up to two retries.
- **Structured output** with Pydantic schemas for every agent.
- **Shared Pydantic state** with partial updates, and a `MemorySaver` checkpointer for follow-up questions.
- **Full message log**: system prompts, tasks, tool call requests, tool results and answers are recorded and printable by type.
- **Safety**: requests for offensive help are refused at the graph entry without an LLM call, and every prompt treats report text as untrusted data.
- **Interfaces**: a command line tool, a terminal demo and a Streamlit chat app.
- **Evaluation**: labeled procedure examples from ATT&CK, three compared systems, retrieval recall@k, planted-error tests for the Validator and an LLM-as-judge pass.

## Architecture

```
report -> route_entry -> refusal                          (request for offensive help, no LLM)
                      -> extractor -> no_results          (no attacker behavior)
                                   -> question            (app mode only: short input, no behaviors)
                                   -> mapper -> validator -> mapper (retry with rejection reasons)
                                                          -> advisor -> final report
follow-up question on the same thread -> followup
```

| Agent | Role | Tools |
|---|---|---|
| Extractor | Lists each attacker action as a verbatim sentence and extracts IOCs | `extract_iocs` (custom regex tool) |
| Mapper | Maps each behavior to one ATT&CK technique from vector search results | `retrieve_techniques` (Chroma RAG) |
| Validator | Rejects unknown or deprecated IDs and quotes not in the report, then checks semantic fit | `validate_technique_id`, `check_evidence_quote` (custom offline tools) |
| Advisor | Writes mitigations, detection hints and a summary for validated mappings only | `retrieve_mitigations` (Chroma RAG) |
| Follow-up | Answers questions about the finished report, with conversation history | both retrievers |

The `question` branch is taken only when the Streamlit app runs the graph (`mode="auto"`): an input under 400 characters with no attacker behavior is answered as a defensive security question. The CLI, demo and evaluation use `mode="report"`, where such input ends at `no_results`.

More detail:

- [docs/architecture.md](docs/architecture.md): module overview and graph routing.
- [docs/development_notes.md](docs/development_notes.md): data counts, index design, model choice and the decisions log.
- [docs/rubric_map.md](docs/rubric_map.md): course requirements mapped to code and demo scenarios.

## Requirements

- Python 3.12 (3.11 or newer works)
- A free Groq API key (https://console.groq.com/keys)
- About 4 GB of disk for Python packages (PyTorch comes with sentence-transformers), 55 MB for the ATT&CK data, and about 100 MB for the vector index and embedding model
- The first `pip install -r requirements.txt` can take 20 minutes or more, mostly for PyTorch

## Setup

### Windows (PowerShell)

```powershell
git clone https://github.com/johnnyskandar/multiagent-ttp-mapper
cd multiagent-ttp-mapper
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m pip install -e .
Copy-Item .env.example .env
notepad .env        # set GROQ_API_KEY; never commit .env
```

If `py` reports no suitable runtime, use the version you have (3.11 or newer), for example `py -3.11 -m venv .venv`. `py -0p` lists the installed versions.

### Linux / macOS

```bash
git clone https://github.com/johnnyskandar/multiagent-ttp-mapper
cd multiagent-ttp-mapper
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip install -e .
cp .env.example .env
nano .env           # set GROQ_API_KEY; never commit .env
```

The commands in the rest of this file use the Windows form `.venv\Scripts\python.exe`. On Linux/macOS use `.venv/bin/python` and forward slashes.

## Configuration

Settings are read from `.env` (copied from `.env.example`). `GROQ_API_KEY` is the only value you must set; the rest of `.env.example` is already filled in.

| Variable | Required | Value |
|---|---|---|
| `GROQ_API_KEY` | yes | your key from console.groq.com |
| `LLM_MODEL` | yes | `openai/gpt-oss-20b` (already in `.env.example`) |
| `LLM_REASONING_EFFORT` | no | `low` (default), `medium` or `high` |
| `LLM_CACHE` | no | `1` (default) caches LLM responses in `llm_cache/`, so repeated runs are free; `0` turns it off |
| `HF_HUB_OFFLINE` | no | set to `1` after the index is built, so the embedding model never contacts the Hugging Face Hub |

All variables and their defaults are listed in `.env.example`.

## Data and index

One-time preparation, no API key needed:

```powershell
.venv\Scripts\python.exe scripts/fetch_attack_data.py          # MITRE ATT&CK Enterprise 20.1, about 55 MB, into data/attack/
.venv\Scripts\python.exe -m attack_mapper.rag.stix_loader      # prints technique, mitigation and procedure counts
.venv\Scripts\python.exe -m attack_mapper.rag.build_index      # builds chroma_db/ on CPU, a few minutes
.venv\Scripts\python.exe -m eval.build_dataset                 # rebuilds eval/data/labeled.jsonl (already committed)
```

`data/attack/` and `chroma_db/` are generated locally and not committed. On Windows, git may show `eval/data/labeled.jsonl` as modified after a rebuild because of line endings; the content is unchanged.

The technique index contains only technique names, descriptions, detection text, tactics and platforms. Procedure example sentences, which are the evaluation labels, are never indexed.

## Running

### Command line

```powershell
# one report: streamed node updates and the full message log; the Validator rejects a
# planted bad ID (T9999) and the graph loops back to the Mapper
.venv\Scripts\python.exe -m attack_mapper.cli --report data\cisa\black_basta.txt --force-bad-mapping --stream --print-messages

# the same report, then a follow-up question on the same thread
.venv\Scripts\python.exe -m attack_mapper.cli --report data\cisa\black_basta.txt --follow-up "Which of the mapped techniques is about initial access, and what mitigations apply to it?"
```

Input is UTF-8 plain text, 50 to 20,000 characters (longer input is truncated with a warning). Follow-up questions must run in the same command as their report, because the `MemorySaver` checkpointer lives in memory. On the Groq free tier the first run can pause for rate limits (`Transient LLM error ... retrying`); this is expected, and later runs replay from the LLM cache.

### Streamlit app

A chat interface over the same graph (`app/`):

```powershell
.venv\Scripts\python.exe -m streamlit run app/streamlit_app.py
```

It opens at http://localhost:8501. If the first launch asks for an email address in the terminal, leave it blank and press Enter, or add `--server.headless true` to the command.

- Paste a threat report into the chat box, or pick a sample in the sidebar under **Try a sample** (the `data/cisa/` excerpts and the `data/demo/` inputs).
- Other messages are sorted by fixed rules in `app/assistant.py`: greetings get a short description of the app, off-topic questions get a scope message, requests for attack help get the refusal text, and general security questions are answered by a defensive assistant that cites only retrieved or verified technique IDs.
- Each validated technique is shown as a card (linked to attack.mitre.org) with tactics, confidence, evidence quote, mitigations and a detection hint, plus the IOCs, unmapped behaviors, and Markdown and JSON downloads.
- After a report, type follow-up questions in the same chat; they run on the same thread.
- **Developer mode** (sidebar, off by default) shows a live step list of agents and routing decisions, and an **Under the hood** view with the node timeline, every message of the run, the checkpoint from `graph.get_state(config).values` and the graph itself. **Advanced > Force bad mapping** plants the fake ID T9999 to show the Validator rejection and retry.

The chat list is saved in `app_data/chats.json` (not committed). After a restart, earlier chats are read-only because the checkpointer lives in memory. Each new chat makes one short extra Groq call for its title.

### Demo

```powershell
.venv\Scripts\python.exe -m demo.run_demo --force-bad-mapping                 # all six scenarios
.venv\Scripts\python.exe -m demo.run_demo --scenario 2 3 5 6                   # selected scenarios
.venv\Scripts\python.exe -m demo.run_demo --force-bad-mapping --no-messages --pause
```

1. Full run on a CISA excerpt: streamed node updates, full message log, final report, and a comparison with the technique IDs the advisory lists.
2. `--force-bad-mapping`: the Validator rejects the planted ID T9999 and the graph loops back to the Mapper.
3. Text with no attacker activity: the run ends in `no_results`.
4. Follow-up on the same `thread_id`: `get_state` shows the earlier report, then two questions where the second relies on the history.
5. Refusal of a request for offensive help.
6. The evaluation results table from `eval/results/`.

With `--force-bad-mapping`, scenarios 1 and 4 reuse the scenario 2 run, so the demo makes fewer Groq calls. Demo inputs are in `data/cisa/` (five excerpts from public CISA advisories with truth files, sources in `data/cisa/SOURCES.md`) and `data/demo/` (a no-attack text and a refusal request).

## Tests

```powershell
.venv\Scripts\python.exe -m pytest -q          # offline: fake LLMs, no API key, no quota
.venv\Scripts\python.exe -m pytest -m llm      # live Groq tests (needs the key and chroma_db/)
```

Data and index tests skip themselves when `data/attack/` or `chroma_db/` is missing.

## Evaluation

```powershell
.venv\Scripts\python.exe -m eval.run_eval --rows 20                  # recall@k, B1, B2, B3; asks before using Groq quota
.venv\Scripts\python.exe -m eval.recall_at_k                         # retrieval only, no LLM
.venv\Scripts\python.exe -m eval.run_cisa                            # full graph on the CISA excerpts, scored against truth files
.venv\Scripts\python.exe -m eval.planted_errors --limit 5            # Validator catch rates on planted errors
.venv\Scripts\python.exe -m eval.per_technique eval\results\eval_<timestamp>.json   # worst techniques by recall
.venv\Scripts\python.exe -m eval.llm_judge                           # LLM-as-judge with a different model
```

Compared systems:

- **B1**: retrieval top-1, no LLM.
- **B2**: one LLM agent with the retrieval tool, no graph and no Validator.
- **B3**: the full multi-agent graph.

Metrics (`eval/metrics.py`): precision, recall and F1 at the exact and parent-technique level; hallucinated-ID rate before the Validator (Mapper proposals) and after it (accepted mappings); and evidence validity, the share of accepted quotes found in the source text. B2 has no Validator and no quotes, so it reports only the "before" rate.

Every run asks for confirmation before using Groq quota (skip with `--yes`), can be capped with `--max-calls`, and saves its numbers with the exact command to `eval/results/`.

Sharding: `--offset N --rows M` runs rows N to N+M-1 of the test split in the fixed file order, so several people can each run a shard on their own Groq key. Merge the shard files into one result:

```powershell
.venv\Scripts\python.exe -m eval.merge_results (Get-ChildItem eval\results\shard_*.json).FullName
```

On Linux/macOS: `python -m eval.merge_results eval/results/shard_*.json`.

## Results

The result files cited in the report are in `eval/results/`:

| File | Contents |
|---|---|
| `dataset_20261204-013556.json` | Labeled dataset build: counts per filter and the dev/test split |
| `eval_20261204-084257.json` | Retrieval recall@k and B1 on the full test split (2,794 rows) |
| `merged_20261205-000146.json` | B1, B2 and B3 on 20 test rows, merged from shards |
| `per_technique_20261204-090607.json` | Worst techniques by recall for B1, from the file above |
| `cisa_20261205-011547.json` | Full graph on the five CISA excerpts, scored against the advisories' own technique lists |
| `planted_errors_20261205-005944-653048.json` | Validator catch rate on planted errors |
| `judge_20261205-032009.json` | LLM-as-judge faithfulness, context precision and answer relevance |

Headline numbers from `merged_20261205-000146.json` (20 test rows, micro-averaged):

| System | Exact F1 | Parent F1 | Hallucinated IDs (final) |
|---|---|---|---|
| B1 retrieval top-1 | 0.35 | 0.40 | 0 of 20 |
| B2 single agent | 0.68 | 0.78 | 1 of 21 |
| B3 full graph | 0.53 | 0.65 | 0 of 14 |

B3 trades recall for precision: every accepted B3 quote was found in the source text (14 of 14), and the Validator leaves unmapped any behavior it cannot verify.

## Project structure

```
multiagent-ttp-mapper/
  src/attack_mapper/       core package
    agents/                one node per agent, plus the shared tool loop and structured output helpers
    prompts/               one system prompt per agent
    rag/                   STIX loader, index builder and retrieval tools
    tools/                 custom tools: IOC extractor, ATT&CK ID index and validator, quote checker
    utils/                 message printing and console helpers
    config.py  llm.py  state.py  graph.py  run.py  cli.py
  app/                     Streamlit chat app
  demo/                    terminal demo (six scenarios)
  eval/                    dataset builder, baselines, metrics, evaluation runners, LLM judge
    data/labeled.jsonl     labeled procedure examples (dev/test split)
    results/               result files cited in the report
  data/
    cisa/                  CISA advisory excerpts with truth files and sources
    demo/                  no-attack text and refusal request
  scripts/                 ATT&CK download and chat model smoke test
  tests/                   offline unit and integration tests
  docs/                    architecture, development notes, rubric map
  .env.example  requirements.txt  pyproject.toml
```

## APIs and cost

| Service | Used for | Cost |
|---|---|---|
| Groq API, model `openai/gpt-oss-20b` | all chat LLM calls | free tier (8,000 tokens per minute limit); no paid quota used |
| Groq API, judge model (see `docs/development_notes.md`) | LLM-as-judge evaluation only | free tier |
| Local `BAAI/bge-small-en-v1.5` (sentence-transformers, CPU) | embeddings for the vector index | free, runs locally; downloaded once from Hugging Face |
| GitHub (raw.githubusercontent.com) | ATT&CK STIX download | free |

Total cost: $0. Report text is sent to Groq for the LLM calls. LLM responses are cached in plain text in `llm_cache/` (not committed); set `LLM_CACHE=0` to turn the cache off.

## Attribution

- MITRE ATT&CK Enterprise, STIX 2.1 release 20.1, from https://github.com/mitre-attack/attack-stix-data. © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation (https://attack.mitre.org/resources/legal-and-branding/terms-of-use/). Unofficial project, not affiliated with or endorsed by MITRE.
- CISA cybersecurity advisories AA23-136A, AA24-109A, AA23-061A, AA23-320A and AA24-131A (https://www.cisa.gov), US government works, used for the demo excerpts in `data/cisa/`.
- Course reference: the COE548 course repository https://github.com/samer-saabjr/COE549 (LangChain scripts and LangGraph notebooks), used as a reference for LangChain and LangGraph patterns.
- Libraries (pinned in `requirements.txt`): LangGraph, LangChain (core, langchain-groq, langchain-community, langchain-huggingface), sentence-transformers, transformers, ChromaDB, Pydantic, tenacity, python-dotenv, SQLAlchemy, Streamlit, pytest.
- Embedding model `BAAI/bge-small-en-v1.5` by the Beijing Academy of Artificial Intelligence (MIT license).

AI coding assistants were used during development; all code was reviewed, tested and committed by the team members.
