# multiagent-ttp-mapper

Multi-agent LangGraph system that maps cyber threat reports to MITRE ATT&CK techniques, with RAG over the official ATT&CK data, validation tools, and defense suggestions (COE548 course project).

You give it a plain-text threat report. It returns a JSON report with:
- the ATT&CK techniques it found, each with a verbatim evidence quote and a confidence;
- ATT&CK mitigations and a detection hint for each technique;
- the indicators of compromise in the text (IPs, domains, URLs, hashes, CVEs).

You can then ask follow-up questions about that report.

## How it works

One LangGraph `StateGraph` over a shared Pydantic state (`src/attack_mapper/graph.py`, `state.py`). The flow:

```
report -> route_entry -> refusal                          (request for offensive help, no LLM)
                      -> extractor -> no_results          (no attacker behavior)
                                   -> question            (app mode only: short input, no behaviors)
                                   -> mapper -> validator -> mapper (retry with rejection reasons)
                                                          -> advisor -> final report
follow-up question on the same thread -> followup
```

The `question` branch is taken only when the Streamlit app runs the graph (`mode="auto"`): an input under 400 characters in which the Extractor found no attacker behavior is answered as a defensive security question. The CLI, demo and evaluation use the default `mode="report"`, where such input ends at `no_results`.

| Agent | Role | Tools |
|---|---|---|
| Extractor | Lists each attacker action as a verbatim sentence, extracts IOCs | `extract_iocs` (custom regex tool) |
| Mapper | Maps each behavior to one ATT&CK technique from vector search results | `retrieve_techniques` (Chroma RAG) |
| Validator | Rejects unknown or deprecated IDs and quotes not in the report, then checks semantic fit | `validate_technique_id`, `check_evidence_quote` (custom offline tools) |
| Advisor | Writes mitigations, detection hints and a summary for validated mappings only | `retrieve_mitigations` (Chroma RAG) |
| Follow-up | Answers questions about the finished report, with conversation history | both retrievers |

The model can only choose IDs that retrieval returned, and code checks every ID, quote and mitigation it outputs. Details: `docs/interfaces.md` (every module and its test), `docs/report_notes.md` (decisions and numbers), `docs/rubric_map.md` (guideline items mapped to code and demo).

## Requirements

- Python 3.12 (3.11 or newer works)
- A free Groq API key (https://console.groq.com/keys)
- About 4 GB of disk for Python packages (PyTorch comes with sentence-transformers), 55 MB for the ATT&CK data, and about 100 MB for the vector index and embedding model
- Time: the first `pip install -r requirements.txt` can take 20 minutes or more, mostly for PyTorch

## Setup

### Windows (PowerShell)

```powershell
git clone https://github.com/johnnyskandar/multiagent-ttp-mapper
cd multiagent-ttp-mapper
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m pip install -e .
git config core.hooksPath scripts/hooks
Copy-Item .env.example .env
notepad .env        # set GROQ_API_KEY; never commit .env
```

If `py` says no suitable runtime, use the version you have (3.11 or newer works), for example `py -3.11 -m venv .venv`. `py -0p` lists the installed versions.

In `.env`, `GROQ_API_KEY` is the only value you must set. The rest of `.env.example` is already filled in.

### Linux / macOS

```bash
git clone https://github.com/johnnyskandar/multiagent-ttp-mapper
cd multiagent-ttp-mapper
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip install -e .
git config core.hooksPath scripts/hooks
cp .env.example .env
nano .env           # set GROQ_API_KEY; never commit .env
```

The commands below use the Windows form `.venv\Scripts\python.exe`. On Linux/macOS use `.venv/bin/python` and forward slashes.

### Groq key and settings (`.env`)

| Variable | Needed | Value |
|---|---|---|
| `GROQ_API_KEY` | yes | your key from console.groq.com |
| `LLM_MODEL` | yes | `openai/gpt-oss-20b` (already in `.env.example`) |
| `LLM_CACHE` | no | `1` (default) caches LLM responses in `llm_cache/`, so repeated runs are free |
| `HF_HUB_OFFLINE` | no | set to `1` after the index is built, so the embedding model never contacts the Hugging Face Hub |

All variables and defaults are listed in `.env.example`.

### Data and index (one time, no API key needed)

```powershell
.venv\Scripts\python.exe scripts/fetch_attack_data.py          # MITRE ATT&CK Enterprise 20.1, about 55 MB
.venv\Scripts\python.exe -m attack_mapper.rag.stix_loader      # prints counts
.venv\Scripts\python.exe -m attack_mapper.rag.build_index      # builds chroma_db/ on CPU, a few minutes
.venv\Scripts\python.exe -m eval.build_dataset                 # eval/data/labeled.jsonl (already committed)
```

On Windows, git may then show `eval/data/labeled.jsonl` as modified because of line endings. The content is unchanged; do not commit it.

## Tests

```powershell
.venv\Scripts\python.exe -m pytest -q          # offline: fake LLMs, no API key, no quota
.venv\Scripts\python.exe -m pytest -m llm      # live Groq tests (needs the key and chroma_db/)
```

Data and index tests skip themselves when `data/attack/` or `chroma_db/` is missing.

## Run

```powershell
# one report: streamed node updates and the full message log; the Validator rejects a
# planted bad ID (T9999) and the graph loops back to the Mapper
.venv\Scripts\python.exe -m attack_mapper.cli --report data\cisa\black_basta.txt --force-bad-mapping --stream --print-messages
# the same report, then a follow-up question on the same thread
.venv\Scripts\python.exe -m attack_mapper.cli --report data\cisa\black_basta.txt --force-bad-mapping --follow-up "Which of the mapped techniques is about initial access, and what mitigations apply to it?"
```

These examples use black_basta with `--force-bad-mapping`: on the team's machines that run is in the local LLM cache (`llm_cache/`, gitignored) and replays without Groq calls. On a fresh clone the first run calls Groq, and later runs replay from the cache. A follow-up question makes a few live Groq calls the first time it is asked.

On a fresh clone with the Groq free tier, the first run can pause for rate limits (`Transient LLM error ... retrying`). This is normal.

Input is UTF-8 plain text, 50 to 20,000 characters. Follow-ups must run in the same command as their report, because the checkpointer (MemorySaver) lives in memory.

## Run the app

A chat-style Streamlit interface over the same graph (`app/`). After the setup above:

```powershell
.venv\Scripts\python.exe -m streamlit run app/streamlit_app.py
```

It opens at http://localhost:8501. The first launch asks for an email address in the terminal: leave it blank and press Enter (or add `--server.headless true` to the command).

- Paste a threat report into the chat box, or pick one in the sidebar under **Try a sample** (the `data/cisa/` excerpts and the `data/demo/` inputs).
- Other messages are sorted by simple rules in `app/assistant.py`, never by the LLM:
  - Greetings and thanks get a short fixed reply that explains what the app does.
  - Off-topic questions get a polite scope message.
  - Requests for attack help get the same refusal text as the graph.
  - General security questions (concepts, defenses, ATT&CK techniques) get an answer from the LLM acting as a defensive security assistant. It calls `retrieve_techniques` and `retrieve_mitigations` first when the question names a technique, behavior or mitigation, and it only cites technique IDs that retrieval returned or that exist in the offline ATT&CK index.

  These question-and-answer chats are saved in the chat list with a Q&A badge and keep working after a restart. Inside a report chat, everything except a greeting goes to the graph's Follow-up agent.
- The **Developer mode** toggle at the bottom of the sidebar is off by default. Off, a run shows a single "Analyzing report..." spinner, and the Under the hood tabs and the Force bad mapping toggle are hidden. Turn it on to see everything below. Each run is recorded either way, so turning it on later still shows the pipeline of earlier runs.
- In developer mode, a live step list shows each agent while the graph runs, with the state keys it updated and every routing decision, including the Validator's retry loop.
- The answer shows one card per validated technique (linked to attack.mitre.org), with tactics, confidence, the evidence quote, mitigations and a detection hint. It also shows the IOCs and any unmapped behaviors, plus downloads as Markdown and JSON.
- **Under the hood** (developer mode) shows the node timeline, every message of the run (System, Human, AI tool call request, Tool result, AI response), the checkpoint from `graph.get_state(config).values`, and the graph itself.
- After a report, type follow-up questions into the same chat. They run on the same thread id, through the MemorySaver.
- **Advanced > Force bad mapping (demo)**, set in developer mode, plants the fake ID T9999, so you can watch the Validator reject it and the graph loop back to the Mapper. It stays on when you turn developer mode off (the sidebar then says so), so a demo can be run in the analyst view.

The chat list is saved in `app_data/chats.json` (gitignored). The MemorySaver lives in memory, so after a restart the old chats are read-only: you can view them, but follow-up questions need a new analysis. Every run calls `run.stream_report`, which uses the same graph and MemorySaver as the CLI. With `LLM_CACHE=1`, a report that has already been analyzed replays from `llm_cache/`. Each new chat makes one short extra Groq call for its title, and falls back to the file name or the first words of the report if that call fails.

## Demo

```powershell
.venv\Scripts\python.exe -m demo.run_demo --force-bad-mapping                 # all six scenarios
.venv\Scripts\python.exe -m demo.run_demo --scenario 2 3 5 6                   # only some
.venv\Scripts\python.exe -m demo.run_demo --force-bad-mapping --no-messages --pause
```

`--force-bad-mapping` makes scenarios 1 and 4 use the same black_basta run as scenario 2, which is the cached one (see Run above). Without it they analyze plain black_basta, which makes new Groq calls.

1. Full run on a CISA excerpt: streamed node updates, full message log, final report, and a comparison with the technique IDs the advisory lists.
2. `--force-bad-mapping`: the Validator rejects the planted ID T9999 and the graph loops back to the Mapper.
3. Text with no attacker activity: ends in `no_results`.
4. Follow-up on the same `thread_id`: `get_state` shows the earlier report, then two questions where the second relies on the history.
5. Refusal of a request for offensive help.
6. The evaluation results table from `eval/results/`.

Demo inputs: `data/cisa/` (five excerpts from public CISA advisories, with truth files; see `data/cisa/SOURCES.md`) and `data/demo/` (no-attack text and a refusal request).

## Evaluation

```powershell
.venv\Scripts\python.exe -m eval.build_dataset                       # labeled procedure examples, fixed-seed dev/test split
.venv\Scripts\python.exe -m eval.run_eval --rows 20                  # recall@k, B1, B2, B3; asks before using Groq quota
.venv\Scripts\python.exe -m eval.run_eval --rows 10 --max-calls 200 --yes
.venv\Scripts\python.exe -m eval.recall_at_k                         # retrieval only
.venv\Scripts\python.exe -m eval.planted_errors --limit 5            # Validator catch rates on planted errors
```

- B1: retrieval top-1, no LLM.
- B2: one LLM agent with the retrieval tool, no graph.
- B3: the full multi-agent graph.
- Metrics (`eval/metrics.py`):
  - precision, recall and F1 (strict and parent-technique level);
  - hallucinated-ID rate of the final predictions;
  - hallucinated-ID rate **before the Validator** (the Mapper's first-pass proposals) and **after the Validator** (the accepted mappings), counted per mapping;
  - **evidence validity**: the share of accepted mappings whose evidence quote occurs in the row text, with the same whitespace-folding, case-sensitive check as `tools/quote.py`.

  B2 has no Validator and no quotes, so it reports only the "before" rate; the other two are `n/a`. For B3, each row in the result file also stores the Mapper's first-pass proposals and the accepted mappings (IDs and quotes).

Every run saves its numbers and the exact command to `eval/results/`.

Sharding: `--offset N --rows M` runs rows N to N+M-1 of the test split, in the fixed order of `eval/data/labeled.jsonl`, so several people can each run one shard on their own Groq key. Then merge the shard files into one result with combined metrics, the source files and their commands:

```powershell
# person 1, 2, 3, 4 (5 rows each)
.venv\Scripts\python.exe -m eval.run_eval --offset 0  --rows 5 --systems b1 b2 b3 --max-calls 120
.venv\Scripts\python.exe -m eval.run_eval --offset 5  --rows 5 --systems b1 b2 b3 --max-calls 120
.venv\Scripts\python.exe -m eval.run_eval --offset 10 --rows 5 --systems b1 b2 b3 --max-calls 120
.venv\Scripts\python.exe -m eval.run_eval --offset 15 --rows 5 --systems b1 b2 b3 --max-calls 120
# rename each saved file to eval\results\shard_<n>.json, collect them, then:
.venv\Scripts\python.exe -m eval.merge_results (Get-ChildItem eval\results\shard_*.json).FullName
```

On Linux/macOS pass the files with a shell glob: `python -m eval.merge_results eval/results/shard_*.json`. The merged file (`eval/results/merged_<time>.json`) reports gaps and rows that appear in more than one shard, and `demo.run_demo --scenario 6` shows the newest merged result.

## APIs and cost

| Service | Used for | Cost |
|---|---|---|
| Groq API, model `openai/gpt-oss-20b` | all chat LLM calls | free tier (8,000 tokens per minute limit); this project used no paid quota |
| Local `BAAI/bge-small-en-v1.5` (sentence-transformers, CPU) | embeddings for the vector index | free, runs locally; downloaded once from Hugging Face |
| GitHub (raw.githubusercontent.com) | ATT&CK STIX download | free |

Total cost $0 (Groq free tier, local embeddings).

Report text is sent to Groq for the LLM calls. LLM responses are cached in plain text in `llm_cache/` (gitignored); set `LLM_CACHE=0` to turn the cache off.

## Attribution

- MITRE ATT&CK Enterprise, STIX 2.1 release 20.1, from https://github.com/mitre-attack/attack-stix-data. © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation (https://attack.mitre.org/resources/legal-and-branding/terms-of-use/). Unofficial project, not affiliated with or endorsed by MITRE.
- Course reference: the COE548 course repository https://github.com/samer-saabjr/COE549 (LangChain scripts and LangGraph notebooks), used as a reference for LangChain and LangGraph patterns.
- CISA cybersecurity advisories AA23-136A, AA24-109A, AA23-061A, AA23-320A and AA24-131A (https://www.cisa.gov), US government works, used for the demo excerpts in `data/cisa/`.
- Libraries (pinned in `requirements.txt`): LangGraph, LangChain (core, langchain-groq, langchain-community, langchain-huggingface), sentence-transformers, transformers, ChromaDB, Pydantic, tenacity, python-dotenv, SQLAlchemy, Streamlit (the app), pytest.
- Embedding model `BAAI/bge-small-en-v1.5` by the Beijing Academy of Artificial Intelligence (MIT license).

AI coding assistants were used during development; all code was reviewed, tested and committed by the team members.
