# multiagent-ttp-mapper
Multi-agent LangGraph system that maps cyber threat reports to MITRE ATT&amp;CK techniques, with RAG, validation tools, and defense suggestions.

## Setup (Windows PowerShell)

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
git config core.hooksPath scripts/hooks   # strips Co-authored-by lines from commit messages
Copy-Item .env.example .env               # then fill in your own values, never commit .env
```

Data, index, tests and CLI commands: see [docs/interfaces.md](docs/interfaces.md).
