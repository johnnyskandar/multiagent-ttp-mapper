"""Central configuration: environment variables, constants, and project paths.

All paths are built from the project root so the repo works from any clone location.
"""

import os
from pathlib import Path

from dotenv import load_dotenv

# src/attack_mapper/config.py -> project root is two levels above the package dir
PROJECT_ROOT: Path = Path(__file__).resolve().parents[2]

load_dotenv(PROJECT_ROOT / ".env")


def _env_int(name: str, default: int) -> int:
    value = os.getenv(name, "").strip()
    return int(value) if value else default


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name, "").strip().lower()
    if not value:
        return default
    return value in {"1", "true", "yes", "on"}


# LLM and embeddings
LLM_PROVIDER: str = os.getenv("LLM_PROVIDER", "groq").strip().lower()
LLM_MODEL: str = os.getenv("LLM_MODEL", "").strip()
# Local sentence-transformers model, run on CPU. Empty env value falls back to the default.
EMBEDDING_MODEL: str = (os.getenv("EMBEDDING_MODEL") or "BAAI/bge-small-en-v1.5").strip()
EMBEDDING_DEVICE: str = (os.getenv("EMBEDDING_DEVICE") or "cpu").strip()
# Instruction prepended to queries only (not documents), as recommended for bge models.
# Improved hand-picked query ranks (6 of 7 at rank 1 or 2, vs 4 of 7 without); see docs/development_notes.md.
EMBEDDING_QUERY_PROMPT: str = "Represent this sentence for searching relevant passages: "
LLM_CACHE: bool = _env_bool("LLM_CACHE", True)
# gpt-oss reasoning effort on Groq: low, medium or high. Chosen by scripts/smoke_test_models.py.
LLM_REASONING_EFFORT: str = (os.getenv("LLM_REASONING_EFFORT") or "low").strip().lower()
# How reasoning text is kept out of the answer: "include_reasoning" sends include_reasoning=false,
# "reasoning_format" sends reasoning_format="hidden". Chosen by the smoke test.
LLM_HIDE_REASONING: str = "reasoning_format"
# with_structured_output method used by agents/common.structured_call. Chosen by the smoke test.
STRUCTURED_OUTPUT_METHOD: str = "json_schema"
STRUCTURED_OUTPUT_STRICT: bool = True

# Limits
MAX_REPORT_CHARS: int = _env_int("MAX_REPORT_CHARS", 20000)
MIN_REPORT_CHARS: int = 50
MAX_RETRIES: int = 2
# agents/common.with_backoff: attempts per LLM call and longest single wait in seconds.
# A Retry-After longer than the max wait is not retried (likely the daily limit).
LLM_BACKOFF_ATTEMPTS: int = _env_int("LLM_BACKOFF_ATTEMPTS", 6)
LLM_BACKOFF_MAX_WAIT: int = _env_int("LLM_BACKOFF_MAX_WAIT", 60)

# Paths
DATA_DIR: Path = PROJECT_ROOT / "data"
ATTACK_DATA_DIR: Path = DATA_DIR / "attack"
# Pinned ATT&CK Enterprise release (see data/attack/VERSION.txt after fetching)
ATTACK_VERSION: str = "20.1"
ATTACK_STIX_PATH: Path = ATTACK_DATA_DIR / f"enterprise-attack-{ATTACK_VERSION}.json"
ATTACK_VERSION_FILE: Path = ATTACK_DATA_DIR / "VERSION.txt"
CISA_DIR: Path = DATA_DIR / "cisa"
DEMO_DATA_DIR: Path = DATA_DIR / "demo"
CHROMA_DIR: Path = PROJECT_ROOT / "chroma_db"
LLM_CACHE_DIR: Path = PROJECT_ROOT / "llm_cache"
LLM_CACHE_PATH: Path = LLM_CACHE_DIR / "langchain_cache.db"
PROMPTS_DIR: Path = Path(__file__).resolve().parent / "prompts"
EVAL_DIR: Path = PROJECT_ROOT / "eval"
EVAL_DATA_DIR: Path = EVAL_DIR / "data"
EVAL_RESULTS_DIR: Path = EVAL_DIR / "results"
EVAL_RUNS_DIR: Path = EVAL_DIR / "runs"
# Full tracebacks of failed runs (run.run_report); the user only sees one error line.
ERROR_LOG_PATH: Path = Path(os.getenv("ERROR_LOG_PATH") or PROJECT_ROOT / "logs" / "errors.log")

# Chroma collection names
TECHNIQUES_COLLECTION: str = "attack_techniques"
MITIGATIONS_COLLECTION: str = "attack_mitigations"
