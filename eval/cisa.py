"""Load the demo inputs in data/cisa/ and data/demo/.

OWNER: P4. Used by demo/run_demo.py and eval/run_eval.py.

Input files start with metadata lines that begin with "# " (source URL, advisory title).
They are stripped here so only the report text goes to run_report(). The text itself is
otherwise returned unchanged, so evidence quotes still match it verbatim.
"""

import json
from dataclasses import dataclass, field
from pathlib import Path

from attack_mapper import config

TRUTH_SUFFIX = ".truth.json"


@dataclass(frozen=True)
class DemoReport:
    name: str
    path: Path
    text: str
    metadata: list[str] = field(default_factory=list)
    source: str | None = None
    gold_ids: list[str] = field(default_factory=list)


def split_header(raw: str) -> tuple[list[str], str]:
    """Return (metadata lines without the "# " prefix, report text)."""
    lines = raw.splitlines()
    meta: list[str] = []
    i = 0
    while i < len(lines) and (lines[i].startswith("# ") or lines[i].strip() == "#"):
        meta.append(lines[i][2:].strip())
        i += 1
    while i < len(lines) and not lines[i].strip():
        i += 1
    return meta, "\n".join(lines[i:]).strip() + "\n"


def load_report(path: Path | str) -> DemoReport:
    """Read one demo input and its truth file when there is one."""
    path = Path(path)
    meta, text = split_header(path.read_text(encoding="utf-8"))
    truth_path = path.with_name(path.stem + TRUTH_SUFFIX)
    gold: list[str] = []
    source = next((m.split(":", 1)[1].strip() for m in meta if m.lower().startswith("source:")), None)
    if truth_path.exists():
        truth = json.loads(truth_path.read_text(encoding="utf-8"))
        gold = [str(t).upper() for t in truth.get("technique_ids", [])]
        source = truth.get("source", source)
    return DemoReport(name=path.stem, path=path, text=text, metadata=meta, source=source, gold_ids=gold)


def cisa_reports(directory: Path | None = None) -> list[DemoReport]:
    """Every data/cisa/*.txt excerpt, sorted by file name."""
    directory = directory or config.CISA_DIR
    return [load_report(p) for p in sorted(Path(directory).glob("*.txt"))]


def demo_input(name: str) -> DemoReport:
    """A data/demo/ input by stem, for example "no_attack" or "refusal"."""
    return load_report(config.DEMO_DATA_DIR / f"{name}.txt")
