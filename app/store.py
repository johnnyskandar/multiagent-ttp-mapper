"""Chat metadata store for the app: one JSON file, app_data/chats.json (gitignored).

A chat's id is its LangGraph thread_id. The graph state itself lives in the MemorySaver of
the running process (run.GRAPH), so it is lost on restart. The store keeps what the UI needs
to show an old chat again: the report, the final report, follow-up Q&A and the run traces.

live_this_session is True only for chats created by the current process. When a new process
opens the store, every chat from an earlier process is marked not live: its checkpoint is
gone, so the app shows it read-only (no follow-up questions).

Writes are atomic: a temp file in the same folder, then os.replace.
"""

import json
import os
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from attack_mapper import config

DEFAULT_PATH: Path = config.PROJECT_ROOT / "app_data" / "chats.json"
# One id per Python process; chats created with another id come from an earlier process.
PROCESS_ID: str = uuid.uuid4().hex


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Trace(BaseModel):
    """What happened during one graph run, for the "Under the hood" tabs."""

    events: list[list[Any]] = Field(default_factory=list)  # ["node", name, keys] / ["route", ...] / ["error", msg]
    messages: list[dict] = Field(default_factory=list)  # langchain messages_to_dict of this run only
    duration_s: float = 0.0


class FollowUpTurn(BaseModel):
    """One question and reply. kind: "followup" (graph follow-up on a report), "question" (the
    graph's question node, app mode), "security" (assistant answer outside the graph),
    "greeting", "off_topic" or "attack" (fixed replies, no LLM)."""

    kind: str = "followup"
    question: str
    answer: str | None = None
    cited_technique_ids: list[str] = Field(default_factory=list)
    status: str = "running"
    error: str | None = None
    created_at: str = Field(default_factory=now_iso)
    trace: Trace | None = None


class Chat(BaseModel):
    id: str  # = LangGraph thread_id for report chats
    title: str
    # "report": a threat report analysis (graph thread); "assistant": questions and answers only,
    # kept entirely in this store, so it stays usable after a restart.
    kind: str = "report"
    created_at: str = Field(default_factory=now_iso)
    status: str = "running"
    source: str | None = None  # sample file name, or None for pasted text
    report_text: str = ""
    final_report: dict | None = None  # FinalReport.model_dump(mode="json")
    error: str | None = None
    force_bad_mapping: bool = False
    followups: list[FollowUpTurn] = Field(default_factory=list)
    trace: Trace | None = None
    live_this_session: bool = True
    process_id: str = PROCESS_ID


class ChatStore:
    """Thread-safe JSON store of Chat records. Never raises on a corrupt file: it is moved
    aside to chats.json.corrupt and the store starts empty."""

    def __init__(self, path: Path | str | None = None, process_id: str = PROCESS_ID):
        self.path = Path(path or os.getenv("APP_CHATS_PATH") or DEFAULT_PATH)
        self.process_id = process_id
        self._lock = threading.Lock()
        self._chats: dict[str, Chat] = self._load()
        stale = [c for c in self._chats.values() if c.live_this_session and c.process_id != process_id]
        for chat in stale:
            chat.live_this_session = False
        if stale:
            self._write()

    # reading ---------------------------------------------------------------

    def _load(self) -> dict[str, Chat]:
        if not self.path.exists():
            return {}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            chats = [Chat.model_validate(c) for c in raw.get("chats", [])]
        except (ValueError, TypeError, AttributeError):
            self.path.replace(self.path.with_name(self.path.name + ".corrupt"))
            return {}
        return {c.id: c for c in chats}

    def list(self) -> list[Chat]:
        """All chats, newest first."""
        with self._lock:
            return sorted(self._chats.values(), key=lambda c: c.created_at, reverse=True)

    def get(self, chat_id: str | None) -> Chat | None:
        with self._lock:
            chat = self._chats.get(chat_id or "")
            return chat.model_copy(deep=True) if chat else None

    def is_live(self, chat: Chat) -> bool:
        """True when the chat's graph checkpoint exists in this process."""
        return chat.live_this_session and chat.process_id == self.process_id

    # writing ---------------------------------------------------------------

    def _write(self) -> None:
        payload = {"version": 1, "chats": [c.model_dump(mode="json") for c in self._chats.values()]}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".chats-", suffix=".tmp", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=1)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def create(
        self,
        report_text: str,
        title: str,
        source: str | None = None,
        force_bad_mapping: bool = False,
        kind: str = "report",
    ) -> Chat:
        chat = Chat(
            id=f"chat-{uuid.uuid4().hex[:12]}",
            title=title,
            kind=kind,
            status="running" if kind == "report" else "assistant",
            source=source,
            report_text=report_text,
            force_bad_mapping=force_bad_mapping,
            process_id=self.process_id,
        )
        with self._lock:
            self._chats[chat.id] = chat
            self._write()
        return chat.model_copy(deep=True)

    def save(self, chat: Chat) -> None:
        """Insert or replace a chat record."""
        with self._lock:
            self._chats[chat.id] = chat.model_copy(deep=True)
            self._write()

    def update(self, chat_id: str, **fields: Any) -> Chat | None:
        """Set some fields of a chat. Returns the updated chat, or None if it does not exist."""
        with self._lock:
            chat = self._chats.get(chat_id)
            if chat is None:
                return None
            updated = Chat.model_validate({**chat.model_dump(), **fields})
            self._chats[chat_id] = updated
            self._write()
            return updated.model_copy(deep=True)

    def add_followup(self, chat_id: str, turn: FollowUpTurn) -> Chat | None:
        chat = self.get(chat_id)
        if chat is None:
            return None
        return self.update(chat_id, followups=[*(t.model_dump() for t in chat.followups), turn.model_dump()])

    def delete(self, chat_id: str) -> bool:
        with self._lock:
            if self._chats.pop(chat_id, None) is None:
                return False
            self._write()
            return True
