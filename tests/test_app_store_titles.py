"""app/store.py and app/titles.py, offline (fakes only, zero Groq calls)."""

import json

import pytest
from langchain_core.messages import AIMessage

from app import titles
from app.store import Chat, ChatStore, FollowUpTurn, Trace
from attack_mapper.llm import ConfigError

REPORT = "Black Basta affiliates primarily use spearphishing to obtain initial access. They also used Qakbot."


# store -------------------------------------------------------------------------


def test_create_list_get_update_delete(tmp_path):
    store = ChatStore(tmp_path / "chats.json", process_id="p1")
    first = store.create(REPORT, "First", source="black_basta")
    second = store.create("Another report text that is long enough for the app.", "Second")
    assert [c.id for c in store.list()][0] in (first.id, second.id)
    assert store.list()[0].created_at >= store.list()[1].created_at  # newest first

    store.update(first.id, status="complete", final_report={"entries": [], "summary": "s"})
    got = store.get(first.id)
    assert got.status == "complete" and got.final_report["summary"] == "s"
    assert store.is_live(got)

    store.add_followup(first.id, FollowUpTurn(question="Q?", answer="A.", cited_technique_ids=["T1566"]))
    assert store.get(first.id).followups[0].cited_technique_ids == ["T1566"]

    assert store.delete(second.id) and not store.delete(second.id)
    assert store.get(second.id) is None and len(store.list()) == 1


def test_get_returns_a_copy(tmp_path):
    store = ChatStore(tmp_path / "chats.json", process_id="p1")
    chat = store.create(REPORT, "T")
    got = store.get(chat.id)
    got.title = "changed"
    assert store.get(chat.id).title == "T"


def test_persists_and_marks_chats_from_an_earlier_process_read_only(tmp_path):
    path = tmp_path / "chats.json"
    old = ChatStore(path, process_id="old")
    chat = old.create(REPORT, "Old chat")
    old.update(chat.id, trace=Trace(events=[["node", "extractor", ["behaviors"]]], messages=[]).model_dump())
    assert json.loads(path.read_text(encoding="utf-8"))["chats"][0]["live_this_session"] is True

    new = ChatStore(path, process_id="new")
    restored = new.get(chat.id)
    assert restored.title == "Old chat" and restored.report_text == REPORT
    assert restored.trace.events[0] == ["node", "extractor", ["behaviors"]]
    assert restored.live_this_session is False and not new.is_live(restored)
    assert json.loads(path.read_text(encoding="utf-8"))["chats"][0]["live_this_session"] is False
    assert new.is_live(new.create(REPORT, "Fresh"))


def test_atomic_write_leaves_no_temp_files(tmp_path):
    store = ChatStore(tmp_path / "chats.json", process_id="p1")
    for i in range(5):
        store.create(REPORT, f"Chat {i}")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["chats.json"]
    assert len(json.loads((tmp_path / "chats.json").read_text(encoding="utf-8"))["chats"]) == 5


def test_corrupt_file_is_moved_aside(tmp_path):
    path = tmp_path / "chats.json"
    path.write_text("{not json", encoding="utf-8")
    store = ChatStore(path, process_id="p1")
    assert store.list() == []
    assert (tmp_path / "chats.json.corrupt").exists()


def test_assistant_chats_and_turn_kinds(tmp_path):
    store = ChatStore(tmp_path / "chats.json", process_id="p1")
    chat = store.create("", "What is zero trust", kind="assistant")
    assert chat.kind == "assistant" and chat.status == "assistant" and chat.report_text == ""
    store.add_followup(chat.id, FollowUpTurn(kind="greeting", question="hi", answer="Hi!", status="complete"))
    assert store.get(chat.id).followups[0].kind == "greeting"
    # records written before these fields existed load as report chats and follow-up turns
    old = Chat.model_validate({"id": "c", "title": "t", "followups": [{"question": "q"}]})
    assert old.kind == "report" and old.followups[0].kind == "followup"


def test_chat_round_trips_through_json():
    chat = Chat(id="chat-1", title="t", followups=[FollowUpTurn(question="q")])
    assert Chat.model_validate_json(chat.model_dump_json()) == chat


# titles ------------------------------------------------------------------------


class _FakeTitleLLM:
    def __init__(self, title: str):
        self.title = title
        self.calls = 0

    def with_structured_output(self, schema, **kwargs):
        return self

    def invoke(self, messages):
        self.calls += 1
        parsed = titles.ChatTitle(title=self.title)
        return {"raw": AIMessage(content=parsed.model_dump_json()), "parsed": parsed, "parsing_error": None}


@pytest.fixture(autouse=True)
def _clear_title_cache():
    titles._CACHE.clear()


def test_make_title_uses_the_model_and_caches(monkeypatch):
    fake = _FakeTitleLLM('"Black Basta spearphishing and Qakbot initial access campaign."')
    monkeypatch.setattr(titles, "get_llm", lambda *a, **k: fake)
    assert titles.make_title(REPORT) == "Black Basta spearphishing and Qakbot initial"
    assert titles.make_title(REPORT) == "Black Basta spearphishing and Qakbot initial"
    assert fake.calls == 1


def test_make_title_falls_back_to_source_name_on_error(monkeypatch):
    def no_key(*a, **k):
        raise ConfigError("GROQ_API_KEY is not set.")

    monkeypatch.setattr(titles, "get_llm", no_key)
    assert titles.make_title(REPORT, source="black_basta") == "Black Basta"


def test_make_title_falls_back_to_first_sentence_words(monkeypatch):
    def rate_limited(*a, **k):
        raise RuntimeError("429")

    monkeypatch.setattr(titles, "get_llm", rate_limited)
    assert titles.make_title(REPORT) == "Black Basta affiliates primarily use spearphishing"
    assert titles.make_title("") == "Untitled analysis"


def test_make_title_falls_back_on_empty_model_title(monkeypatch):
    monkeypatch.setattr(titles, "get_llm", lambda *a, **k: _FakeTitleLLM("  ...  "))
    assert titles.make_title("Ransomware hit the hospital. More text here.") == "Ransomware hit the hospital"
