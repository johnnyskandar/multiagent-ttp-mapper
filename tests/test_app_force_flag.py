"""Force bad mapping keeps its value while developer mode is off (AppTest, offline fakes)."""

import json
from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parents[1] / "app" / "streamlit_app.py")


def test_force_flag_survives_developer_mode_off(tmp_path, monkeypatch):
    chats = tmp_path / "chats.json"
    monkeypatch.setenv("APP_CHATS_PATH", str(chats))

    def no_title_llm(*args, **kwargs):  # the title call must never reach Groq in tests
        raise RuntimeError("offline test")

    monkeypatch.setattr("app.titles.get_llm", no_title_llm)

    at = AppTest.from_file(APP, default_timeout=60).run()
    at.sidebar.toggle(key="dev_mode").set_value(True).run()
    at.sidebar.toggle(key="force_bad").set_value(True).run()
    at.sidebar.toggle(key="dev_mode").set_value(False).run()  # analyst view: toggle hidden
    assert not [t for t in at.sidebar.toggle if t.label.startswith("Force")]
    assert any("Force bad mapping is on" in c.value for c in at.sidebar.caption)

    names = at.sidebar.selectbox[0].options
    at.sidebar.selectbox[0].select_index(next(i for i, n in enumerate(names) if n.startswith("black basta"))).run()
    at.sidebar.button(key="run-sample").click().run()
    assert not at.exception

    stored = json.loads(chats.read_text(encoding="utf-8"))["chats"][0]
    assert stored["force_bad_mapping"] is True
    nodes = [e[1] for e in stored["trace"]["events"] if e[0] == "node"]
    assert nodes.count("mapper") == 2  # T9999 planted, rejected, retried

    at.sidebar.toggle(key="dev_mode").set_value(True).run()
    at.sidebar.toggle(key="force_bad").set_value(False).run()
    at.sidebar.toggle(key="dev_mode").set_value(False).run()
    assert not any("Force bad mapping is on" in c.value for c in at.sidebar.caption)
