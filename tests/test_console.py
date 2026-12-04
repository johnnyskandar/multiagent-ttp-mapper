"""UTF-8 console setup for the CLIs (Windows cp1252 consoles raised UnicodeEncodeError)."""

import io
import sys

import pytest

from attack_mapper import config
from attack_mapper.utils.console import use_utf8_console

CLIS = [
    "src/attack_mapper/cli.py", "demo/run_demo.py", "eval/build_dataset.py", "eval/per_technique.py",
    "eval/planted_errors.py", "eval/recall_at_k.py", "eval/run_cisa.py", "eval/run_eval.py",
    "eval/merge_results.py",
]


def test_cp1252_stream_becomes_utf8(monkeypatch):
    before = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", errors="strict")
    with pytest.raises(UnicodeEncodeError):
        before.write("non‑breaking")
    stream = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", errors="strict")
    monkeypatch.setattr(sys, "stdout", stream)
    use_utf8_console()
    print("non‑breaking hyphen")
    sys.stdout.flush()
    assert stream.buffer.getvalue().decode("utf-8").rstrip("\r\n") == "non‑breaking hyphen"


def test_streams_without_reconfigure_are_left_alone(monkeypatch):
    plain = io.StringIO()
    monkeypatch.setattr(sys, "stdout", plain)
    use_utf8_console()  # no error
    assert sys.stdout is plain


@pytest.mark.parametrize("path", CLIS)
def test_every_cli_sets_up_the_console_at_startup(path):
    source = (config.PROJECT_ROOT / path).read_text(encoding="utf-8")
    main_block = source.split('if __name__ == "__main__":', 1)[1]
    assert "use_utf8_console()" in main_block
