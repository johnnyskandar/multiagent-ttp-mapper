import pytest

from attack_mapper import config
from attack_mapper.run import InputError, prepare_report_text, run_report
from attack_mapper.state import Status

REPORT = "The actor emailed staff a Word file containing a malicious macro to gain initial access."


def test_rejects_empty_and_short_input():
    with pytest.raises(InputError):
        prepare_report_text("   ")
    with pytest.raises(InputError):
        prepare_report_text("too short")


def test_truncates_long_input_and_keeps_text_raw(capsys):
    raw = "  Line one.\r\n" + "x" * (config.MAX_REPORT_CHARS + 100)
    out = prepare_report_text(raw)
    assert len(out) == config.MAX_REPORT_CHARS
    assert out.startswith("  Line one.\r\n")  # unmodified, no stripping or normalizing
    assert "WARNING" in capsys.readouterr().out


def test_new_report_on_same_thread_resets_per_run_fields():
    first = run_report(REPORT, "run-test-1")
    second = run_report(REPORT, "run-test-1")
    assert first.status is Status.COMPLETE
    assert len(second.accepted_mappings) == len(first.accepted_mappings)  # no accumulation
    assert len(second.messages) > len(first.messages)  # audit log keeps growing


def test_follow_up_needs_a_finished_report_on_the_thread():
    with pytest.raises(InputError):
        run_report("", "run-test-unknown-thread", follow_up="What mitigations apply?")
    run_report(REPORT, "run-test-2")
    state = run_report("", "run-test-2", follow_up="What mitigations apply?")
    assert state.followup_answer is not None and state.follow_up_question is None
    assert state.report_text == REPORT


def test_force_bad_mapping_reaches_the_mapper_and_stream_prints_nodes(capsys):
    state = run_report(REPORT, "run-test-3", force_bad_mapping=True, stream=True)
    assert any(m.name == "mapper" and "force_bad_mapping" in m.content for m in state.messages)
    out = capsys.readouterr().out
    for node in ("extractor", "mapper", "validator", "advisor"):
        assert f"[node] {node}" in out
