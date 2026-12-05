"""Offline tests for eval/llm_judge.py with a fake judge model. No network, no Groq key."""

import json

import pytest
from langchain_core.messages import AIMessage

from attack_mapper.agents.common import RateLimitWaitTooLong
from eval import llm_budget
from eval import llm_judge
from eval.llm_judge import ContextJudgment, JudgeVerdict, find_paragraph, find_sentence

CANDIDATES = ["T1566.001", "T1204.002", "T1105", "T1059.001", "T1486"]
CISA_TEXT = (
    "Affiliates scanned the network first.\n\n"
    "Later the actor sent  phishing\nemails with attachments. Then they waited.\n\n"
    "Finally they encrypted files."
)


@pytest.fixture(autouse=True)
def tmp_ledger(tmp_path, monkeypatch):
    monkeypatch.setattr(llm_budget, "LEDGER_PATH", tmp_path / "groq_calls.jsonl")


@pytest.fixture
def inputs(tmp_path):
    merged = tmp_path / "merged_test.json"
    merged.write_text(json.dumps({"results": {"b3": {"per_row": [
        {"row_id": "u1", "query": "The actor emailed staff a malicious attachment.", "accepted": [
            {"behavior_index": 0, "technique_id": "t1566.001", "evidence_quote": "emailed staff"},
            {"behavior_index": 0, "technique_id": "T1105", "evidence_quote": "malicious attachment"},
        ]},
        {"row_id": "u2", "query": "Nothing mapped here.", "accepted": []},
    ]}}}), encoding="utf-8")
    cisa = tmp_path / "cisa_test.json"
    cisa.write_text(json.dumps({"reports": [
        {"name": "rep", "final_report": {"entries": [
            {"technique_id": "T1566.001", "technique_name": "Spearphishing Attachment",
             "evidence_quote": "the actor sent phishing emails", "mitigations": ["M1017 User Training: train staff"],
             "detection_hint": "Monitor mail attachments."},
            {"technique_id": "T1486", "technique_name": "Data Encrypted for Impact",
             "evidence_quote": "encrypted files", "mitigations": [], "detection_hint": None},
        ]}},
        {"name": "failed", "final_report": None},
    ]}), encoding="utf-8")
    return merged, cisa


class _Runnable:
    def __init__(self, fake, schema):
        self.fake, self.schema = fake, schema

    def invoke(self, messages):
        prompt = messages[-1].content
        self.fake.prompts.append(prompt)
        if self.fake.raise_on and self.fake.raise_on in prompt:
            raise self.fake.exception
        if self.schema is JudgeVerdict:
            if self.fake.fail_on and self.fake.fail_on in prompt:
                return {"raw": AIMessage(content="?"), "parsed": None, "parsing_error": ValueError("bad output")}
            parsed = JudgeVerdict(verdict="no" if "T1486" in prompt else "yes", reason="Fake reason.")
        else:
            parsed = ContextJudgment(relevant_ids=["t1566.001", "T1204.002", "T9999"], reason="Fake reason.")
        return {"raw": AIMessage(content=parsed.model_dump_json()), "parsed": parsed, "parsing_error": None}


class FakeJudgeLLM:
    def __init__(self, fail_on=None, raise_on=None, exception=None):
        self.fail_on, self.raise_on, self.exception = fail_on, raise_on, exception
        self.prompts: list[str] = []
        self.methods: list[str] = []

    def with_structured_output(self, schema, **kwargs):
        self.methods.append(kwargs.get("method"))
        return _Runnable(self, schema)


def fake_search(query, k):
    return [{"id": tid, "name": f"Name {tid}", "snippet": "text"} for tid in CANDIDATES[:k]]


def fake_lookup(tid):
    return {"exists": True, "name": f"Name {tid}", "description": f"Definition of {tid}."}


def _run(inputs, tmp_path, fake, *extra, confirm=None):
    merged, cisa = inputs
    argv = ["--merged", str(merged), "--cisa", str(cisa), "--yes", *extra]
    code = llm_judge.main(argv, llm_factory=lambda model: fake, search=fake_search, lookup=fake_lookup,
                          texts={"rep": CISA_TEXT}, results_dir=tmp_path / "results")
    saved = list((tmp_path / "results").glob("judge_*.json"))
    return code, (json.loads(saved[0].read_text(encoding="utf-8")) if saved else None)


def test_paragraph_and_sentence_lookup_finds_the_quote():
    paragraph, kind = find_paragraph(CISA_TEXT, "the actor sent phishing emails")
    assert kind == "paragraph" and paragraph.startswith("Later the actor sent")
    assert find_sentence(paragraph, "the actor sent phishing emails") == "Later the actor sent phishing emails with attachments."
    whole, kind = find_paragraph(CISA_TEXT, "a quote that is not there")
    assert kind == "full_report" and whole == CISA_TEXT.strip()


def test_inputs_parsed_from_fixture_files(inputs):
    merged, cisa = inputs
    eval_items = llm_judge.load_eval_items(merged)
    assert [(i["ref"], i["technique_id"], i["context_kind"]) for i in eval_items] == [
        ("u1", "T1566.001", "behavior"), ("u1", "T1105", "behavior")]
    cisa_items = llm_judge.load_cisa_items(cisa, {"rep": CISA_TEXT})
    assert [i["technique_id"] for i in cisa_items] == ["T1566.001", "T1486"]
    assert cisa_items[0]["context"].startswith("Later the actor") and cisa_items[0]["mitigations"]
    assert cisa_items[1]["retrieval_query"] == "Finally they encrypted files."


def test_rates_precision_and_top5_are_computed(inputs, tmp_path):
    fake = FakeJudgeLLM()
    code, payload = _run(inputs, tmp_path, fake)
    assert code == 0 and payload["items_done"] == 4
    s = payload["summary"]
    assert s["faithfulness"]["eval"] == {"judged": 2, "yes": 2, "no": 0, "errors": 0, "yes_rate": 1.0}
    assert s["faithfulness"]["cisa"]["yes_rate"] == 0.5  # the fake says no for T1486
    assert s["faithfulness"]["overall"]["judged"] == 4
    assert s["context_precision"]["overall"]["mean_precision"] == 0.4  # 2 valid of 5 candidates
    assert s["accepted_in_top5"]["overall"] == {"checked": 4, "hits": 4, "rate": 1.0}
    assert s["answer_relevance"]["cisa"]["judged"] == 2
    item = payload["items"][0]
    assert item["context_precision"]["relevant_ids"] == ["T1566.001", "T1204.002"]
    assert item["context_precision"]["dropped_ids"] == ["T9999"]
    assert item["candidate_ids"] == CANDIDATES
    assert "answer_relevance" not in payload["items"][0] and "answer_relevance" in payload["items"][2]
    assert set(fake.methods) == {"function_calling"}


def test_judge_error_is_recorded_and_excluded_from_rates(inputs, tmp_path):
    code, payload = _run(inputs, tmp_path, FakeJudgeLLM(fail_on="Technique: T1105"))
    failed = next(i for i in payload["items"] if i["technique_id"] == "T1105")
    assert "error" in failed["faithfulness"]
    ev = payload["summary"]["faithfulness"]["eval"]
    assert ev == {"judged": 1, "yes": 1, "no": 0, "errors": 1, "yes_rate": 1.0}


def test_estimate_printed_and_consent_required(inputs, tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "dummy-for-test")
    merged, cisa = inputs
    fake = FakeJudgeLLM()
    code = llm_judge.main(["--merged", str(merged), "--cisa", str(cisa)], llm_factory=lambda m: fake,
                          search=fake_search, lookup=fake_lookup, texts={"rep": CISA_TEXT},
                          results_dir=tmp_path / "results", confirm=lambda _: "n")
    out = capsys.readouterr().out
    assert code == 0 and "about 10 judge call(s)" in out and "Cancelled." in out
    assert fake.prompts == [] and not (tmp_path / "results").exists()


def test_limit_and_saved_metadata(inputs, tmp_path):
    code, payload = _run(inputs, tmp_path, FakeJudgeLLM(), "--limit", "1")
    assert payload["items_planned"] == 2
    assert payload["command"].startswith("python -m eval.llm_judge ") and "--limit 1" in payload["command"]
    assert payload["judge_model_requested"] == payload["judge_model_used"] == llm_judge.DEFAULT_JUDGE_MODEL
    assert payload["inputs"] == {"merged": "merged_test.json", "cisa": "cisa_test.json"}


def test_rate_limit_stop_saves_finished_items(inputs, tmp_path):
    fake = FakeJudgeLLM(raise_on="Technique: T1105", exception=RateLimitWaitTooLong(900, 60))
    code, payload = _run(inputs, tmp_path, fake)
    assert code == 0 and payload["items_done"] == 1
    assert payload["stopped"].startswith("RateLimitWaitTooLong") and "T1105" in payload["stopped"]


class Unavailable(Exception):
    status_code = 400


class _SequenceLLM:
    """Raises the given exceptions in order, one per structured attempt."""

    def __init__(self, errors):
        self.errors = list(errors)

    def with_structured_output(self, schema, **kwargs):
        return self

    def invoke(self, messages):
        raise self.errors.pop(0)


def test_probe_reports_unavailable_model_even_when_retry_hits_the_call_limit():
    llm = _SequenceLLM([Unavailable("Error code: 404 - model_not_found"), llm_budget.BudgetExceeded("Groq call limit 1 reached")])
    judge = llm_judge.Judge("some-model", llm_factory=lambda m: llm, allow_fallback=False)
    with pytest.raises(llm_judge.JudgeFailed, match="Judge model some-model is unavailable: .*model_not_found"):
        judge.ask(JudgeVerdict, "prompt")


def test_unavailable_model_falls_back_and_is_recorded(inputs, tmp_path):
    good = FakeJudgeLLM()
    broken = FakeJudgeLLM(raise_on="Technique", exception=Unavailable("model_not_found: llama is gone"))

    def factory(model):
        return broken if model == llm_judge.DEFAULT_JUDGE_MODEL else good

    merged, cisa = inputs
    llm_judge.main(["--merged", str(merged), "--cisa", str(cisa), "--yes"], llm_factory=factory, search=fake_search,
                   lookup=fake_lookup, texts={"rep": CISA_TEXT}, results_dir=tmp_path / "results")
    payload = json.loads(next((tmp_path / "results").glob("judge_*.json")).read_text(encoding="utf-8"))
    assert payload["judge_model_used"] == llm_judge.FALLBACK_JUDGE_MODEL
    assert payload["structured_method"] == "json_schema"
    assert payload["summary"]["faithfulness"]["overall"]["errors"] == 0
