"""The LLM cache key ignores the "total_cost": 0 that langchain-core adds on cache hits (offline)."""

import warnings

from langchain_core.outputs import Generation

from attack_mapper.llm import _normalized_cache_class, cache_key_prompt

LIVE = '[{"usage_metadata": {"output_token_details": {"reasoning": 30}}}, {"content": "next"}]'
REPLAY = '[{"usage_metadata": {"output_token_details": {"reasoning": 30}, "total_cost": 0}}, {"content": "next"}]'


def test_cache_key_prompt_strips_only_the_cost_marker():
    assert cache_key_prompt(REPLAY) == LIVE
    assert cache_key_prompt(LIVE) == LIVE
    assert cache_key_prompt('{"total_cost": 5}') == '{"total_cost": 5}'


def test_replayed_prompt_hits_the_entry_stored_by_the_live_run(tmp_path):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        from langchain_community.cache import SQLiteCache

    cache = _normalized_cache_class(SQLiteCache)(database_path=str(tmp_path / "cache.db"))
    cache.update(LIVE, "llm", [Generation(text="cached answer")])
    hit = cache.lookup(REPLAY, "llm")
    assert hit and hit[0].text == "cached answer"
    assert cache.lookup(REPLAY, "other-llm") is None
