"""Live tests for agents/common.py against Groq. Excluded by default; run with: pytest -m llm

They need GROQ_API_KEY, LLM_MODEL and chroma_db/. The SQLite LLM cache is on (LLM_CACHE=1),
so a second run is served from llm_cache/ and costs nothing.
"""

import os

import pytest
from langchain_core.messages import AIMessage, ToolMessage

from attack_mapper import config, llm
from attack_mapper.agents.common import build_transcript, run_tool_agent, structured_call
from attack_mapper.rag.retrievers import retrieve_techniques
from attack_mapper.state import MappingBatch

pytestmark = [
    pytest.mark.llm,
    pytest.mark.skipif(not os.getenv("GROQ_API_KEY"), reason="GROQ_API_KEY not set"),
    pytest.mark.skipif(not config.LLM_MODEL, reason="LLM_MODEL not set"),
    pytest.mark.skipif(not config.CHROMA_DIR.exists(), reason="chroma_db/ missing, run build_index"),
]

BEHAVIOR = "The malware copied itself into the Startup folder so it would run at every login."
SYSTEM = (
    "You map attacker behaviors to MITRE ATT&CK. Call retrieve_techniques with the behavior "
    "sentence, then stop calling tools and say which technique fits best."
)
STRUCT_SYSTEM = (
    "You map attacker behaviors to MITRE ATT&CK. Choose one technique ID that appears in the "
    "tool results only. evidence_quote must be copied verbatim from the behavior sentence."
)


@pytest.fixture(scope="module")
def chat_model():
    config.LLM_CACHE = True
    assert llm.enable_llm_cache()
    return llm.get_llm()


@pytest.fixture(scope="module")
def tool_messages(chat_model):
    return run_tool_agent(chat_model, [retrieve_techniques], SYSTEM, f"Behavior 0: {BEHAVIOR}", agent_name="mapper")


def test_real_tool_loop_calls_retrieve_techniques(tool_messages):
    tool_results = [m for m in tool_messages if isinstance(m, ToolMessage)]
    assert tool_results, "the model never called a tool"
    assert all(m.name == "retrieve_techniques" and m.status == "success" for m in tool_results)
    assert isinstance(tool_messages[-1], AIMessage) and not tool_messages[-1].tool_calls
    assert config.LLM_CACHE_PATH.exists()


def test_real_structured_call_into_mapping_batch(chat_model, tool_messages):
    prompt = f"Behavior 0: {BEHAVIOR}\n\nTool results:\n{build_transcript(tool_messages)}"
    batch = structured_call(chat_model, MappingBatch, STRUCT_SYSTEM, prompt, agent_name="mapper")
    assert isinstance(batch, MappingBatch)
    assert batch.mappings and batch.mappings[0].behavior_index == 0
    assert batch.mappings[0].technique_id.startswith("T1547")
