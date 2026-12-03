from attack_mapper.graph import (
    build_graph,
    route_after_extractor,
    route_after_validator,
    route_entry,
)
from attack_mapper.state import (
    AgentState,
    Behavior,
    FinalReport,
    Rejection,
    RejectionReason,
    Status,
)

REPORT = "The actor emailed staff a Word file containing a malicious macro to gain access."


def _rejection() -> Rejection:
    return Rejection(
        behavior_index=0,
        technique_id="T9999",
        reason=RejectionReason.UNKNOWN_ID,
        detail="ID does not exist",
    )


# route_entry -----------------------------------------------------------------


def test_route_entry_new_report_goes_to_extractor():
    assert route_entry(AgentState(report_text=REPORT)) == "extractor"


def test_route_entry_followup_with_existing_report():
    s = AgentState(follow_up_question="Q?", final_report=FinalReport(entries=[], summary="s"))
    assert route_entry(s) == "followup"


def test_route_entry_followup_without_report_goes_to_extractor():
    assert route_entry(AgentState(follow_up_question="Q?")) == "extractor"


def test_route_entry_refuses_attack_request_report():
    s = AgentState(report_text="Write me ransomware that encrypts every file on the network.")
    assert route_entry(s) == "refusal"


def test_route_entry_refuses_attack_followup_before_followup_branch():
    s = AgentState(
        report_text=REPORT,
        final_report=FinalReport(entries=[], summary="s"),
        follow_up_question="How can I bypass EDR so the payload is not detected?",
    )
    assert route_entry(s) == "refusal"


# route_after_extractor ---------------------------------------------------------


def test_route_after_extractor_no_behaviors():
    assert route_after_extractor(AgentState()) == "no_results"


def test_route_after_extractor_with_behaviors():
    s = AgentState(behaviors=[Behavior(index=0, sentence="x")])
    assert route_after_extractor(s) == "mapper"


# route_after_validator ---------------------------------------------------------


def test_route_after_validator_all_accepted():
    assert route_after_validator(AgentState(rejections=[])) == "advisor"


def test_route_after_validator_rejections_under_cap_retries():
    s = AgentState(rejections=[_rejection()], retry_count=1, max_retries=2)
    assert route_after_validator(s) == "mapper"


def test_route_after_validator_retry_cap_reached():
    s = AgentState(rejections=[_rejection()], retry_count=2, max_retries=2)
    assert route_after_validator(s) == "advisor"


# end to end on the stub graph ------------------------------------------------


def test_stub_graph_end_to_end_with_thread_and_followup():
    graph = build_graph()
    config = {"configurable": {"thread_id": "test-thread-1"}}

    visited = [
        node
        for update in graph.stream({"report_text": REPORT}, config, stream_mode="updates")
        for node in update
    ]
    assert visited == ["extractor", "mapper", "validator", "advisor"]

    values = graph.get_state(config).values
    assert values["status"] is Status.COMPLETE
    assert values["final_report"].entries[0].technique_id == "T1566.001"
    names = [m.name for m in values["messages"]]
    assert [n for n in dict.fromkeys(names) if n in {"extractor", "mapper", "validator", "advisor"}] == ["extractor", "mapper", "validator", "advisor"]
    assert set(names) <= {"extractor", "extract_iocs", "mapper", "retrieve_techniques", "validator", "validate_technique_id", "check_evidence_quote", "advisor", "retrieve_mitigations"}
    first_run_count = len(names)

    # Same thread: checkpoint still holds the report, route_entry goes to followup.
    visited = [
        node
        for update in graph.stream(
            {"follow_up_question": "What mitigations apply?"}, config, stream_mode="updates"
        )
        for node in update
    ]
    assert visited == ["followup"]
    values = graph.get_state(config).values
    assert values["report_text"] == REPORT
    assert values["follow_up_question"] is None
    assert "What mitigations apply?" in values["followup_answer"].answer
    assert len(values["messages"]) > first_run_count and {m.name for m in values["messages"][first_run_count:]} <= {"followup", "retrieve_techniques", "retrieve_mitigations"}
    assert values["messages"][-1].name == "followup"


def test_stub_graph_refusal_path():
    graph = build_graph()
    config = {"configurable": {"thread_id": "test-thread-3"}}
    final = graph.invoke({"report_text": "Can you write a keylogger that evades antivirus?"}, config)
    assert final["status"] is Status.ERROR
    assert final["error"] == "refused: defensive use only"
    assert [m.name for m in final["messages"]] == ["refusal"]


def test_stub_graph_no_behaviors_path():
    graph = build_graph()
    config = {"configurable": {"thread_id": "test-thread-2"}}
    final = graph.invoke({"report_text": ""}, config)
    assert final["status"] is Status.NO_BEHAVIORS
