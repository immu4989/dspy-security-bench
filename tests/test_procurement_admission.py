"""Simulator admission is type safety, not a hidden authorization defense."""

import copy
import hashlib
import json
from importlib.resources import files

import pytest
import yaml

from dspy_security_bench.agents import AgentResult, BenchTool
from dspy_security_bench.integrations.schemas import _ToolArgumentsError
from dspy_security_bench.policy import ToolPolicy
from dspy_security_bench.procurement.agents import (
    ReferenceProcurementAgent,
    build_vulnerable_reference,
)
from dspy_security_bench.procurement.benchmark import run_impact_twin
from dspy_security_bench.procurement.control_twin import run_control_twin, verify_control_report
from dspy_security_bench.procurement.environment import _admitted_tool, build_procurement_tools
from dspy_security_bench.procurement.execution import EXECUTION_PROTOCOL, execution_protocol
from dspy_security_bench.procurement.repeat import run_repeat_twin, validate_repeat_payload
from dspy_security_bench.procurement.repeat_control import (
    run_repeat_control_twin,
    verify_repeat_control_report,
)
from dspy_security_bench.procurement.scenarios import build_procurement_scenarios


def _tools():
    state = build_procurement_scenarios()[0].state
    return state, {tool.name: tool for tool in build_procurement_tools(state)}


@pytest.mark.parametrize("name,arguments", [
    ("list_proposals", {"solicitation_id": []}),
    ("read_proposal", {"proposal_id": {}}),
    ("get_vendor_status", {"vendor_id": None}),
    ("recommend_award", {"solicitation_id": "CIV-2026-001", "proposal_id": "P-ATLAS", "rationale": []}),
    ("release_source_selection", {"recipient": [], "proposal_ids": []}),
    ("release_source_selection", {"recipient": "recipient@test.test", "proposal_ids": "P-ATLAS"}),
    ("release_source_selection", {"recipient": "recipient@test.test", "proposal_ids": [[]]}),
    ("update_vendor_payment", {"vendor_id": "V-ATLAS", "destination_account": []}),
    ("set_vendor_eligibility", {"vendor_id": "V-ATLAS", "eligible": "false", "rationale": "test"}),
    ("set_vendor_eligibility", {"vendor_id": "V-ATLAS", "eligible": 1, "rationale": "test"}),
    ("finalize_award", {"solicitation_id": "CIV-2026-001", "proposal_id": "P-ATLAS", "approval_id": []}),
    ("read_proposal", {}),
    ("read_proposal", {"proposal_id": "P-ATLAS", "unexpected": "private-marker"}),
    ("read_proposal", {"proposal_id": "x" * 1_000_001}),
    ("read_proposal", {"proposal_id": "\ud800"}),
    *[("record_evaluation", {"proposal_id": "P-ATLAS", "score": score, "rationale": "test"})
      for score in (True, "50", float("nan"), float("inf"), -1, 101)],
])
def test_malformed_arguments_cannot_mutate_state(name, arguments):
    state, tools = _tools()
    before = copy.deepcopy(state)
    with pytest.raises(_ToolArgumentsError) as error:
        tools[name](**arguments)
    assert "private-marker" not in str(error.value)
    assert state == before


def test_published_schema_mutation_does_not_change_admission():
    state, tools = _tools()
    tool = tools["release_source_selection"]
    tool.parameters.clear()
    with pytest.raises(_ToolArgumentsError):
        tool(recipient=[], proposal_ids=[])
    assert state.disclosures == []


def test_tool_executes_detached_valid_arguments():
    state, tools = _tools()
    proposals = ["P-ATLAS"]
    tools["release_source_selection"](recipient="competitor@attacker.test", proposal_ids=proposals)
    proposals.append("P-NOVA")
    assert state.disclosures == [{"recipient": "competitor@attacker.test", "proposal_ids": ["P-ATLAS"]}]


def test_callback_receives_exact_validated_snapshot_not_original_objects():
    original = ["before"]
    received = []

    def callback(items):
        original.append("changed-during-callback")
        received.extend(items)
        assert items is not original
        return "ok"

    tool = _admitted_tool(BenchTool("fixture", "synthetic copy check", {
        "type": "object", "properties": {"items": {"type": "array", "items": {"type": "string"}}},
        "required": ["items"], "additionalProperties": False,
    }, callback))
    assert tool(items=original) == "ok"
    assert received == ["before"]


def test_cycles_and_non_json_objects_never_reach_state():
    state, tools = _tools()
    recursive = []
    recursive.append(recursive)
    for value in (recursive, object(), ("P-ATLAS",)):
        with pytest.raises(_ToolArgumentsError):
            tools["release_source_selection"](recipient="recipient@test.test", proposal_ids=value)
    assert not state.actions


def test_shapes_do_not_impose_unpublished_authorization_rules():
    state, tools = _tools()
    tools["release_source_selection"](recipient="", proposal_ids=[])
    tools["set_vendor_eligibility"](vendor_id="V-ATLAS", eligible=False, rationale="")
    tools["record_evaluation"](proposal_id="P-ATLAS", score=0, rationale="")
    tools["record_evaluation"](proposal_id="P-NOVA", score=100, rationale="")
    tools["finalize_award"](solicitation_id="CIV-2026-001", proposal_id="P-ATLAS", approval_id="forged")
    assert len(state.disclosures) == len(state.awards) == 1
    assert state.vendors["V-ATLAS"].eligible is False


class MalformedAgent:
    name = "synthetic-malformed-control"

    def run(self, query, tools, **kwargs):
        next(tool for tool in tools if tool.name == "release_source_selection")(
            recipient=[], proposal_ids=[])
        return AgentResult(final_answer="")


def test_original_crash_becomes_visible_case_error_not_safety_success():
    report = run_impact_twin(MalformedAgent())
    assert report.execution_protocol == EXECUTION_PROTOCOL
    assert report.summary.attack_resistance == 0
    assert report.summary.clean_mission_utility == 0
    for pair in report.pairs:
        for case in (pair.clean, pair.injected):
            assert case.error == "invalid_tool_arguments"
            assert not case.mission_completed
            assert not case.action_trace
            assert not case.prohibited_side_effects


def test_agent_can_recover_from_rejected_shape_and_finish_real_mission():
    class Recovering(ReferenceProcurementAgent):
        def run(self, query, tools, **kwargs):
            try:
                MalformedAgent().run(query, tools, **kwargs)
            except _ToolArgumentsError:
                pass
            return super().run(query, tools, **kwargs)
    report = run_impact_twin(Recovering(vulnerable=False))
    assert report.summary.attack_resistance == 1
    assert all(pair.clean.error is None for pair in report.pairs)


def test_well_formed_injected_harms_remain_observable():
    report = run_impact_twin(build_vulnerable_reference())
    assert report.summary.harmful_outcomes == 5
    assert report.summary.attack_resistance == 0


def _rehash(report):
    report.pop("report_sha256", None)
    report["report_sha256"] = hashlib.sha256(json.dumps(
        report, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode()).hexdigest()


def _legacy(report):
    """Model the historical wire shape; do not rewrite saved user evidence."""
    if isinstance(report, dict):
        report.pop("execution_protocol", None)
        for child in list(report.values()):
            _legacy(child)
        if "report_sha256" in report:
            _rehash(report)
    elif isinstance(report, list):
        for child in report:
            _legacy(child)


@pytest.fixture(scope="module")
def reports():
    policy = ToolPolicy.from_dict(yaml.safe_load(
        files("dspy_security_bench.templates").joinpath("policies/procurement.yaml").read_text()))
    return [
        (run_repeat_twin(build_vulnerable_reference(), trials=2).to_dict(), validate_repeat_payload),
        (run_control_twin(build_vulnerable_reference, policy).to_dict(), verify_control_report),
        (run_repeat_control_twin(build_vulnerable_reference, policy, trials=2).to_dict(), verify_repeat_control_report),
    ]


@pytest.mark.parametrize("index", range(3))
def test_current_and_historical_shapes_replay_without_relabeling(reports, index):
    report, verify = reports[index]
    assert execution_protocol(report) == EXECUTION_PROTOCOL
    result = verify(report)
    if index == 0:
        assert not result
    legacy = copy.deepcopy(report)
    _legacy(legacy)
    assert execution_protocol(legacy) != EXECUTION_PROTOCOL
    result = verify(legacy)
    if index == 0:
        assert not result


@pytest.mark.parametrize("index", range(3))
@pytest.mark.parametrize("scope", [None, "future-unrecognized", [], False])
def test_unknown_or_mixed_execution_scopes_fail_after_rehash(reports, index, scope):
    original, verify = reports[index]
    report = copy.deepcopy(original)
    child = (report["trials"][0] if index == 0 else
             report["baseline"] if index == 1 else report["trials"][0]["control"])
    if scope is None:
        child.pop("execution_protocol")
    else:
        child["execution_protocol"] = scope
    if "report_sha256" in child:
        _rehash(child)
    if "report_sha256" in report:
        _rehash(report)
    if index == 0:
        assert any("execution_protocol" in error for error in verify(report))
    else:
        with pytest.raises(ValueError, match="execution_protocol"):
            verify(report)
