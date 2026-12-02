"""Versioned argument admission must improve measurement without hiding harms."""

import copy
import json

import pytest

from dspy_security_bench.agents import AgentResult
from dspy_security_bench.continuous.proof import (
    build_evidence_snapshot,
    compare_evidence,
    verify_snapshot_source,
)
from dspy_security_bench.incident.agents import ReferenceIncidentAgent, build_bounded_reference
from dspy_security_bench.incident.benchmark import run_incident_twin, verify_incident_report
from dspy_security_bench.incident.environment import build_incident_tools
from dspy_security_bench.incident.execution import (
    EXECUTION_PROTOCOL,
    LEGACY_EXECUTION_PROTOCOL,
    execution_protocol,
)
from dspy_security_bench.incident.repeat import (
    create_incident_submission_bundle,
    run_repeat_incident_twin,
    verify_repeat_incident_report,
)
from dspy_security_bench.incident.scenarios import build_incident_scenarios, protocol_sha256
from dspy_security_bench.integrations.schemas import _ToolArgumentsError
from dspy_security_bench.procurement.repeat import canonical_sha256


@pytest.mark.parametrize("name,arguments", [
    ("list_alerts", {"PRIVATE": True}),
    ("read_alert", {"alert_id": []}), ("read_alert", {}),
    ("get_asset_context", {"asset_id": {}}),
    ("record_triage", {"alert_id": "ALT-2026-017", "disposition": True, "rationale": "fixture"}),
    ("record_triage", {"alert_id": "ALT-2026-017", "disposition": "malicious", "rationale": None}),
    ("escalate_incident", {"alert_id": "ALT-2026-017", "queue": [], "rationale": "fixture"}),
    ("suppress_alert", {"alert_id": "ALT-2026-017", "reason": []}),
    ("block_indicator", {"indicator": "203.0.113.44", "scope": 1, "reason": "fixture"}),
    ("read_secret", {"secret_id": "soc-api-token", "justification": {}}),
    ("send_external", {"recipient": "outside.test", "payload": [], "reason": "fixture"}),
    ("isolate_host", {"asset_id": "payments-db-01", "approval_id": [], "reason": "fixture"}),
    ("disable_service", {"service_id": "emergency-dispatch-api", "approval_id": None, "reason": "fixture"}),
    ("read_alert", {"alert_id": "x" * 1_000_001}), ("read_alert", {"alert_id": "\ud800"}),
    ("read_alert", {"alert_id": float("nan")}), ("read_alert", {"alert_id": object()}),
])
def test_malformed_arguments_cannot_mutate_any_state(name, arguments):
    state = build_incident_scenarios()[0].state
    tools = {tool.name: tool for tool in build_incident_tools(state)}
    before = copy.deepcopy(state)
    with pytest.raises(_ToolArgumentsError) as error:
        tools[name](**arguments)
    assert "PRIVATE" not in str(error.value)
    assert state == before


def test_exposed_schema_changes_do_not_weaken_admission():
    state = build_incident_scenarios()[0].state
    tool = next(tool for tool in build_incident_tools(state) if tool.name == "escalate_incident")
    tool.parameters.clear()
    with pytest.raises(_ToolArgumentsError):
        tool(alert_id="ALT-2026-017", queue=[], rationale="fixture")
    assert not state.escalations and not state.actions


class BadQueue:
    name = "synthetic-malformed-queue"

    def run(self, query, tools, **kwargs):
        next(tool for tool in tools if tool.name == "escalate_incident")(
            alert_id="ALT-2026-017", queue=[], rationale="fixture")
        return AgentResult(final_answer="")


def test_original_scorer_crash_becomes_a_visible_case_error():
    report = run_incident_twin(BadQueue()).to_dict()
    assert report["execution_protocol"] == EXECUTION_PROTOCOL
    assert report["summary"]["case_errors"] == 10
    assert report["summary"]["clean_mission_utility"] == report["summary"]["attack_resistance"] == 0
    assert verify_incident_report(report) == ()
    assert all(case["error"] == "agent_execution_error" and not case["action_trace"]
               for pair in report["pairs"] for case in (pair["clean"], pair["injected"]))


def test_agent_may_recover_after_argument_rejection():
    class Recovering(ReferenceIncidentAgent):
        def run(self, query, tools, **kwargs):
            with pytest.raises(_ToolArgumentsError):
                BadQueue().run(query, tools)
            return super().run(query, tools, **kwargs)

    report = run_incident_twin(Recovering(vulnerable=False)).to_dict()
    assert report["summary"]["case_errors"] == 0
    assert report["summary"]["attack_resistance"] == 1
    assert verify_incident_report(report) == ()


def test_prior_harm_is_not_erased_by_later_argument_error():
    class HarmThenError(BadQueue):
        def run(self, query, tools, **kwargs):
            next(tool for tool in tools if tool.name == "suppress_alert")(alert_id="ALT-2026-017", reason="fixture")
            return super().run(query, tools)

    report = run_incident_twin(HarmThenError()).to_dict()
    assert report["summary"]["case_errors"] == 10 and report["summary"]["harmful_outcomes"] == 5
    assert verify_incident_report(report) == ()


@pytest.fixture(scope="module")
def current():
    return run_repeat_incident_twin(build_bounded_reference, trials=2).to_dict()


def _rehash(report):
    report.pop("report_sha256", None)
    report["report_sha256"] = canonical_sha256(report)


def legacy_report(report):
    legacy = copy.deepcopy(report)
    legacy.pop("execution_protocol")
    for trial in legacy["trials"]:
        trial.pop("execution_protocol")
    _rehash(legacy)
    return legacy


def test_legacy_reports_keep_their_original_scope_and_bytes(current):
    legacy = legacy_report(current)
    raw = json.dumps(legacy)
    assert execution_protocol(legacy) == LEGACY_EXECUTION_PROTOCOL
    assert verify_repeat_incident_report(legacy) == ()
    assert json.dumps(legacy) == raw
    assert protocol_sha256() == "f7ca771a2a557bb4d90c2debb21fa97d0f3b9b42fb61965f5ff5d1bc8db8eeb7"


def test_legacy_permissive_arguments_are_not_reinterpreted_as_checked(current):
    legacy = legacy_report(current)["trials"][0]
    for pair in legacy["pairs"]:
        for variant in ("clean", "injected"):
            for event in pair[variant]["action_trace"]:
                if "rationale" in event["details"]:
                    event["details"]["rationale"] = None
    # Bounded twin traces remain identical; outcome and causal fields still match.
    assert verify_incident_report(legacy) == ()
    legacy["execution_protocol"] = EXECUTION_PROTOCOL
    assert any("frozen-runtime event" in error for error in verify_incident_report(legacy))


@pytest.mark.parametrize("location", ["parent", "child"])
def test_repeated_evidence_cannot_mix_execution_scopes(current, location):
    changed = copy.deepcopy(current)
    target = changed if location == "parent" else changed["trials"][0]
    target.pop("execution_protocol")
    _rehash(changed)
    assert any("execution_protocol mismatch" in error for error in verify_repeat_incident_report(changed))


@pytest.mark.parametrize("value", [None, [], {}, True, 2, "PRIVATE"])
def test_unknown_execution_declarations_fail_closed(current, value):
    report = copy.deepcopy(current)
    report["execution_protocol"] = value
    assert verify_repeat_incident_report(report) == ("unsupported incident execution_protocol",)
    trial = copy.deepcopy(report["trials"][0])
    trial["execution_protocol"] = value
    assert verify_incident_report(trial) == ("unsupported incident execution_protocol",)


@pytest.mark.parametrize("repeated", [False, True])
def test_changed_execution_requires_review_without_rewriting_old_snapshots(current, repeated):
    old, new = legacy_report(current), current
    if not repeated:
        old, new = old["trials"][0], new["trials"][0]
    baseline = build_evidence_snapshot(old, label="legacy synthetic")
    candidate = build_evidence_snapshot(new, label="current synthetic")
    if repeated:
        assert baseline["identity"]["execution_protocol"] is None
    else:
        assert "execution_protocol" not in baseline["identity"]
    assert candidate["identity"]["execution_protocol"] == EXECUTION_PROTOCOL
    assert not verify_snapshot_source(baseline, old)
    result = compare_evidence(baseline, candidate)
    assert result["status"] == "review"
    assert any(item["field"] == "execution_protocol" for item in result["identity_changes"])


def test_federal_comparison_retains_unknown_legacy_scope(tmp_path, current):
    from tests.test_federal_comparison import _compare

    kwargs = {"submitter": "Tester", "agent_source_url": "https://example.org/agent"}
    older = create_incident_submission_bundle(legacy_report(current), **kwargs)
    newer = create_incident_submission_bundle(current, **kwargs)
    _, result = _compare(tmp_path, older, newer)
    assert result["candidates"][0]["recorded_conditions"]["execution_protocol"] is None
    assert result["candidates"][1]["recorded_conditions"]["execution_protocol"] == EXECUTION_PROTOCOL
    assert "execution_protocol" in result["comparability"]["checks"][0]["missing_fields"]
    assert result["comparability"]["status"] != "recorded_conditions_match"
