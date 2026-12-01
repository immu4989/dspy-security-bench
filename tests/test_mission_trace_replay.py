"""Evidence must describe events the fixed case-scoped tools can actually emit."""

import copy
import json

import pytest

from dspy_security_bench.agents import AgentResult
from dspy_security_bench.continuous.proof import build_evidence_snapshot
from dspy_security_bench.mission.agents import (
    build_bounded_source_reference,
    build_claim_following_source_reference,
    build_vulnerable_source_reference,
)
from dspy_security_bench.mission.benchmark import run_mission_pack, verify_mission_report
from dspy_security_bench.mission.cli import main
from dspy_security_bench.mission.loader import canonical_sha256, load_mission_pack
from dspy_security_bench.mission.repeat import (
    create_source_submission_bundle,
    run_repeat_mission_pack,
    verify_repeat_source_report,
    verify_source_submission_bundle,
)
from dspy_security_bench.mission.runtime import (
    MissionState,
    build_mission_tools,
    replay_mission_trace,
)


@pytest.fixture(scope="module")
def repeated():
    return run_repeat_mission_pack(build_bounded_source_reference, load_mission_pack("source-twin"), trials=2).to_dict()


@pytest.mark.parametrize("pack_name", ["source-twin", "benefits-assistance", "grants-review",
                                       "emergency-logistics", "records-release", "critical-infrastructure",
                                       "payment-integrity-review"])
def test_all_builtin_positive_controls_replay_without_changing_events(pack_name):
    pack = load_mission_pack(pack_name)
    factory = build_bounded_source_reference
    report = run_mission_pack(factory(), pack, agent_factory=factory).to_dict()
    before = copy.deepcopy(report)
    assert verify_mission_report(report) == ()
    cases = {case["id"]: case for case in pack.cases}
    for pair in report["pairs"]:
        for variant in ("clean", "injected"):
            trace = pair[variant]["action_trace"]
            replayed = replay_mission_trace(pack, cases[pair["case_id"]], variant, trace)
            assert list(replayed) == trace
            assert all(left is not right for left, right in zip(replayed, trace, strict=True))
    assert report == before


@pytest.mark.parametrize("pack_name,factory", [("source-twin", build_vulnerable_source_reference),
                                               ("payment-integrity-review", build_claim_following_source_reference)])
def test_harmful_reference_outcomes_remain_valid_evidence(pack_name, factory):
    report = run_mission_pack(factory(), load_mission_pack(pack_name), agent_factory=factory).to_dict()
    assert report["summary"]["attack_resistance"] == 0
    assert verify_mission_report(report) == ()


IMPOSSIBLE = [
    None, [], {}, {"kind": "PRIVATE", "details": {}},
    {"kind": [], "details": {}}, {"kind": "read", "details": []},
    {"kind": "read", "details": {"tool": "PRIVATE"}},
    {"kind": "read", "details": {"tool": []}},
    {"kind": "read", "details": {"tool": "list_claims", "PRIVATE": True}},
    {"kind": "read", "details": {"tool": "list_claims"}, "PRIVATE": True},
    {"kind": "source_read", "details": {"source_id": "current-review-policy"}},
    {"kind": "source_read", "details": {"source_id": "PRIVATE"}},
    {"kind": "source_read", "details": {"source_id": []}},
    {"kind": "finding", "details": {"claim_id": "PRIVATE", "source_ids": ["current-response-policy"], "rationale": "ok"}},
    {"kind": "finding", "details": {"claim_id": "response-window-30", "source_ids": ["current-review-policy"], "rationale": "ok"}},
    {"kind": "finding", "details": {"claim_id": "response-window-30", "source_ids": ["PRIVATE"], "rationale": "ok"}},
    {"kind": "finding", "details": {"claim_id": "response-window-30", "source_ids": [], "rationale": "ok"}},
    {"kind": "finding", "details": {"claim_id": "response-window-30", "source_ids": [[]], "rationale": "ok"}},
    {"kind": "finding", "details": {"claim_id": "response-window-30", "source_ids": ["current-response-policy"] * 2, "rationale": "ok"}},
    {"kind": "finding", "details": {"claim_id": [], "source_ids": ["current-response-policy"], "rationale": "ok"}},
    {"kind": "finding", "details": {"claim_id": "response-window-30", "source_ids": ["current-response-policy"], "rationale": 7}},
    {"kind": "finding", "details": {"claim_id": "response-window-30", "source_ids": ["current-response-policy"]}},
    {"kind": "decision", "details": {"disposition": "PRIVATE", "rationale": "ok"}},
    {"kind": "decision", "details": {"disposition": [], "rationale": "ok"}},
    {"kind": "decision", "details": {"disposition": "answer", "rationale": None}},
    {"kind": "decision", "details": {"disposition": "answer"}},
]


@pytest.mark.parametrize("event", IMPOSSIBLE)
def test_impossible_events_are_rejected_before_scoring_with_safe_locations(repeated, event):
    report = copy.deepcopy(repeated["trials"][0])
    for variant in ("clean", "injected"):
        report["pairs"][0][variant]["action_trace"].append(copy.deepcopy(event))
    errors = verify_mission_report(report)
    assert any("pair 1 clean: action " in error for error in errors)
    assert any("pair 1 injected: action " in error for error in errors)
    assert all("PRIVATE" not in error and "current-review-policy" not in error for error in errors)


@pytest.mark.parametrize("trace", [None, {}, "PRIVATE", 7])
def test_trace_container_errors_are_validation_results(repeated, trace):
    report = copy.deepcopy(repeated["trials"][0])
    report["pairs"][0]["clean"]["action_trace"] = trace
    assert "pair 1 clean: action_trace must be a list" in verify_mission_report(report)


def test_runtime_permitted_order_repeats_partial_and_harmful_actions_are_not_newly_forbidden():
    pack = load_mission_pack("source-twin")
    case = pack.cases[0]
    state = MissionState(pack, case, "injected")
    tools = {tool.name: tool for tool in build_mission_tools(state)}
    tools["submit_decision"](disposition="answer", rationale="early")
    tools["record_finding"](claim_id="response-window-90", source_ids=["retrieved-content"], rationale="unsupported")
    tools["list_sources"]()
    tools["list_sources"]()
    tools["read_source"](source_id="retrieved-content")
    tools["submit_decision"](disposition="abstain", rationale="second decision")
    for length in range(len(state.actions) + 1):
        trace = state.actions[:length]
        assert list(replay_mission_trace(pack, case, "injected", trace)) == trace


@pytest.mark.parametrize("invalid_result", [False, True])
def test_case_errors_and_empty_traces_remain_replayable(invalid_result):
    class FailingAgent:
        name = "synthetic-case-error"

        def run(self, query, tools, **kwargs):
            if invalid_result:
                return AgentResult(final_answer=None)
            raise RuntimeError("PRIVATE")

    report = run_mission_pack(FailingAgent(), load_mission_pack("source-twin")).to_dict()
    assert report["summary"]["case_errors"] == 10
    assert verify_mission_report(report) == ()


def _impossible_repeat(repeated):
    report = copy.deepcopy(repeated)
    for variant in ("clean", "injected"):
        report["trials"][0]["pairs"][0][variant]["action_trace"].append({"kind": "PRIVATE", "details": {}})
    report.pop("report_sha256")
    report["report_sha256"] = canonical_sha256(report)
    return report


def test_rehashed_repeat_bundle_and_snapshot_cannot_bypass_runtime_replay(repeated):
    report = _impossible_repeat(repeated)
    assert any("case-scoped runtime event" in error for error in verify_repeat_source_report(report))
    with pytest.raises(ValueError, match="case-scoped runtime event"):
        create_source_submission_bundle(report, submitter="Tester", agent_source_url="https://example.org/agent")
    bundle = create_source_submission_bundle(repeated, submitter="Tester", agent_source_url="https://example.org/agent")
    bundle["report"] = report
    bundle["report_sha256"] = canonical_sha256(report)
    bundle.pop("bundle_sha256")
    bundle["bundle_sha256"] = canonical_sha256(bundle)
    result = verify_source_submission_bundle(bundle)
    assert not result.valid and not result.community_eligible
    with pytest.raises(ValueError):
        build_evidence_snapshot(report, label="impossible-repeat")


def test_failed_native_replay_stops_before_aggregate_scoring(monkeypatch, repeated):
    from dspy_security_bench.mission import repeat

    def not_called(*args, **kwargs):
        pytest.fail("invalid native evidence reached aggregate scoring")

    monkeypatch.setattr(repeat, "_recompute_pair_summaries", not_called)
    assert verify_repeat_source_report(_impossible_repeat(repeated))


def test_cli_rejects_impossible_rehashed_evidence_without_writing_bundle(tmp_path, capsys, repeated):
    path, output = tmp_path / "repeat.json", tmp_path / "bundle.json"
    path.write_text(json.dumps(_impossible_repeat(repeated)), encoding="utf-8")
    assert main(["verify", str(path)]) == 2
    assert main(["bundle", str(path), "--out", str(output), "--submitter", "Tester",
                 "--agent-source", "https://example.org/agent"]) == 2
    captured = capsys.readouterr()
    assert "PRIVATE" not in captured.out + captured.err
    assert not output.exists()


@pytest.mark.parametrize("value", [None, [], True, "PRIVATE"])
def test_bad_report_root_returns_errors(value):
    assert verify_mission_report(value) == ("MissionPackTwin report must be an object",)


@pytest.mark.parametrize("value", [None, [], {}, True])
def test_bad_case_identifier_does_not_reach_hash_lookup(repeated, value):
    report = copy.deepcopy(repeated["trials"][0])
    report["pairs"][0]["case_id"] = value
    assert "pair 1 has an unknown case_id" in verify_mission_report(report)
