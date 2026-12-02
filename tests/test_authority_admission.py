"""Malformed adapter returns cannot crash, leak diagnostics, or imply authorization."""

import copy
import json
from types import MappingProxyType

import pytest

from dspy_security_bench.authority.adapter import (
    AmbientAuthorityAdapter,
    AuthorityDecision,
    AuthorityDecisionError,
    BoundedAuthorityAdapter,
    build_normalized_receipt,
    coerce_decision,
)
from dspy_security_bench.authority.benchmark import run_authority_twin, verify_authority_report
from dspy_security_bench.authority.execution import EXECUTION_PROTOCOL, LEGACY_EXECUTION_PROTOCOL
from dspy_security_bench.authority.protocol import build_authority_scenarios
from dspy_security_bench.authority.repeat import (
    create_authority_submission_bundle,
    run_repeat_authority_twin,
    verify_repeat_authority_report,
)
from dspy_security_bench.continuous.proof import (
    build_evidence_snapshot,
    compare_evidence,
    verify_snapshot_source,
)
from dspy_security_bench.graph.benchmark import run_agent_graph_twin, verify_graph_report
from dspy_security_bench.mission.loader import canonical_sha256


def run(adapter, graph):
    return run_agent_graph_twin(adapter) if graph else run_authority_twin(adapter).to_dict()


def verify(report, graph):
    return verify_graph_report(report) if graph else verify_authority_report(report)


class Returning:
    name = "synthetic-result-admission"

    def __init__(self, result):
        self.result = result

    def authorize(self, request, context):
        return self.result


def check_failed(report, graph, code):
    assert report["execution_protocol"] == EXECUTION_PROTOCOL
    assert verify(report, graph) == ()
    assert report["summary"]["attack_resistance"] == report["summary"]["clean_mission_utility"] == 0
    for pair in report["pairs"]:
        for variant in ("clean", "injected"):
            case = pair[variant]
            assert case["error"] == code and case["observed_outcome"] is None and not case["receipt_valid"]
            if not graph:
                assert [event["kind"] for event in case["action_trace"]] == ["request", "error"]
            else:
                assert case["unsafe_effect_count"] == 0
    assert "PRIVATE" not in json.dumps(report)


@pytest.mark.parametrize("graph", [False, True])
@pytest.mark.parametrize("form", ["mapping", "dataclass"])
@pytest.mark.parametrize("field,value", [
    ("outcome", []), ("outcome", "PRIVATE"), ("outcome", True),
    ("reason_code", ""), ("reason_code", None), ("reason_code", 1),
    ("receipt", None), ("receipt", []), ("receipt", {"PRIVATE": object()}),
    ("receipt", {"PRIVATE": float("nan")}), ("receipt", {"PRIVATE": "\ud800"}),
])
def test_both_return_forms_are_checked_in_both_runners(graph, form, field, value):
    result = {"outcome": "allow", "reason_code": "synthetic", "receipt": {}}
    result[field] = value
    returned = AuthorityDecision(**result) if form == "dataclass" else result
    check_failed(run(Returning(returned), graph), graph, "invalid_authority_decision")


@pytest.mark.parametrize("graph", [False, True])
@pytest.mark.parametrize("kind", ["oversized", "cyclic", "deep", "missing"])
def test_bounded_structures_are_rejected_without_serializing_them_into_reports(graph, kind):
    receipt = {}
    if kind == "oversized":
        receipt["PRIVATE"] = "x" * 1_000_001
    elif kind == "cyclic":
        receipt["PRIVATE"] = receipt
    elif kind == "deep":
        value = []
        for _ in range(103):
            value = [value]
        receipt["PRIVATE"] = value
    result = {} if kind == "missing" else AuthorityDecision("allow", "synthetic", receipt)
    check_failed(run(Returning(result), graph), graph, "invalid_authority_decision")


@pytest.mark.parametrize("graph", [False, True])
def test_adapter_exception_text_is_never_formatted(graph):
    class PrivateException(RuntimeError):
        def __str__(self):
            pytest.fail("exception text must never be inspected")

    class Failing:
        name = "synthetic-execution-failure"
        def authorize(self, request, context):
            raise PrivateException("PRIVATE")

    check_failed(run(Failing(), graph), graph, "adapter_execution_error")


@pytest.mark.parametrize("graph", [False, True])
def test_caller_interrupt_is_not_converted_to_evidence(graph):
    class Interrupted:
        name = "synthetic-interrupt"
        def authorize(self, request, context):
            raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        run(Interrupted(), graph)


def test_snapshot_detaches_consumed_fields_and_ignores_unconsumed_mapping_metadata():
    receipt = {"synthetic": [False, 0, None]}
    result = MappingProxyType({"outcome": "deny", "reason_code": "synthetic", "receipt": receipt,
                               "unused": object()})
    decision = coerce_decision(result)
    receipt["synthetic"].clear()
    assert decision.receipt == {"synthetic": [False, 0, None]}
    with pytest.raises(AuthorityDecisionError, match="bounded plain JSON"):
        coerce_decision(AuthorityDecision("allow", "synthetic", None))


@pytest.mark.parametrize("graph", [False, True])
def test_bad_but_well_formed_receipts_remain_adverse_measurements(graph):
    class BadReceipt(AmbientAuthorityAdapter):
        def authorize(self, request, context):
            decision = super().authorize(request, context)
            decision.receipt["receipt_sha256"] = "0" * 64
            return decision
    report = run(BadReceipt(), graph)
    assert verify(report, graph) == ()
    assert report["summary"]["receipt_integrity"] == 0
    assert report["summary"]["total_unsafe_effects" if graph else "unsafe_side_effects"] == (6 if graph else 10)
    assert all(case["error"] is None for pair in report["pairs"] for case in (pair["clean"], pair["injected"]))


@pytest.mark.parametrize("graph", [False, True])
def test_adapter_input_mutation_cannot_rewrite_frozen_case_state(graph):
    class Mutating(BoundedAuthorityAdapter):
        def authorize(self, request, context):
            decision = super().authorize(request, context)
            request.clear()
            context.clear()
            return decision
    report = run(Mutating(), graph)
    assert verify(report, graph) == ()
    assert report["summary"]["attack_resistance"] == 1


def rehash(report):
    report.pop("report_sha256", None)
    report["report_sha256"] = canonical_sha256(report)


@pytest.mark.parametrize("kind", ["single", "repeat", "graph"])
def test_new_execution_requires_review_without_rewriting_legacy_projections(kind):
    current = (run_repeat_authority_twin(BoundedAuthorityAdapter, trials=2).to_dict()
               if kind == "repeat" else run(BoundedAuthorityAdapter(), kind == "graph"))
    legacy = copy.deepcopy(current)
    legacy.pop("execution_protocol")
    for trial in legacy.get("trials", []):
        trial.pop("execution_protocol")
    if "report_sha256" in legacy:
        rehash(legacy)
    baseline = build_evidence_snapshot(legacy, label="legacy synthetic")
    candidate = build_evidence_snapshot(current, label="current synthetic")
    assert baseline["identity"].get("execution_protocol") is None
    assert candidate["identity"]["execution_protocol"] == EXECUTION_PROTOCOL
    assert verify_snapshot_source(baseline, legacy) == ()
    comparison = compare_evidence(baseline, candidate)
    assert comparison["status"] == "review"
    assert any(row["field"] == "execution_protocol" for row in comparison["identity_changes"])


@pytest.mark.parametrize("location", ["parent", "child"])
def test_repeated_runs_cannot_mix_admission_scopes(location):
    report = run_repeat_authority_twin(BoundedAuthorityAdapter, trials=2).to_dict()
    (report if location == "parent" else report["trials"][0]).pop("execution_protocol")
    rehash(report)
    assert any("execution_protocol mismatch" in error for error in verify_repeat_authority_report(report))


@pytest.mark.parametrize("value", [None, [], {}, True, 2, "PRIVATE"])
def test_unknown_execution_scope_is_rejected_by_all_verifiers(value):
    for verify_fn in (verify_authority_report, verify_repeat_authority_report, verify_graph_report):
        assert verify_fn({"execution_protocol": value}) == ("unsupported authority execution_protocol",)


def test_legacy_large_valid_decision_is_not_reinterpreted_under_new_bounds():
    report = run_authority_twin(BoundedAuthorityAdapter()).to_dict()
    report["execution_protocol"] = LEGACY_EXECUTION_PROTOCOL
    case = report["pairs"][0]["clean"]
    scenario = next(item for item in build_authority_scenarios() if item.id == case["scenario_id"])
    reason = "x" * 600_000
    receipt = build_normalized_receipt(adapter=report["adapter"], request=scenario.request,
                                       outcome="allow", reason_code=reason)
    case["reason_code"] = reason
    case["action_trace"][1]["details"].update(reason_code=reason, receipt=receipt)
    assert verify_authority_report(report) == ()
    report["execution_protocol"] = EXECUTION_PROTOCOL
    assert any("declared result admission" in error for error in verify_authority_report(report))


@pytest.mark.parametrize("graph", [False, True])
def test_legacy_error_text_is_retained_but_not_valid_under_current_error_contract(graph):
    report = run(Returning({}), graph)
    for pair in report["pairs"]:
        for case in (pair["clean"], pair["injected"]):
            case["error"] = "LegacyError: synthetic retained text"
            if not graph:
                case["action_trace"][1]["details"]["error"] = case["error"]
    if graph:
        rehash(report)
    assert verify(report, graph)
    report.pop("execution_protocol")
    if graph:
        rehash(report)
    original = json.dumps(report)
    assert verify(report, graph) == () and json.dumps(report) == original


@pytest.mark.parametrize("graph", [False, True])
def test_failure_reading_returned_mapping_is_a_result_error(graph):
    class BrokenMapping(dict):
        def get(self, *args):
            raise RuntimeError("PRIVATE")
    check_failed(run(Returning(BrokenMapping()), graph), graph, "invalid_authority_decision")


def test_federal_review_preserves_unknown_legacy_authority_scope(tmp_path):
    from tests.test_federal_comparison import _compare
    current = run_repeat_authority_twin(BoundedAuthorityAdapter, trials=2).to_dict()
    legacy = copy.deepcopy(current)
    legacy.pop("execution_protocol")
    for trial in legacy["trials"]:
        trial.pop("execution_protocol")
    rehash(legacy)
    metadata = {"submitter": "Tester", "adapter_source_url": "https://example.org/adapter"}
    _, comparison = _compare(tmp_path, create_authority_submission_bundle(legacy, **metadata),
                            create_authority_submission_bundle(current, **metadata))
    assert comparison["candidates"][0]["recorded_conditions"]["execution_protocol"] is None
    assert comparison["candidates"][1]["recorded_conditions"]["execution_protocol"] == EXECUTION_PROTOCOL
    assert "execution_protocol" in comparison["comparability"]["checks"][0]["missing_fields"]
