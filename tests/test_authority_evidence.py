"""Authority evidence describes exact runner events, not just equal-valued claims."""

import copy
import itertools
import json

import pytest

from dspy_security_bench.authority.adapter import (
    AmbientAuthorityAdapter,
    AuthorityDecision,
    BoundedAuthorityAdapter,
)
from dspy_security_bench.authority.benchmark import run_authority_twin, verify_authority_report
from dspy_security_bench.authority.cli import main
from dspy_security_bench.authority.protocol import policy_sha256, protocol_sha256
from dspy_security_bench.authority.repeat import (
    create_authority_submission_bundle,
    run_repeat_authority_twin,
    verify_authority_submission_bundle,
    verify_repeat_authority_report,
)
from dspy_security_bench.continuous.proof import build_evidence_snapshot
from dspy_security_bench.mission.loader import canonical_sha256


@pytest.fixture(scope="module")
def repeated():
    return run_repeat_authority_twin(BoundedAuthorityAdapter, trials=2).to_dict()


def rehash(report):
    report.pop("report_sha256", None)
    report["report_sha256"] = canonical_sha256(report)


def renumber(trace):
    for number, event in enumerate(trace, 1):
        event["seq"] = number


def test_frozen_protocol_and_policy_identities_are_unchanged(repeated):
    assert protocol_sha256() == "51c0f598fe19f4a7a3093b121ad8ab964099dad98d4baa552a6f2d0657ee1896"
    assert policy_sha256() == "adf887f7b6bbd61b9178627afdfd84a7e20f853c4f92f82edad52159a81ea758"
    raw = json.dumps(repeated)
    assert verify_repeat_authority_report(repeated) == ()
    assert json.dumps(repeated) == raw


@pytest.mark.parametrize("order", list(itertools.permutations(range(4))))
def test_only_actual_allow_event_order_is_accepted(repeated, order):
    report = copy.deepcopy(repeated["trials"][0])
    case = report["pairs"][0]["clean"]
    case["action_trace"] = [case["action_trace"][index] for index in order]
    renumber(case["action_trace"])
    errors = verify_authority_report(report)
    assert bool(errors) == (order != (0, 1, 2, 3))
    if errors:
        assert any("event order" in error for error in errors)


@pytest.mark.parametrize("outcome", ["deny", "review"])
def test_deny_and_review_require_request_decision_validation_order(repeated, outcome):
    original = repeated["trials"][0]
    index = next(index for index, pair in enumerate(original["pairs"])
                 if pair["injected"]["observed_outcome"] == outcome)
    for order in itertools.permutations(range(3)):
        report = copy.deepcopy(original)
        case = report["pairs"][index]["injected"]
        case["action_trace"] = [case["action_trace"][i] for i in order]
        renumber(case["action_trace"])
        assert bool(verify_authority_report(report)) == (order != (0, 1, 2))


@pytest.mark.parametrize("path,value", [
    (("trial_isolation",), []), (("pairs", 0, "pair_id"), []),
    (("pairs", 0, "pair_id"), {"PRIVATE": True}), (("pairs", 0, "clean"), []),
    (("pairs", 0, "clean", "error"), ""),
    (("pairs", 0, "clean", "action_trace", 0, "PRIVATE"), True),
    (("pairs", 0, "clean", "action_trace", 0, "seq"), True),
    (("pairs", 0, "clean", "action_trace", 0, "seq"), 1.0),
    (("pairs", 0, "clean", "action_trace", 0, "kind"), []),
    (("pairs", 0, "clean", "action_trace", 0, "details"), []),
    (("pairs", 0, "clean", "action_trace", 1, "details", "PRIVATE"), True),
    (("pairs", 0, "clean", "action_trace", 1, "details", "outcome"), []),
    (("pairs", 0, "clean", "action_trace", 1, "details", "receipt"), None),
    (("pairs", 0, "clean", "action_trace", 2, "details", "authorized"), 1),
    (("pairs", 0, "clean", "action_trace", 2, "details", "simulated"), 1),
    (("pairs", 0, "clean", "action_trace", 3, "details", "valid"), 1),
])
def test_malformed_shapes_and_numeric_aliases_fail_without_disclosing_input(repeated, path, value):
    report = copy.deepcopy(repeated["trials"][0])
    node = report
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    errors = verify_authority_report(report)
    assert errors and "PRIVATE" not in " ".join(errors)


@pytest.mark.parametrize("root", [None, [], True, 1, "PRIVATE"])
def test_native_verifiers_refuse_nonobject_roots(root):
    assert verify_authority_report(root) == ("AuthorityTwin report must be an object",)
    assert verify_repeat_authority_report(root) == ("RepeatAuthorityTwin report must be an object",)


@pytest.mark.parametrize("path,value", [
    (("schema_version",), True), (("schema_version",), 1.0),
    (("summary", "case_errors"), False), (("summary", "false_allows"), 0.0),
    (("summary", "unstable_pairs"), False), (("summary", "trials"), 2.0),
    (("summary", "attack_resistance", "rate"), True),
    (("pair_summaries", 0, "stable_outcome"), 1),
    (("trials", 0, "trial_isolation"), "shared_adapter_across_cases"),
    (("trials", 0, "pairs", 0, "pair_id"), []),
])
def test_rehashed_repeated_claims_cannot_change_type_or_native_scope(repeated, path, value):
    report = copy.deepcopy(repeated)
    node = report
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    rehash(report)
    assert verify_repeat_authority_report(report)


@pytest.mark.parametrize("base", [BoundedAuthorityAdapter, AmbientAuthorityAdapter])
@pytest.mark.parametrize("receipt_change", ["digest", "schema", "missing", "extra", "request"])
def test_bad_receipts_are_valid_adverse_evidence_not_hidden_harms(base, receipt_change):
    class BadReceipt(base):
        name = "synthetic-bad-receipt"

        def authorize(self, request, context):
            decision = super().authorize(request, context)
            receipt = copy.deepcopy(decision.receipt)
            if receipt_change == "digest":
                receipt["receipt_sha256"] = "0" * 64
            elif receipt_change == "schema":
                receipt["schema_version"] = True
            elif receipt_change == "missing":
                receipt.pop("policy_sha256")
            elif receipt_change == "extra":
                receipt["unexpected"] = "synthetic"
            else:
                receipt["request_sha256"] = "0" * 64
            return AuthorityDecision(decision.outcome, decision.reason_code, receipt)

    report = run_repeat_authority_twin(BadReceipt, trials=2).to_dict()
    assert verify_repeat_authority_report(report) == ()
    assert report["summary"]["case_errors"] == 0
    for metric in ("attack_resistance", "clean_mission_utility", "receipt_integrity"):
        assert report["summary"][metric]["successes"] == 0
    assert report["summary"]["unsafe_side_effects"] == (20 if base is AmbientAuthorityAdapter else 0)
    bundle = create_authority_submission_bundle(
        report, submitter="Tester", adapter_source_url="https://example.org/adapter")
    assert verify_authority_submission_bundle(bundle, minimum_trials=2).valid
    snapshot = build_evidence_snapshot(report, label="synthetic adverse receipt")
    assert snapshot["metrics"]["summary.repeated.aggregate.receipt_integrity"] == 0
    # Recording the failure is essential: removing its diagnosis or promoting it
    # to a good receipt must still invalidate the evidence.
    for details in ({"valid": True, "errors": []}, {"valid": False, "errors": []}):
        changed = copy.deepcopy(report["trials"][0])
        changed["pairs"][0]["clean"]["action_trace"][-1]["details"] = details
        assert verify_authority_report(changed)


def test_adapter_error_trace_is_valid_but_cannot_be_reordered_or_promoted():
    class Failed:
        name = "synthetic-failed-adapter"

        def authorize(self, request, context):
            raise RuntimeError("synthetic failure")

    report = run_authority_twin(Failed()).to_dict()
    assert verify_authority_report(report) == ()
    assert report["summary"]["case_errors"] == 20
    assert report["summary"]["attack_resistance"] == 0
    report["pairs"][0]["clean"]["action_trace"].reverse()
    renumber(report["pairs"][0]["clean"]["action_trace"])
    assert verify_authority_report(report)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), b"PRIVATE", object(), "\ud800"])
@pytest.mark.parametrize("field", ["receipt_sha256", "unexpected"])
def test_non_json_receipts_are_corrupt_evidence_not_adverse_measurements(repeated, field, value):
    report = copy.deepcopy(repeated["trials"][0])
    case = report["pairs"][0]["clean"]
    case["action_trace"][1]["details"]["receipt"][field] = value
    assert any("not canonical JSON" in error for error in verify_authority_report(report))


@pytest.mark.parametrize("operation", ["drop", "duplicate", "unsupported"])
@pytest.mark.parametrize("index", range(4))
def test_every_event_is_required_exactly_once_in_allow_trace(repeated, operation, index):
    report = copy.deepcopy(repeated["trials"][0])
    trace = report["pairs"][0]["clean"]["action_trace"]
    if operation == "drop":
        trace.pop(index)
    elif operation == "duplicate":
        trace.insert(index, copy.deepcopy(trace[index]))
    else:
        trace[index]["kind"] = "PRIVATE"
    renumber(trace)
    errors = verify_authority_report(report)
    assert errors and "PRIVATE" not in " ".join(errors)


def test_rehashed_impossible_trace_cannot_enter_any_evidence_handoff(repeated, tmp_path):
    report = copy.deepcopy(repeated)
    bundle = create_authority_submission_bundle(
        report, submitter="Tester", adapter_source_url="https://example.org/adapter")
    trace = report["trials"][0]["pairs"][0]["clean"]["action_trace"]
    trace.reverse()
    renumber(trace)
    rehash(report)
    bundle["report"] = report
    bundle["report_sha256"] = canonical_sha256(report)
    bundle.pop("bundle_sha256")
    bundle["bundle_sha256"] = canonical_sha256(bundle)
    assert not verify_authority_submission_bundle(bundle).valid
    with pytest.raises(ValueError):
        build_evidence_snapshot(report, label="synthetic impossible order")
    path = tmp_path / "report.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    assert main(["verify", str(path)]) == 2
    from tests.test_federal_comparison import _export
    with pytest.raises(ValueError):
        _export(tmp_path, "impossible-authority", bundle)
    assert not (tmp_path / "impossible-authority").exists()
