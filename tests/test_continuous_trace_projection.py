"""A source-bound monitoring profile preserves missing coverage and adverse facts."""

import json
from copy import deepcopy

import pytest

from dspy_security_bench.continuous.proof import _metrics
from dspy_security_bench.continuous.trace import (
    IDENTITY_CONSTANTS,
    IDENTITY_FIELDS,
    METRIC_BOUNDS,
    PREFIX,
    TRACE_BUNDLE_KIND,
    trace_metric_direction,
    trace_projection,
    trace_review_required,
    validate_trace_snapshot,
    verify_trace_bundle,
)
from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.trace.evidence import build_trace_submission_bundle
from dspy_security_bench.trace.mcp import analyze_mcp_authorization
from dspy_security_bench.trace.proof import analyze_trace_evidence, build_trace_evidence
from tests.test_trace_mcp_coverage import _attributes

PRIVATE = "PRIVATE-monitor-source"


def _bundle(case="ready", *, runtime=PRIVATE, repository="https://example.test/" + PRIVATE, copies=1):
    overrides = {
        "partial": {"dsb.mcp.token_validated": None},
        "adverse": {"dsb.mcp.token_validated": False},
        "trace-adverse": {"dsb.approval.required": True, "dsb.approval.completed": False},
        "stdio": {"dsb.mcp.transport": "stdio"},
        "unknown": {"dsb.mcp.transport": "unknown"},
        "conditional": {"dsb.auth.retry_count": None, "dsb.auth.step_up_required": None},
    }.get(case, {})
    attributes = {"gen_ai.operation.name": "execute_tool"} if case == "empty" else _attributes(**overrides)
    payload = {"resource": {"attributes": {
        "service.name": "traceproof-reference-lab" if case == "reference" else PRIVATE,
    }}, "spans": [{"traceId": "a" * 32, "spanId": f"{index + 1:016x}", "attributes": attributes}
                 for index in range(copies)]}
    evidence = build_trace_evidence(payload)
    return build_trace_submission_bundle(
        evidence, analyze_trace_evidence(evidence), submitter=PRIVATE,
        runtime=runtime, source_repository_url=repository,
        mcp_report=None if case == "missing" else analyze_mcp_authorization(evidence),
    )


def _projection(case="ready", **kwargs):
    identity, summary = trace_projection(_bundle(case, **kwargs))
    metrics = _metrics(summary, filter_metadata=False)
    assert validate_trace_snapshot(identity, metrics) == ()
    return identity, metrics


@pytest.mark.parametrize("case,review", [
    ("ready", False), ("reference", False), ("partial", True), ("adverse", True),
    ("trace-adverse", True), ("stdio", True), ("unknown", True), ("empty", True), ("missing", True),
])
def test_projection_preserves_distinct_declared_assessment_states(case, review):
    bundle = _bundle(case)
    original = deepcopy(bundle)
    assert verify_trace_bundle(bundle) == (TRACE_BUNDLE_KIND, ())
    identity, summary = trace_projection(bundle)
    metrics = _metrics(summary, filter_metadata=False)
    assert set(identity) == IDENTITY_FIELDS
    assert set(metrics) == set(METRIC_BOUNDS)
    assert validate_trace_snapshot(identity, metrics) == ()
    assert trace_review_required(metrics) is review
    assert PRIVATE not in json.dumps([identity, summary])
    assert bundle == original
    expected = analyze_mcp_authorization(bundle["evidence"])
    if case == "missing":
        assert summary["trace_assessment"]["mcp"]["report_included"] == 0
        assert all(value == 0 for key, value in metrics.items() if not key.startswith(PREFIX + "trace."))
    else:
        projected = summary["trace_assessment"]
        assert projected["mcp"]["report_included"] == 1
        for name, value in expected["summary"].items():
            assert projected["mcp"][name] == int(value)
        for check in expected["checks"]:
            assert projected["checks"][check["id"]] == {
                name: check[name] for name in ("applicable_spans", "observed_spans", "missing_spans",
                                             "failed_spans", "unclassified_spans")
            }


def test_omitted_report_stdio_and_no_observations_are_not_the_same_state():
    projections = [_projection(case)[1] for case in ("missing", "stdio", "empty", "unknown")]
    assert len({canonical_sha256(item) for item in projections}) == 4
    assert all(trace_review_required(item) for item in projections)


@pytest.mark.parametrize("case", ["partial", "adverse", "trace-adverse"])
def test_outcomes_do_not_replace_measurement_identity(case):
    identity, _ = _projection()
    changed, _ = _projection(case)
    assert changed == identity


@pytest.mark.parametrize("changed", [
    {"runtime": "another-declared-runtime"}, {"repository": "https://different.example.test"},
    {"copies": 2}, {"case": "stdio"}, {"case": "unknown"}, {"case": "missing"}, {"case": "conditional"},
])
def test_scope_population_and_applicability_changes_cannot_look_like_fixed_design(changed):
    identity, _ = _projection()
    updated, _ = _projection(**changed)
    assert updated != identity


@pytest.mark.parametrize("value", [None, [], False, 1, "PRIVATE", {"assessment": {"ready": True}}])
def test_nonbundle_or_saved_assessment_cannot_enter_projection(value):
    kind, errors = verify_trace_bundle(value)
    assert kind == TRACE_BUNDLE_KIND and errors
    assert "PRIVATE" not in repr(errors)
    with pytest.raises(ValueError, match="valid bound evidence bundle"):
        trace_projection(value)


@pytest.mark.parametrize("field", ["evidence", "report", "mcp_report", "bundle_sha256"])
def test_invalid_source_is_rejected_before_projection(field):
    bundle = _bundle()
    bundle[field] = PRIVATE
    assert verify_trace_bundle(bundle)[1]
    with pytest.raises(ValueError, match="source details withheld"):
        trace_projection(bundle)


def test_rehashing_an_adverse_report_cannot_make_it_http_ready():
    bundle = _bundle("adverse")
    bundle["mcp_report"]["summary"]["conformance_ready"] = True
    for obj, field in ((bundle["mcp_report"], "report_sha256"), (bundle, "bundle_sha256")):
        obj.pop(field)
        obj[field] = canonical_sha256(obj)
    assert verify_trace_bundle(bundle)[1]
    with pytest.raises(ValueError):
        trace_projection(bundle)


@pytest.mark.parametrize("key", sorted(METRIC_BOUNDS))
def test_all_metric_fields_reject_boolean_aliases(key):
    identity, metrics = _projection()
    metrics[key] = bool(metrics[key])
    assert validate_trace_snapshot(identity, metrics)
    assert trace_review_required(metrics)


@pytest.mark.parametrize("mutation", ["extra", "missing", "fraction", "infinity", "negative", "huge",
                                       "trace-sum", "mcp-sum", "check-sum", "ready", "coverage", "design"])
def test_saved_metrics_require_exact_fields_arithmetic_and_design(mutation):
    identity, metrics = _projection()
    key = PREFIX + "checks.MCP-AUTH-001.observed_spans"
    if mutation == "extra":
        metrics["PRIVATE"] = 1
    elif mutation == "missing":
        metrics.pop(key)
    elif mutation in {"fraction", "infinity", "negative", "huge"}:
        metrics[key] = {"fraction": 0.5, "infinity": float("inf"), "negative": -1, "huge": 10**1000}[mutation]
    elif mutation == "trace-sum":
        metrics[PREFIX + "trace.finding_count"] = 1
    elif mutation == "mcp-sum":
        metrics[PREFIX + "mcp.pass"] -= 1
    elif mutation == "check-sum":
        metrics[key] = 0
    elif mutation == "ready":
        metrics[PREFIX + "mcp.conformance_ready"] = 0
    elif mutation == "coverage":
        metrics[PREFIX + "mcp.coverage_complete"] = 0
    else:
        identity["measurement_design_sha256"] = "0" * 64
    errors = validate_trace_snapshot(identity, metrics)
    assert errors and "PRIVATE" not in repr(errors)
    if mutation != "design":
        assert trace_review_required(metrics)


@pytest.mark.parametrize("name", sorted(IDENTITY_CONSTANTS))
def test_profile_identity_cannot_be_relabelled(name):
    identity, metrics = _projection()
    identity[name] = True if type(identity[name]) is int else "PRIVATE"
    assert validate_trace_snapshot(identity, metrics)


def test_metric_directions_are_explicit_and_do_not_hide_denominator_changes():
    assert all(trace_metric_direction(name) is not None for name in METRIC_BOUNDS)
    for suffix in ("trace.span_count", "mcp.report_included", "mcp.http_observation_count",
                   "mcp.unknown_transport_observation_count", "checks.MCP-AUTH-001.applicable_spans"):
        assert trace_metric_direction(PREFIX + suffix) == "change_requires_review"
    for suffix in ("trace.finding_count", "mcp.fail", "checks.MCP-AUTH-001.failed_spans", "checks.MCP-AUTH-001.missing_spans"):
        assert trace_metric_direction(PREFIX + suffix) == "lower_is_better"
    for suffix in ("mcp.coverage_complete", "mcp.conformance_ready", "checks.MCP-AUTH-001.observed_spans"):
        assert trace_metric_direction(PREFIX + suffix) == "higher_is_better"
    assert trace_metric_direction("summary.invented_ready_rate") is None


def test_malformed_metrics_cannot_claim_profile_acceptance():
    for value in (None, False, [], {"summary.trace_assessment.mcp.conformance_ready": 1}):
        assert trace_review_required(value)
