"""Independent hostile-input admission checks for standalone MCP v2 reports."""

from copy import deepcopy

import pytest

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.trace import mcp
from dspy_security_bench.trace.proof import build_trace_evidence


@pytest.fixture
def report():
    evidence = build_trace_evidence({"spans": [{
        "traceId": "a" * 32, "spanId": "b" * 16,
        "startTimeUnixNano": "100", "endTimeUnixNano": "200",
        "attributes": {"mcp.method.name": "tools/call", "dsb.mcp.transport": "stdio"},
    }]})
    result = mcp.analyze_mcp_authorization(evidence)
    assert mcp.verify_mcp_authorization_report(result) == ()
    return result


def _rehash(report):
    report.pop("report_sha256", None)
    report["report_sha256"] = canonical_sha256(report)


@pytest.mark.parametrize("value", [None, True, 1, [], {}, "", "PRIVATE", "A" * 64,
                                  "a" * 63, "a" * 65, "a" * 64 + "\n"])
def test_standalone_source_hash_shape_is_required_even_after_rehash(report, value):
    report["source_evidence_sha256"] = value
    _rehash(report)
    errors = mcp.verify_mcp_authorization_report(report)
    assert errors
    assert "PRIVATE" not in " ".join(errors)


@pytest.mark.parametrize("value", [None, True, 1, [], {}, "", "PRIVATE", "A" * 64,
                                  "a" * 63, "a" * 65, "a" * 64 + "\n"])
def test_claimed_report_hash_must_be_a_digest(report, value):
    report["report_sha256"] = value
    errors = mcp.verify_mcp_authorization_report(report)
    assert errors
    assert "PRIVATE" not in " ".join(errors)


@pytest.mark.parametrize("kind", ["cycle", "deep", "surrogate", "bytes", "nan", "infinity"])
def test_unhashable_source_and_null_claim_cannot_equal_two_failure_sentinels(report, kind):
    if kind == "cycle":
        value = []
        value.append(value)
    elif kind == "deep":
        value = "PRIVATE"
        for _ in range(1100):
            value = [value]
    elif kind == "surrogate":
        value = "\ud800"
    elif kind == "bytes":
        value = b"PRIVATE"
    else:
        value = float("nan" if kind == "nan" else "inf")
    report["source_evidence_sha256"] = value
    report["report_sha256"] = None
    errors = mcp.verify_mcp_authorization_report(report)
    assert errors
    assert "PRIVATE" not in " ".join(errors)


@pytest.mark.parametrize("field", ["requirements", "checks", "summary", "observations"])
@pytest.mark.parametrize("kind", ["cycle", "deep"])
def test_cyclic_and_deep_report_containers_return_errors_not_exceptions(report, field, kind):
    value = [] if kind == "cycle" else "PRIVATE"
    if kind == "cycle":
        value.append(value)
    else:
        for _ in range(1100):
            value = [value]
    report[field] = value
    report["report_sha256"] = None
    errors = mcp.verify_mcp_authorization_report(report)
    assert errors
    assert "PRIVATE" not in " ".join(errors)


@pytest.mark.parametrize("field", ["applicable_spans", "observed_spans", "failed_spans",
                                  "missing_spans", "unclassified_spans"])
@pytest.mark.parametrize("kind", ["float", "boolean"])
def test_derived_check_counters_reject_numeric_lookalikes_after_rehash(report, field, kind):
    value = report["checks"][0][field]
    report["checks"][0][field] = float(value) if kind == "float" else bool(value)
    _rehash(report)
    assert mcp.verify_mcp_authorization_report(report)


@pytest.mark.parametrize("field", ["observation_count", "http_observation_count",
                                  "stdio_observation_count", "unknown_transport_observation_count",
                                  "pass", "fail", "not_observed", "not_applicable",
                                  "required_check_count", "required_pass_count"])
def test_summary_integer_representation_is_recomputed_exactly(report, field):
    report["summary"][field] = float(report["summary"][field])
    _rehash(report)
    assert mcp.verify_mcp_authorization_report(report)


@pytest.mark.parametrize("field", ["coverage_complete", "conformance_ready", "review_required"])
def test_summary_booleans_reject_integer_lookalikes(report, field):
    report["summary"][field] = int(report["summary"][field])
    _rehash(report)
    assert mcp.verify_mcp_authorization_report(report)


def test_requirement_boolean_is_not_an_integer(report):
    report["requirements"][0]["required_for_http"] = 1
    _rehash(report)
    assert mcp.verify_mcp_authorization_report(report)


def test_observation_limit_is_native_even_with_consistent_derived_data(report):
    report["observations"] *= 10001
    report["checks"] = mcp._evaluate_checks(report["observations"])
    report["summary"] = mcp._summary(report["observations"], report["checks"])
    _rehash(report)
    assert mcp.verify_mcp_authorization_report(report)


@pytest.mark.parametrize("value", [None, True, 0, "PRIVATE", [], ["PRIVATE"]])
def test_nonobject_reports_fail_with_safe_errors(value):
    errors = mcp.verify_mcp_authorization_report(value)
    assert errors
    assert "PRIVATE" not in " ".join(errors)


@pytest.mark.parametrize("value", [True, 0, "PRIVATE", [], ["PRIVATE"]])
def test_nonobject_bound_source_evidence_fails_without_throwing(report, value):
    errors = mcp.verify_mcp_authorization_report(report, value)
    assert errors
    assert "PRIVATE" not in " ".join(errors)


@pytest.mark.parametrize("field", ["transport", "resource", "decision", "authorization_error"])
def test_invalid_unicode_observations_return_errors(report, field):
    report["observations"][0][field] = "PRIVATE\ud800"
    report["report_sha256"] = None
    errors = mcp.verify_mcp_authorization_report(report)
    assert errors
    assert "PRIVATE" not in " ".join(errors)


def test_verification_does_not_mutate_the_submitted_report(report):
    original = deepcopy(report)
    assert mcp.verify_mcp_authorization_report(report) == ()
    assert report == original
