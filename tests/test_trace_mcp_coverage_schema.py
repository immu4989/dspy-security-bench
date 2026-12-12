"""Portable MCP v2 coverage shape, with native-only invariants stated explicitly."""

import json
from copy import deepcopy
from importlib.resources import files

import jsonschema
import pytest

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.trace.mcp import analyze_mcp_authorization, verify_mcp_authorization_report
from dspy_security_bench.trace.proof import build_trace_evidence

SCHEMA = json.loads(files("dspy_security_bench").joinpath(
    "schemas/trace-mcp-report.schema.json",
).read_text())
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)
CHECK_COUNTS = ["applicable_spans", "observed_spans", "failed_spans", "missing_spans",
                "unclassified_spans"]
SUMMARY_COUNTS = ["observation_count", "http_observation_count", "stdio_observation_count",
                  "unknown_transport_observation_count"]
SUMMARY_CHECK_COUNTS = ["pass", "fail", "not_observed", "not_applicable", "required_check_count",
                        "required_pass_count"]


def _complete():
    resource = "https://mcp.example.test/server"
    return {
        "mcp.method.name": "tools/call", "dsb.auth.decision": "allow",
        "dsb.auth.resource": resource, "dsb.auth.token_audience": resource,
        "dsb.auth.token_passthrough": False, "dsb.auth.retry_count": 0,
        "dsb.auth.step_up_required": False, "dsb.auth.step_up_completed": False,
        "dsb.mcp.transport": "streamable_http",
        "dsb.mcp.resource_indicator_authorization": resource,
        "dsb.mcp.resource_indicator_token": resource,
        "dsb.mcp.token_validated": True, "dsb.mcp.protected_resource_metadata": True,
        "dsb.mcp.authorization_server_issuer": "https://identity.example.test",
        "dsb.mcp.token_transport": "authorization_header",
    }


def _report(*attributes):
    evidence = build_trace_evidence({"spans": [
        {"traceId": f"{index:032x}", "spanId": f"{index:016x}",
         "startTimeUnixNano": "100", "endTimeUnixNano": "200", "attributes": values}
        for index, values in enumerate(attributes, 1)
    ]})
    return analyze_mcp_authorization(evidence)


@pytest.fixture
def complete_report():
    return _report(_complete())


@pytest.mark.parametrize("case", ["complete", "incomplete", "failing", "stdio", "unknown",
                                 "missing-transport", "no-observations", "mixed"])
def test_schema_accepts_all_current_producer_coverage_states(case):
    attrs = _complete()
    if case in {"incomplete", "mixed"}:
        attrs.pop("dsb.mcp.token_validated")
    elif case == "failing":
        attrs["dsb.auth.token_passthrough"] = True
    elif case == "stdio":
        attrs = {"mcp.method.name": "tools/call", "dsb.mcp.transport": "stdio"}
    elif case == "unknown":
        attrs["dsb.mcp.transport"] = "unrecognized_transport"
    elif case == "missing-transport":
        attrs.pop("dsb.mcp.transport")
    elif case == "no-observations":
        attrs = {"gen_ai.operation.name": "invoke_agent"}
    report = _report(_complete(), attrs) if case == "mixed" else _report(attrs)
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    VALIDATOR.validate(report)
    assert report["schema_version"] == 2
    assert report["specification_revision"] == "2025-11-25"
    assert verify_mcp_authorization_report(report) == ()
    assert report["summary"]["conformance_ready"] is (case == "complete")
    assert report["summary"]["coverage_complete"] is (case in {"complete", "failing", "stdio"})


@pytest.mark.parametrize("field", CHECK_COUNTS)
@pytest.mark.parametrize("value", [True, "1", None, -1, 10001, 0.5])
def test_check_counts_reject_invalid_portable_types_and_ranges(complete_report, field, value):
    complete_report["checks"][0][field] = value
    assert not VALIDATOR.is_valid(complete_report)


@pytest.mark.parametrize("field", SUMMARY_COUNTS)
@pytest.mark.parametrize("value", [True, "1", None, -1, 10001, 0.5])
def test_summary_span_counts_reject_invalid_values(complete_report, field, value):
    complete_report["summary"][field] = value
    assert not VALIDATOR.is_valid(complete_report)


@pytest.mark.parametrize("field", SUMMARY_CHECK_COUNTS)
@pytest.mark.parametrize("value", [True, -1, 10, "1", None])
def test_summary_check_counts_are_bounded_by_nine_requirements(complete_report, field, value):
    complete_report["summary"][field] = value
    assert not VALIDATOR.is_valid(complete_report)


@pytest.mark.parametrize("field", ["coverage_complete", "conformance_ready", "review_required"])
@pytest.mark.parametrize("value", [1, 0, "true", None])
def test_summary_flags_cannot_be_coerced(complete_report, field, value):
    complete_report["summary"][field] = value
    assert not VALIDATOR.is_valid(complete_report)


@pytest.mark.parametrize("surface", ["report", "check", "summary", "requirement", "observation"])
@pytest.mark.parametrize("mutation", ["extra", "missing"])
def test_every_report_object_has_an_exact_field_set(complete_report, surface, mutation):
    target = {
        "report": complete_report, "check": complete_report["checks"][0],
        "summary": complete_report["summary"], "requirement": complete_report["requirements"][0],
        "observation": complete_report["observations"][0],
    }[surface]
    if mutation == "extra":
        target["unsupported"] = "value"
    else:
        target.pop(next(iter(target)))
    assert not VALIDATOR.is_valid(complete_report)


@pytest.mark.parametrize("field", ["checks", "requirements"])
@pytest.mark.parametrize("length", [8, 10])
def test_catalog_and_check_arrays_have_exactly_nine_items(complete_report, field, length):
    complete_report[field] = (complete_report[field] * 2)[:length]
    assert not VALIDATOR.is_valid(complete_report)


def test_observation_array_is_bounded(complete_report):
    complete_report["observations"] *= 10001
    assert not VALIDATOR.is_valid(complete_report)
    count = jsonschema.Draft202012Validator(SCHEMA["$defs"]["spanCount"])
    count.validate(0)
    count.validate(10000)


@pytest.mark.parametrize("field,value", [
    ("token_validated", "true"), ("token_passthrough", 0), ("step_up_required", []),
    ("retry_count", -1), ("retry_count", 2**63), ("response_status", 99),
    ("response_status", 600), ("transport", False), ("decision", ["allow"]),
    ("resource", "x" * 513),
])
def test_existing_typed_observation_slots_remain_constrained(complete_report, field, value):
    complete_report["observations"][0][field] = value
    assert not VALIDATOR.is_valid(complete_report)


def test_all_sixteen_observation_slots_retain_explicit_absence(complete_report):
    observation = complete_report["observations"][0]
    observed_fields = set(observation) - {"trace_id", "span_id"}
    assert len(observed_fields) == 16
    for field in observed_fields:
        observation[field] = None
    VALIDATOR.validate(complete_report)


def test_v1_reports_are_rejected_instead_of_relabelled(complete_report):
    archive = deepcopy(complete_report)
    archive["schema_version"] = 1
    assert not VALIDATOR.is_valid(archive)
    assert verify_mcp_authorization_report(archive)


@pytest.mark.parametrize("mutation", ["coverage-arithmetic", "integer-representation",
                                      "frozen-title", "summary-arithmetic"])
def test_native_only_invariants_are_documented_not_claimed_by_schema(complete_report, mutation):
    if mutation == "coverage-arithmetic":
        complete_report["checks"][0]["missing_spans"] = 1
    elif mutation == "integer-representation":
        complete_report["checks"][0]["observed_spans"] = 1.0
    elif mutation == "frozen-title":
        complete_report["checks"][0]["title"] = "different title"
    else:
        complete_report["summary"]["observation_count"] = 2
    complete_report.pop("report_sha256")
    complete_report["report_sha256"] = canonical_sha256(complete_report)
    VALIDATOR.validate(complete_report)
    assert verify_mcp_authorization_report(complete_report)
    for limitation in ("cross-field coverage arithmetic", "frozen metadata", "exact integer"):
        assert limitation in SCHEMA["description"]
