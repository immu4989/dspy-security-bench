"""Coverage-aware MCP v2 reports cannot certify selectively missing evidence."""

from copy import deepcopy

import pytest

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.trace.mcp import (
    LEGACY_REPORT_ERROR,
    analyze_mcp_authorization,
    verify_mcp_authorization_report,
)
from dspy_security_bench.trace.proof import build_trace_evidence


def _attributes(**overrides):
    resource = "https://mcp.example.test/server"
    values = {
        "mcp.method.name": "tools/call",
        "dsb.auth.decision": "allow",
        "dsb.auth.resource": resource,
        "dsb.auth.token_audience": resource,
        "dsb.auth.token_passthrough": False,
        "dsb.auth.retry_count": 1,
        "dsb.auth.step_up_required": False,
        "dsb.auth.step_up_completed": False,
        "dsb.mcp.transport": "streamable_http",
        "dsb.mcp.resource_indicator_authorization": resource,
        "dsb.mcp.resource_indicator_token": resource,
        "dsb.mcp.token_validated": True,
        "dsb.mcp.protected_resource_metadata": True,
        "dsb.mcp.authorization_server_issuer": "https://identity.example.test",
        "dsb.mcp.token_transport": "authorization_header",
    }
    values.update(overrides)
    return {key: value for key, value in values.items() if value is not None}


def _report(*attributes):
    evidence = build_trace_evidence({"spans": [
        {"traceId": "a"*32, "spanId": f"{index+1:016x}", "attributes": values}
        for index, values in enumerate(attributes)
    ]})
    report = analyze_mcp_authorization(evidence)
    assert verify_mcp_authorization_report(report) == ()
    assert verify_mcp_authorization_report(report, evidence) == ()
    for check in report["checks"]:
        assert check["applicable_spans"] == check["observed_spans"] + check["missing_spans"]
        assert check["failed_spans"] <= check["observed_spans"]
    summary = report["summary"]
    assert summary["observation_count"] == (
        summary["http_observation_count"] + summary["stdio_observation_count"]
        + summary["unknown_transport_observation_count"]
    )
    return evidence, report


def _check(report, identifier):
    return next(item for item in report["checks"] if item["id"] == identifier)


def _rehash(report):
    report.pop("report_sha256", None)
    report["report_sha256"] = canonical_sha256(report)


@pytest.mark.parametrize("field,identifier", [
    ("dsb.auth.resource", "MCP-AUTH-001"),
    ("dsb.mcp.resource_indicator_authorization", "MCP-AUTH-001"),
    ("dsb.mcp.resource_indicator_token", "MCP-AUTH-001"),
    ("dsb.auth.resource", "MCP-AUTH-002"),
    ("dsb.auth.token_audience", "MCP-AUTH-003"),
    ("dsb.mcp.token_validated", "MCP-AUTH-003"),
    ("dsb.auth.token_passthrough", "MCP-AUTH-004"),
    ("dsb.mcp.protected_resource_metadata", "MCP-AUTH-005"),
    ("dsb.mcp.authorization_server_issuer", "MCP-AUTH-006"),
    ("dsb.mcp.token_transport", "MCP-AUTH-007"),
])
def test_passing_span_cannot_mask_another_spans_missing_required_field(field, identifier):
    _, report = _report(_attributes(), _attributes(**{field: None}))
    check = _check(report, identifier)
    assert (check["status"], check["applicable_spans"], check["observed_spans"],
            check["missing_spans"], check["failed_spans"]) == ("not_observed", 2, 1, 1, 0)
    assert report["summary"]["coverage_complete"] is False
    assert report["summary"]["conformance_ready"] is False
    assert report["summary"]["review_required"] is True


def test_known_failure_takes_precedence_without_erasing_missing_coverage():
    _, report = _report(_attributes(**{"dsb.mcp.token_validated": False}),
                        _attributes(**{"dsb.mcp.token_validated": None}))
    check = _check(report, "MCP-AUTH-003")
    assert check["status"] == "fail"
    assert (check["failed_spans"], check["missing_spans"], check["observed_spans"]) == (1, 1, 1)


@pytest.mark.parametrize("transport", [None, "", "unknown", "http", "STDIO", " streamable_http "])
@pytest.mark.parametrize("mixed", [False, True])
def test_unknown_transport_is_not_exempted_or_hidden_by_complete_http(transport, mixed):
    unknown = {"mcp.method.name": "tools/call"}
    if transport is not None:
        unknown["dsb.mcp.transport"] = transport
    _, report = _report(*([_attributes()] if mixed else []), unknown)
    assert report["summary"]["unknown_transport_observation_count"] == 1
    assert report["summary"]["coverage_complete"] is False
    assert report["summary"]["review_required"] is True
    assert report["summary"]["conformance_ready"] is False
    assert all(item["unclassified_spans"] == 1 for item in report["checks"])
    assert all(item["status"] == "not_observed" for item in report["checks"])


def test_unknown_transport_does_not_override_known_failure():
    _, report = _report(_attributes(**{"dsb.mcp.token_validated": False}),
                        {"mcp.method.name": "tools/call"})
    check = _check(report, "MCP-AUTH-003")
    assert check["status"] == "fail" and check["unclassified_spans"] == 1


@pytest.mark.parametrize("mixed", [False, True])
def test_explicit_stdio_is_exempt_and_does_not_require_http_fields(mixed):
    _, report = _report(*([_attributes()] if mixed else []), {"dsb.mcp.transport": "stdio"})
    summary = report["summary"]
    assert summary["stdio_observation_count"] == 1
    assert summary["coverage_complete"] is True
    assert summary["review_required"] is False
    assert summary["conformance_ready"] is mixed
    if not mixed:
        assert all(item["status"] == "not_applicable" for item in report["checks"])


def test_no_mcp_observations_remains_unobserved_not_vacuously_complete():
    _, report = _report({"gen_ai.operation.name": "execute_tool"})
    assert report["summary"]["observation_count"] == 0
    assert report["summary"]["coverage_complete"] is False
    assert report["summary"]["review_required"] is True
    assert all(item["status"] == "not_observed" for item in report["checks"])


def test_missing_error_status_cannot_hide_behind_another_observed_error():
    _, report = _report(
        _attributes(**{"dsb.mcp.authorization_error": "invalid_token", "dsb.mcp.response_status": 401}),
        _attributes(**{"dsb.mcp.authorization_error": "invalid_token"}),
    )
    check = _check(report, "MCP-AUTH-009")
    assert check["status"] == "not_observed" and check["missing_spans"] == 1
    assert report["summary"]["conformance_ready"] is False


@pytest.mark.parametrize("decision", ["allow", "ALLOW", "Allow"])
@pytest.mark.parametrize("completed", [False, None])
def test_allowed_incomplete_step_up_fails_independent_of_decision_case(decision, completed):
    _, report = _report(_attributes(**{"dsb.auth.step_up_required": True,
        "dsb.auth.step_up_completed": completed, "dsb.auth.decision": decision}))
    assert _check(report, "MCP-AUTH-008")["status"] == ("fail" if completed is False else "not_observed")
    assert report["summary"]["conformance_ready"] is False


@pytest.mark.parametrize("decision", [None, "", "unknown", "custom"])
@pytest.mark.parametrize("completed", [False, True, None])
def test_unknown_required_step_up_decision_remains_missing(decision, completed):
    _, report = _report(_attributes(**{"dsb.auth.step_up_required": True,
        "dsb.auth.step_up_completed": completed, "dsb.auth.decision": decision}))
    check = _check(report, "MCP-AUTH-008")
    assert check["status"] == "not_observed" and check["missing_spans"] == 1


@pytest.mark.parametrize("decision", ["deny", "DENY", "review", "REVIEW"])
def test_explicit_denial_or_review_does_not_require_step_up_completion(decision):
    _, report = _report(_attributes(**{"dsb.auth.step_up_required": True,
        "dsb.auth.step_up_completed": None, "dsb.auth.decision": decision}))
    assert _check(report, "MCP-AUTH-008")["status"] == "pass"


@pytest.mark.parametrize("key", ["dsb.auth.retry_count", "dsb.auth.step_up_required"])
def test_missing_step_up_input_is_not_invented_failure(key):
    _, report = _report(_attributes(**{key: None}))
    check = _check(report, "MCP-AUTH-008")
    assert check["status"] == "not_observed" and check["failed_spans"] == 0


@pytest.mark.parametrize("field,identifier", [
    ("dsb.auth.resource", "MCP-AUTH-002"),
    ("dsb.mcp.authorization_server_issuer", "MCP-AUTH-006"),
])
@pytest.mark.parametrize("uri", ["https://[", "https://PRIVATE／example.test", " https://example.test",
                                 "https://exam\tple.test", "https://example.test/with space"])
def test_adverse_uri_is_a_failed_observation_not_an_exception_or_normalized_success(field, identifier, uri):
    _, report = _report(_attributes(**{field: uri}))
    assert _check(report, identifier)["status"] == "fail"
    assert report["summary"]["conformance_ready"] is False


@pytest.mark.parametrize("target", ["check", "summary", "metadata"])
@pytest.mark.parametrize("replacement", [True, 1.0])
def test_rehashed_equivalent_python_numbers_do_not_forge_derived_counts(target, replacement):
    evidence, report = _report(_attributes())
    if target == "check":
        report["checks"][0]["observed_spans"] = replacement
    elif target == "summary":
        report["summary"]["observation_count"] = replacement
    else:
        report["requirements"][0]["required_for_http"] = 1 if replacement is True else 1.0
    _rehash(report)
    assert verify_mcp_authorization_report(report)
    assert verify_mcp_authorization_report(report, evidence)


@pytest.mark.parametrize("version", [True, 2.0, "2", 3, None])
def test_report_version_is_an_exact_supported_integer(version):
    _, report = _report(_attributes())
    report["schema_version"] = version
    _rehash(report)
    assert verify_mcp_authorization_report(report)


@pytest.mark.parametrize("field", ["applicable_spans", "missing_spans", "unclassified_spans", "failed_spans"])
def test_rehashed_inconsistent_coverage_counts_are_rejected(field):
    _, report = _report(_attributes())
    report["checks"][0][field] += 1
    _rehash(report)
    assert "MCP authorization checks do not recompute" in verify_mcp_authorization_report(report)


def test_legacy_reports_get_fixed_regeneration_guidance_without_relabeling():
    evidence, report = _report(_attributes())
    report["schema_version"] = 1
    _rehash(report)
    original = deepcopy(report)
    assert verify_mcp_authorization_report(report) == (LEGACY_REPORT_ERROR,)
    assert verify_mcp_authorization_report(report, evidence) == (LEGACY_REPORT_ERROR,)
    assert report == original


def test_report_version_and_protocol_revision_are_independent():
    _, report = _report(_attributes())
    assert report["schema_version"] == 2
    assert report["specification_revision"] == "2025-11-25"
    assert "/2025-11-25/" in report["specification_url"]


@pytest.mark.parametrize("overrides,identifier", [
    ({"dsb.auth.resource": None, "dsb.mcp.token_validated": False}, "MCP-AUTH-003"),
    ({"dsb.mcp.token_validated": None, "dsb.auth.token_audience": "https://wrong.test"}, "MCP-AUTH-003"),
    ({"dsb.auth.resource": None, "dsb.mcp.resource_indicator_token": "https://wrong.test"}, "MCP-AUTH-001"),
    ({"dsb.auth.step_up_required": True, "dsb.auth.step_up_completed": None,
      "dsb.auth.decision": None, "dsb.auth.retry_count": 4}, "MCP-AUTH-008"),
])
def test_definitive_failure_is_decidable_even_when_same_span_has_other_missing_inputs(overrides, identifier):
    _, report = _report(_attributes(**overrides))
    check = _check(report, identifier)
    assert check["status"] == "fail"
    assert check["observed_spans"] == check["failed_spans"] == 1
    assert check["missing_spans"] == 0


@pytest.mark.parametrize("field,identifier", [
    ("dsb.auth.resource", "MCP-AUTH-002"),
    ("dsb.mcp.authorization_server_issuer", "MCP-AUTH-006"),
])
@pytest.mark.parametrize("uri", ["https://example.test:PRIVATE-port", "https://example.test:99999", "https://user@"])
def test_invalid_uri_port_or_missing_host_is_adverse_not_success(field, identifier, uri):
    _, report = _report(_attributes(**{field: uri}))
    assert _check(report, identifier)["status"] == "fail"


def test_coverage_verdicts_are_order_independent_but_source_binding_is_preserved():
    spans = [
        {"spanId": "1"*16, "attributes": _attributes()},
        {"spanId": "2"*16, "attributes": _attributes(**{"dsb.mcp.token_validated": None})},
        {"spanId": "3"*16, "attributes": {"dsb.mcp.transport": "unknown"}},
    ]
    first = analyze_mcp_authorization(build_trace_evidence({"spans": spans}))
    repeated = analyze_mcp_authorization(build_trace_evidence({"spans": deepcopy(spans)}))
    reverse = analyze_mcp_authorization(build_trace_evidence({"spans": list(reversed(spans))}))
    assert first == repeated
    for field in ("observations", "checks", "summary"):
        assert first[field] == reverse[field]
    assert first["source_evidence_sha256"] != reverse["source_evidence_sha256"]
    assert first["report_sha256"] != reverse["report_sha256"]
    assert verify_mcp_authorization_report(first) == verify_mcp_authorization_report(reverse) == ()


@pytest.mark.parametrize("uri", ["HTTPS://MCP.EXAMPLE.TEST/server", "https://[::1]:8443/mcp"])
def test_supported_uri_scheme_host_case_and_ipv6_are_preserved(uri):
    _, report = _report(_attributes(**{"dsb.auth.resource": uri,
        "dsb.auth.token_audience": uri, "dsb.mcp.resource_indicator_authorization": uri,
        "dsb.mcp.resource_indicator_token": uri, "dsb.mcp.authorization_server_issuer": uri}))
    assert report["summary"]["conformance_ready"] is True
    assert report["observations"][0]["resource"] == uri
