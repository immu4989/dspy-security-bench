"""Verification success must not erase adverse assessment evidence in handoffs."""

import json
from copy import deepcopy
from xml.etree import ElementTree as ET

import pytest

from dspy_security_bench.proofrun_collection import review_collection
from dspy_security_bench.proofrun_html import render_collection_html, render_review_html
from dspy_security_bench.proofrun_junit import render_collection_junit, render_review_junit
from dspy_security_bench.proofrun_presentation import assessment_projection
from dspy_security_bench.proofrun_review import ReviewPolicy, review_bundle
from dspy_security_bench.trace.evidence import build_trace_submission_bundle
from dspy_security_bench.trace.mcp import analyze_mcp_authorization
from dspy_security_bench.trace.proof import analyze_trace_evidence, build_trace_evidence
from tests.test_proofrun_collection import entry, save_plan
from tests.test_proofrun_collection import schemas as schemas
from tests.test_trace_mcp import _mcp_payload


def _bundle(case):
    overrides = {
        "adverse": {"dsb.mcp.token_transport": "query_string"},
        "trace_adverse": {"dsb.auth.token_passthrough": True},
        "missing": {"dsb.mcp.authorization_server_issuer": ""},
        "unknown": {"dsb.mcp.transport": "unknown"},
        "stdio": {"dsb.mcp.transport": "stdio"},
    }.get(case, {})
    evidence = build_trace_evidence(_mcp_payload(**overrides))
    return build_trace_submission_bundle(
        evidence, analyze_trace_evidence(evidence),
        mcp_report=None if case == "not_included" else analyze_mcp_authorization(evidence),
        submitter="PRIVATE-owner", runtime="PRIVATE-runtime",
        source_repository_url="https://example.test/PRIVATE-source",
    )


@pytest.mark.parametrize("case", ["ready", "adverse", "trace_adverse", "missing", "unknown", "stdio", "not_included"])
def test_single_and_collection_reports_preserve_verification_and_assessment_axes(case, tmp_path, schemas):
    bundle = _bundle(case)
    plan_path, plan = save_plan(tmp_path, [entry(tmp_path, bundle)])
    review = review_bundle(tmp_path / plan["entries"][0]["path"],
                           policy=ReviewPolicy(minimum_trials=None, offline=True,
                                               expected_file_sha256=plan["entries"][0]["file_sha256"]))
    collection = review_collection(plan_path)
    assert review["schema_version"] == collection["schema_version"] == 2
    schemas["proofrun-review"].validate(review)
    schemas["proofrun-collection-review"].validate(collection)
    assert review["exit_code"] == collection["exit_code"] == 0
    assert review["integrity"] == "valid" and review["eligibility"] == "eligible"
    assert collection["entries"][0]["review"] == review
    assert collection["summary"]["passed"] == 1
    assessment = review["assessment"]
    for source in (render_review_html(review), render_collection_html(collection)):
        assert "Evidence checks passed" in source
        assert "evidence-verification success" in source.lower()
        assert "PRIVATE" not in source
        if case in {"adverse", "trace_adverse", "missing", "unknown"}:
            assert "Assessment review required" in source
        elif case == "not_included":
            assert "MCP: not assessed" in source
        elif case == "stdio":
            assert "STDIO-only; not HTTP-ready" in source
        else:
            assert "Selected HTTP probes ready" in source
    for source in (render_review_junit(review), render_collection_junit(collection)):
        assert "PRIVATE" not in source
        root = ET.fromstring(source)
        suite = root.find("testsuite")
        assert suite.get("failures") == suite.get("errors") == "0"
        payload = json.loads(suite.find("testcase/system-out").text)
        nested = payload.get("review", payload)
        assert nested["assessment"] == assessment
        assert "assessment findings do not change" in source
    old = deepcopy(review)
    old["schema_version"] = 1
    old.pop("assessment")
    assert not schemas["proofrun-review"].is_valid(old)


def test_invalid_evidence_never_acquires_an_assessment_projection(tmp_path, schemas):
    source = tmp_path / "PRIVATE.json"
    source.write_text('{"PRIVATE":"not evidence"}', encoding="utf-8")
    review = review_bundle(source, policy=ReviewPolicy(minimum_trials=None, offline=True))
    assert review["exit_code"] == 2 and review["assessment"] is None
    schemas["proofrun-review"].validate(review)
    assert "Assessment not established" in render_review_html(review)


def _assessment():
    return {"trace_finding_count": 0, "trace_review_required": False, "mcp": {
        "status": "review_required", "coverage_complete": False,
        "failed_check_count": 0, "unobserved_check_count": 1,
        "http_observation_count": 1, "stdio_observation_count": 0,
        "unknown_transport_observation_count": 0,
    }}


def test_assessment_renderer_projection_drops_extra_source_fields_without_mutating():
    value = _assessment()
    expected = deepcopy(value)
    value["notes"] = "PRIVATE"
    value["mcp"]["resource"] = "PRIVATE"
    before = deepcopy(value)
    assert assessment_projection(value) == expected
    assert value == before


@pytest.mark.parametrize("scope,key,value", [
    ("trace", "trace_finding_count", True), ("trace", "trace_finding_count", -1),
    ("trace", "trace_finding_count", "PRIVATE"), ("trace", "trace_review_required", "PRIVATE"),
    ("mcp", "status", "PRIVATE"), ("mcp", "status", ["PRIVATE"]),
    ("mcp", "coverage_complete", "PRIVATE"), ("mcp", "failed_check_count", True),
    ("mcp", "unobserved_check_count", 1.0), ("mcp", "unknown_transport_observation_count", -1),
    ("trace", "trace_finding_count", 10**5000), ("mcp", "failed_check_count", 10**5000),
    ("trace", "trace_review_required", True), ("mcp", "failed_check_count", 10),
    ("mcp", "http_observation_count", 10001), ("mcp", "status", "conformance_ready"),
    ("mcp", "status", "not_applicable"),
])
def test_malformed_assessment_projection_is_not_presented_as_an_assessment(scope, key, value):
    projected = _assessment()
    (projected if scope == "trace" else projected["mcp"])[key] = value
    assert assessment_projection(projected) is None


@pytest.mark.parametrize("mutation", ["trace-bool", "trace-mismatch", "ready-with-failure", "stdio-with-http"])
def test_schema_rejects_obvious_assessment_type_and_status_contradictions(mutation, tmp_path, schemas):
    plan_path, plan = save_plan(tmp_path, [entry(tmp_path, _bundle("ready"))])
    review = review_collection(plan_path)["entries"][0]["review"]
    assessment = review["assessment"]
    if mutation == "trace-bool":
        assessment["trace_finding_count"] = True
    elif mutation == "trace-mismatch":
        assessment["trace_review_required"] = True
    elif mutation == "ready-with-failure":
        assessment["mcp"]["failed_check_count"] = 1
    else:
        assessment["mcp"]["status"] = "not_applicable"
    assert not schemas["proofrun-review"].is_valid(review)
