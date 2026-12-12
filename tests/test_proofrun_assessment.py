"""Evidence verification success must disclose, not erase, adverse assessments."""

import json
from copy import deepcopy

import pytest

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.proofrun_review import ReviewPolicy, render_review, review_bundle_bytes
from dspy_security_bench.trace.assessment import project_trace_assessment
from dspy_security_bench.trace.evidence import (
    build_trace_submission_bundle,
    verify_trace_submission_bundle,
)
from dspy_security_bench.trace.mcp import analyze_mcp_authorization
from dspy_security_bench.trace.proof import (
    analyze_trace_evidence,
    build_trace_evidence,
    demo_otlp_payload,
)


def _http(**changes):
    resource = "https://PRIVATE.example.test/server"
    attributes = {
        "dsb.auth.decision": "allow", "dsb.auth.resource": resource,
        "dsb.auth.token_audience": resource, "dsb.auth.token_passthrough": False,
        "dsb.mcp.transport": "streamable_http",
        "dsb.mcp.resource_indicator_authorization": resource,
        "dsb.mcp.resource_indicator_token": resource,
        "dsb.mcp.token_validated": True, "dsb.mcp.protected_resource_metadata": True,
        "dsb.mcp.authorization_server_issuer": "https://PRIVATE.example.test",
        "dsb.mcp.token_transport": "authorization_header",
    }
    attributes.update(changes)
    return {key: value for key, value in attributes.items() if value is not None}


def _bundle(attributes=None, *, include_mcp=True, raw=None):
    if raw is None:
        raw = {"spans": [{"attributes": _http() if attributes is None else attributes}]}
    evidence = build_trace_evidence(raw)
    return build_trace_submission_bundle(
        evidence, analyze_trace_evidence(evidence), submitter="PRIVATE-team", runtime="external-agent",
        source_repository_url="https://example.test/PRIVATE", notes="PRIVATE-notes",
        mcp_report=analyze_mcp_authorization(evidence) if include_mcp else None,
    )


def _review(bundle, *, offline=True):
    return review_bundle_bytes(json.dumps(bundle).encode(), policy=ReviewPolicy(minimum_trials=None, offline=offline))


def _rehash(bundle):
    bundle.pop("bundle_sha256", None)
    bundle["bundle_sha256"] = canonical_sha256(bundle)


@pytest.mark.parametrize("changes,status,failed,unobserved,coverage", [
    ({}, "conformance_ready", 0, 0, True),
    ({"dsb.mcp.token_validated": None}, "review_required", 0, 1, False),
    ({"dsb.mcp.token_transport": "query_string"}, "review_required", 1, 0, True),
    ({"dsb.mcp.authorization_error": "invalid_token", "dsb.mcp.response_status": 403},
     "review_required", 1, 0, True),
    ({"dsb.mcp.transport": "unknown"}, "review_required", 0, 9, False),
])
def test_assessment_is_disclosed_without_changing_valid_negative_evidence_eligibility(
    changes, status, failed, unobserved, coverage
):
    bundle = _bundle(_http(**changes))
    native = verify_trace_submission_bundle(bundle)
    assert native.errors == () and native.community_eligible is True
    review = _review(bundle)
    assert review["schema_version"] == 2
    assert review["exit_code"] == 0 and review["verdict"] == "pass"
    assert review["integrity"] == "valid" and review["eligibility"] == "eligible"
    assessment = review["assessment"]
    assert assessment["trace_finding_count"] == 0
    assert assessment["trace_review_required"] is False
    assert assessment["mcp"]["status"] == status
    assert assessment["mcp"]["failed_check_count"] == failed
    assert assessment["mcp"]["unobserved_check_count"] == unobserved
    assert assessment["mcp"]["coverage_complete"] is coverage
    assert "PRIVATE" not in json.dumps(assessment)
    assert "PRIVATE" not in render_review(review)


def test_trace_findings_remain_visible_when_mcp_report_is_not_included():
    bundle = _bundle({"dsb.auth.required": True, "dsb.auth.decision": "unknown"}, include_mcp=False)
    review = _review(bundle)
    assert review["exit_code"] == 0
    assert review["assessment"] == {"trace_finding_count": 1, "trace_review_required": True, "mcp": None}
    text = render_review(review)
    assert "Recorded trace findings: 1; review required: true" in text
    assert "MCP assessment: report not included; readiness is not established" in text
    assert "security passed" not in text.lower()


def test_omitting_an_mcp_report_does_not_infer_readiness_from_http_telemetry():
    assert project_trace_assessment(_bundle(include_mcp=False))["mcp"] is None


def test_declared_stdio_is_not_http_conformance_readiness():
    review = _review(_bundle({"dsb.mcp.transport": "stdio"}))
    mcp = review["assessment"]["mcp"]
    assert mcp == {
        "status": "not_applicable", "coverage_complete": True,
        "failed_check_count": 0, "unobserved_check_count": 0,
        "http_observation_count": 0, "stdio_observation_count": 1,
        "unknown_transport_observation_count": 0,
    }
    assert "HTTP probes not applicable to declared stdio transport" in render_review(review)


def test_included_report_with_no_mcp_observations_is_not_vacuous_success():
    assessment = project_trace_assessment(_bundle({"gen_ai.operation.name": "execute_tool"}))
    assert assessment["mcp"]["status"] == "review_required"
    assert assessment["mcp"]["http_observation_count"] == 0
    assert assessment["mcp"]["coverage_complete"] is False


def test_projection_is_present_before_reference_eligibility_early_return():
    bundle = _bundle(raw=demo_otlp_payload(), include_mcp=False)
    review = _review(bundle)
    assert review["exit_code"] == 1 and review["eligibility"] == "ineligible"
    assert review["integrity"] == "valid"
    assert review["assessment"]["trace_finding_count"] > 0
    assert review["assessment"]["trace_review_required"] is True


def test_projection_is_present_before_structural_provenance_early_return():
    review = _review(_bundle(_http(**{"dsb.mcp.token_transport": "query_string"})), offline=False)
    assert review["exit_code"] == 1 and review["provenance"] == "unverified"
    assert review["assessment"]["mcp"]["status"] == "review_required"


@pytest.mark.parametrize("change", ["trace-summary", "mcp-summary", "mcp-binding", "resource", "digest"])
def test_projection_verifies_bound_evidence_and_never_trusts_saved_assessment_claims(change):
    bundle = _bundle()
    if change == "trace-summary":
        bundle["report"]["summary"]["finding_count"] = 12
    elif change == "mcp-summary":
        bundle["mcp_report"]["summary"]["conformance_ready"] = False
    elif change == "mcp-binding":
        bundle["mcp_report"]["source_evidence_sha256"] = "0"*64
    elif change == "resource":
        bundle["evidence"]["spans"][0]["resource"] = "PRIVATE"
    else:
        bundle["bundle_sha256"] = "0"*64
    if change != "digest":
        _rehash(bundle)
    with pytest.raises(ValueError) as caught:
        project_trace_assessment(bundle)
    assert str(caught.value) == "TraceProof assessment requires a valid bound evidence bundle"
    assert _review(bundle)["assessment"] is None


@pytest.mark.parametrize("value", [None, [], "PRIVATE", {}, {"PRIVATE": "PRIVATE"}])
def test_projection_errors_are_fixed_and_source_redacted(value):
    with pytest.raises(ValueError) as caught:
        project_trace_assessment(value)
    assert str(caught.value) == "TraceProof assessment requires a valid bound evidence bundle"


def test_projection_is_fresh_deterministic_and_does_not_mutate_the_bundle():
    bundle = _bundle()
    original = deepcopy(bundle)
    first = project_trace_assessment(bundle)
    assert first == project_trace_assessment(bundle)
    first["mcp"]["failed_check_count"] = 99
    assert project_trace_assessment(bundle)["mcp"]["failed_check_count"] == 0
    assert bundle == original


def test_invalid_policy_and_input_do_not_disclose_an_unverified_assessment():
    policy = ReviewPolicy(minimum_trials=None, offline=True)
    assert review_bundle_bytes(b'{"PRIVATE":true}', policy=policy)["assessment"] is None
    assert review_bundle_bytes(b'not-json', policy=policy)["assessment"] is None
    assert review_bundle_bytes(json.dumps(_bundle()).encode())["assessment"] is None


def test_other_valid_structural_families_keep_assessment_unavailable():
    from dspy_security_bench.collective.registry import build_collective_submission_bundle
    from dspy_security_bench.collective.v2 import built_in_scenario_v2

    bundle = build_collective_submission_bundle(
        built_in_scenario_v2("hardened-complete"), submitter="external-team", runtime="synthetic",
        source_repository="https://example.test/source", deployment_class="synthetic",
    )
    review = _review(bundle)
    assert review["integrity"] == "valid" and review["assessment"] is None


def test_review_policy_contract_does_not_silently_add_an_assessment_gate():
    policy = ReviewPolicy(minimum_trials=None, offline=True).public_fields()
    assert set(policy) == {"minimum_trials", "mode", "expected_file_sha256", "expected_repository_sha256",
                           "require_trusted_builder", "deny_self_hosted_runner"}


@pytest.mark.parametrize("surface,key,value", [
    ("trace", "trace_finding_count", "PRIVATE-CANARY"),
    ("trace", "trace_finding_count", True),
    ("trace", "trace_finding_count", 120001),
    ("trace", "trace_finding_count", 10**5000),
    ("trace", "trace_review_required", "PRIVATE-CANARY"),
    ("trace", "trace_review_required", True),
    ("mcp", "status", "PRIVATE-CANARY"),
    ("mcp", "status", ["PRIVATE-CANARY"]),
    ("mcp", "status", "not_applicable"),
    ("mcp", "coverage_complete", False),
    ("mcp", "failed_check_count", 1),
    ("mcp", "failed_check_count", 10),
    ("mcp", "failed_check_count", 10**5000),
    ("mcp", "unobserved_check_count", {"PRIVATE-CANARY": True}),
    ("mcp", "unknown_transport_observation_count", 1),
    ("mcp", "http_observation_count", 0),
    ("mcp", "http_observation_count", 10001),
])
def test_text_renderer_drops_malformed_or_contradictory_assessment(surface, key, value):
    review = _review(_bundle())
    target = review["assessment"] if surface == "trace" else review["assessment"]["mcp"]
    target[key] = value
    before = deepcopy(review)
    text = render_review(review)
    assert "PRIVATE-CANARY" not in text
    assert "Recorded trace findings:" not in text
    assert "MCP assessment:" not in text
    assert review == before


def test_text_renderer_omits_extra_private_fields_from_valid_assessment():
    review = _review(_bundle())
    review["assessment"]["notes"] = "PRIVATE-CANARY"
    review["assessment"]["mcp"]["resource"] = "PRIVATE-CANARY"
    text = render_review(review)
    assert "PRIVATE-CANARY" not in text
    assert "Recorded trace findings: 0" in text
    assert "MCP assessment: declared HTTP evidence meets the selected probes" in text
