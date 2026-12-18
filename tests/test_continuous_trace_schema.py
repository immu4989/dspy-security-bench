"""Portable trace monitoring projections have exact fields, not generic metrics."""

import json
from copy import deepcopy
from importlib.resources import files

import jsonschema
import pytest

from dspy_security_bench.continuous.proof import (
    build_evidence_snapshot,
    compare_evidence,
    verify_continuous_proof,
    verify_snapshot_source,
)
from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.trace.evidence import build_trace_submission_bundle
from dspy_security_bench.trace.mcp import analyze_mcp_authorization
from dspy_security_bench.trace.proof import analyze_trace_evidence, build_trace_evidence
from tests.test_trace_mcp_coverage import _attributes

SCHEMA = json.loads(files("dspy_security_bench").joinpath(
    "schemas/continuous-proof.schema.json",
).read_text())
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)
PREFIX = "summary.trace_assessment."
CASES = ["ready", "partial", "mcp-adverse", "trace-adverse", "missing", "stdio", "unknown", "no-observations"]


def _bundle(case="ready", *, observations=1):
    attributes = _attributes()
    if case == "partial":
        attributes.pop("dsb.mcp.authorization_server_issuer")
    elif case == "mcp-adverse":
        attributes.update({"dsb.mcp.authorization_error": "invalid_token", "dsb.mcp.response_status": 403})
    elif case == "trace-adverse":
        attributes.update({"dsb.approval.required": True, "dsb.approval.completed": False})
    elif case in {"stdio", "unknown"}:
        attributes["dsb.mcp.transport"] = case
    elif case == "no-observations":
        attributes = {"gen_ai.operation.name": "invoke_agent"}
    evidence = build_trace_evidence({"spans": [
        {"traceId": "a" * 32, "spanId": f"{index + 1:016x}", "attributes": dict(attributes)}
        for index in range(observations)
    ]})
    return build_trace_submission_bundle(
        evidence, analyze_trace_evidence(evidence),
        mcp_report=None if case == "missing" else analyze_mcp_authorization(evidence),
        submitter="PRIVATE-submitter", runtime="PRIVATE-runtime",
        source_repository_url="https://example.test/PRIVATE-repository",
    )


def _rehash(payload):
    payload.pop("proof_sha256", None)
    payload["proof_sha256"] = canonical_sha256(payload)


@pytest.mark.parametrize("case", CASES)
def test_schema_accepts_every_current_assessment_state_and_self_comparison(case):
    bundle = _bundle(case)
    snapshot = build_evidence_snapshot(bundle, label="synthetic-monitor")
    assert snapshot["schema_version"] == 1
    assert snapshot["evidence_kind"] == "trace-bundle"
    assert snapshot["identity"]["normalization_protocol"] == "continuous-trace-assessment-v1"
    VALIDATOR.validate(snapshot)
    VALIDATOR.validate(compare_evidence(snapshot, snapshot))
    assert verify_continuous_proof(snapshot) == ()
    assert verify_snapshot_source(snapshot, bundle) == ()
    assert "PRIVATE" not in json.dumps(snapshot)


def test_schema_matches_complete_native_projection_fields():
    from dspy_security_bench.continuous.trace import IDENTITY_FIELDS, METRIC_BOUNDS

    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    snapshot = build_evidence_snapshot(_bundle(), label="synthetic-monitor")
    assert set(SCHEMA["$defs"]["traceIdentity"]["required"]) == set(IDENTITY_FIELDS)
    assert set(SCHEMA["$defs"]["traceMetrics"]["required"]) == set(METRIC_BOUNDS)
    assert set(snapshot["identity"]) == set(IDENTITY_FIELDS)
    assert set(snapshot["metrics"]) == set(METRIC_BOUNDS)


@pytest.mark.parametrize("surface", ["snapshot", "identity", "metrics"])
@pytest.mark.parametrize("operation", ["missing", "extra"])
def test_new_profile_requires_exact_fields(surface, operation):
    snapshot = build_evidence_snapshot(_bundle(), label="synthetic-monitor")
    target = snapshot if surface == "snapshot" else snapshot[surface]
    if operation == "extra":
        target["unsupported"] = "PRIVATE"
    else:
        target.pop("label" if surface == "snapshot" else next(iter(target)))
    assert not VALIDATOR.is_valid(snapshot)


@pytest.mark.parametrize("field,value", [
    ("normalization_protocol", "continuous-trace-assessment-v2"),
    ("trace_evidence_schema_version", True), ("trace_report_schema_version", 2),
    ("mcp_report_schema_version", 1), ("mcp_specification_revision", "2024-11-05"),
    ("measurement_design_sha256", "A" * 64), ("declared_source_scope_sha256", "PRIVATE"),
])
def test_identity_versions_and_digests_have_portable_constraints(field, value):
    snapshot = build_evidence_snapshot(_bundle(), label="synthetic-monitor")
    snapshot["identity"][field] = value
    assert not VALIDATOR.is_valid(snapshot)


@pytest.mark.parametrize("field,bound", [
    ("trace.trace_count", 10000), ("trace.span_count", 10000),
    ("trace.finding_count", 120000), ("trace.high", 120000),
    ("trace.review_required", 1), ("mcp.report_included", 1),
    ("mcp.coverage_complete", 1), ("mcp.conformance_ready", 1),
    ("mcp.observation_count", 10000), ("mcp.http_observation_count", 10000),
    ("mcp.fail", 9), ("mcp.required_pass_count", 7),
    ("checks.MCP-AUTH-001.missing_spans", 10000),
])
@pytest.mark.parametrize("mutation", ["boolean", "text", "null", "fraction", "negative", "overflow"])
def test_projected_counts_and_flags_reject_bad_types_and_ranges(field, bound, mutation):
    snapshot = build_evidence_snapshot(_bundle(), label="synthetic-monitor")
    snapshot["metrics"][PREFIX + field] = {
        "boolean": True, "text": "1", "null": None, "fraction": 0.5,
        "negative": -1, "overflow": bound + 1,
    }[mutation]
    assert not VALIDATOR.is_valid(snapshot)


@pytest.mark.parametrize("role", ["baseline", "candidate"])
@pytest.mark.parametrize("mutation", ["missing-metric", "other-kind", "nested-drift"])
def test_drift_children_are_strict_trace_bundle_snapshots(role, mutation):
    snapshot = build_evidence_snapshot(_bundle(), label="synthetic-monitor")
    drift = compare_evidence(snapshot, snapshot)
    if mutation == "missing-metric":
        drift[role]["metrics"].pop(PREFIX + "mcp.report_included")
    elif mutation == "other-kind":
        drift[role]["evidence_kind"] = "trace"
    else:
        drift[role] = deepcopy(drift)
    assert not VALIDATOR.is_valid(drift)


def test_native_arithmetic_and_binding_are_not_claimed_by_structural_schema():
    bundle = _bundle()
    snapshot = build_evidence_snapshot(bundle, label="synthetic-monitor")
    snapshot["metrics"][PREFIX + "checks.MCP-AUTH-001.missing_spans"] = 1.0
    _rehash(snapshot)
    VALIDATOR.validate(snapshot)
    assert verify_continuous_proof(snapshot)
    assert verify_snapshot_source(snapshot, bundle)
    for limitation in ("frozen catalog digests", "cross-field coverage arithmetic", "source recomputation"):
        assert limitation in SCHEMA["description"]


def test_legacy_trace_analysis_snapshot_contract_is_not_reinterpreted():
    report = _bundle()["report"]
    snapshot = build_evidence_snapshot(report, label="legacy-trace-analysis")
    assert snapshot["evidence_kind"] == "trace"
    VALIDATOR.validate(snapshot)
    VALIDATOR.validate(compare_evidence(snapshot, snapshot))
    assert verify_snapshot_source(snapshot, report) == ()
