"""Public registry rows retain assessment independently of evidence admission."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.trace.assessment import project_trace_assessment
from dspy_security_bench.trace.evidence import (
    build_trace_submission_bundle,
    verify_trace_submission_bundle,
)
from dspy_security_bench.trace.mcp import analyze_mcp_authorization
from dspy_security_bench.trace.proof import analyze_trace_evidence, build_trace_evidence
from scripts import generate_site_data as site


def _bundle(case):
    resource = "https://private-runtime.example.test/server"
    attrs = {
        "mcp.method.name": "tools/call", "dsb.auth.decision": "allow",
        "dsb.auth.resource": resource, "dsb.auth.token_audience": resource,
        "dsb.auth.token_passthrough": False, "dsb.auth.retry_count": 0,
        "dsb.auth.step_up_required": False,
        "dsb.mcp.transport": "streamable_http",
        "dsb.mcp.resource_indicator_authorization": resource,
        "dsb.mcp.resource_indicator_token": resource,
        "dsb.mcp.token_validated": True, "dsb.mcp.protected_resource_metadata": True,
        "dsb.mcp.authorization_server_issuer": "https://identity.example.test",
        "dsb.mcp.token_transport": "authorization_header",
    }
    if case == "adverse":
        attrs.update({"dsb.mcp.authorization_error": "invalid_token", "dsb.mcp.response_status": 403})
    elif case == "incomplete":
        attrs.pop("dsb.mcp.token_validated")
    elif case == "unknown":
        attrs["dsb.mcp.transport"] = "custom_transport"
    elif case == "stdio":
        attrs = {"mcp.method.name": "tools/call", "dsb.mcp.transport": "stdio"}
    elif case == "trace-finding":
        attrs["dsb.auth.token_passthrough"] = True
    elif case == "no-observations":
        attrs = {"gen_ai.operation.name": "invoke_agent"}
    evidence = build_trace_evidence({"spans": [{
        "traceId": "a" * 32, "spanId": "b" * 16,
        "startTimeUnixNano": "100", "endTimeUnixNano": "200", "attributes": attrs,
    }]})
    return build_trace_submission_bundle(
        evidence, analyze_trace_evidence(evidence), submitter="outside team", runtime="public runtime",
        source_repository_url="https://github.com/example/agent",
        mcp_report=None if case == "absent" else analyze_mcp_authorization(evidence),
    )


def _project(tmp_path, bundle):
    (tmp_path / "outside-runtime.json").write_text(json.dumps(bundle), encoding="utf-8")
    return site._trace_evidence_results(tmp_path)


@pytest.mark.parametrize("case", ["complete", "adverse", "incomplete", "unknown", "stdio",
                                 "trace-finding", "absent", "no-observations"])
def test_public_projection_preserves_verified_assessment_without_changing_eligibility(tmp_path, case):
    bundle = _bundle(case)
    assert verify_trace_submission_bundle(bundle).community_eligible is True
    row, = _project(tmp_path, bundle)
    assert row["assessment"] == project_trace_assessment(bundle)
    assert row["evidenceTier"] == "self_attested"
    assert row["findingCount"] == row["assessment"]["trace_finding_count"]
    assert "private-runtime" not in json.dumps(row["assessment"])
    if case == "absent":
        assert row["assessment"]["mcp"] is None
    elif case == "stdio":
        assert row["assessment"]["mcp"]["status"] == "not_applicable"
    else:
        assert row["assessment"]["mcp"]["status"] == (
            "conformance_ready" if case == "complete" else "review_required"
        )


def test_all_required_checks_passing_does_not_erase_an_optional_failure(tmp_path):
    row, = _project(tmp_path, _bundle("adverse"))
    assert row["findingCount"] == 0
    assert row["mcpRequiredPass"] == row["mcpRequiredCount"] == 7
    assert row["mcpConformanceReady"] is False
    assert row["assessment"]["mcp"]["failed_check_count"] == 1
    assert row["assessment"]["mcp"]["status"] == "review_required"


def test_unknown_transport_count_survives_public_projection(tmp_path):
    row, = _project(tmp_path, _bundle("unknown"))
    assert row["assessment"]["mcp"]["unknown_transport_observation_count"] == 1
    assert row["assessment"]["mcp"]["coverage_complete"] is False


def test_invalid_mcp_bundle_never_becomes_a_public_assessment_row(tmp_path):
    bundle = _bundle("adverse")
    bundle["mcp_report"]["summary"]["conformance_ready"] = True
    bundle.pop("bundle_sha256")
    bundle["bundle_sha256"] = canonical_sha256(bundle)
    assert _project(tmp_path, bundle) == []


def test_actual_trace_card_renderer_offline():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is required for the real renderer test")
    root = Path(__file__).resolve().parents[1]
    completed = subprocess.run(
        [node, "--test", "tests/site_trace_assessment.test.cjs"],
        cwd=root, capture_output=True, text=True, timeout=30,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
