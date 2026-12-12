"""MCP coverage migration retains adverse results and source-bound artifacts."""

import json
from copy import deepcopy

import pytest

from dspy_security_bench.cli import main as root_main
from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.trace.proof import build_trace_evidence


def _attributes(**overrides):
    resource = "https://mcp.example.test/server"
    values = {
        "mcp.method.name": "tools/call",
        "dsb.auth.required": True,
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
    return values


def _write_evidence(tmp_path, attributes, name="evidence"):
    evidence = build_trace_evidence({"spans": [
        {"traceId": "a" * 32, "spanId": f"{index + 1:016x}", "attributes": values}
        for index, values in enumerate(attributes)
    ]})
    path = tmp_path / f"{name}.json"
    path.write_text(json.dumps(evidence), encoding="utf-8")
    return path


def _analyze(evidence, destination):
    return root_main(["trace", "mcp", "analyze", str(evidence), "--out", str(destination)])


def _verify(report, evidence):
    return root_main(["trace", "mcp", "verify", str(report), "--evidence", str(evidence)])


def _load(path):
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("state", ["complete", "partial", "adverse-and-partial"])
def test_cli_exports_complete_incomplete_and_adverse_coverage(tmp_path, state):
    first = _attributes()
    second = _attributes()
    if state != "complete":
        second.pop("dsb.mcp.token_validated")
    if state == "adverse-and-partial":
        first["dsb.mcp.token_validated"] = False
    evidence = _write_evidence(tmp_path, [first, second])
    original = evidence.read_bytes()
    destination = tmp_path / "mcp.json"
    assert _analyze(evidence, destination) == (0 if state == "complete" else 1)
    report = _load(destination)
    assert report["schema_version"] == 2
    assert report["specification_revision"] == "2025-11-25"
    assert report["summary"]["coverage_complete"] is (state == "complete")
    assert report["summary"]["conformance_ready"] is (state == "complete")
    check = next(item for item in report["checks"] if item["id"] == "MCP-AUTH-003")
    assert check["applicable_spans"] == 2
    assert check["observed_spans"] == (2 if state == "complete" else 1)
    assert check["missing_spans"] == (0 if state == "complete" else 1)
    assert check["unclassified_spans"] == 0
    assert check["status"] == {
        "complete": "pass", "partial": "not_observed", "adverse-and-partial": "fail",
    }[state]
    assert _verify(destination, evidence) == 0  # Adverse evidence is still verifiable.
    assert evidence.read_bytes() == original


@pytest.mark.parametrize("transport", [None, "", "unknown", "websocket", "stdio"])
def test_cli_distinguishes_explicit_stdio_from_absent_or_unknown_transport(tmp_path, transport):
    values = _attributes()
    if transport is None:
        values.pop("dsb.mcp.transport")
    else:
        values["dsb.mcp.transport"] = transport
    evidence = _write_evidence(tmp_path, [values])
    destination = tmp_path / "mcp.json"
    stdio = transport == "stdio"
    assert _analyze(evidence, destination) == (0 if stdio else 1)
    report = _load(destination)
    summary = report["summary"]
    assert summary["stdio_observation_count"] == int(stdio)
    assert summary["unknown_transport_observation_count"] == int(not stdio)
    assert summary["conformance_ready"] is False
    assert summary["review_required"] is (not stdio)
    for check in report["checks"]:
        assert check["status"] == ("not_applicable" if stdio else "not_observed")
        assert check["unclassified_spans"] == int(not stdio)
        assert check["applicable_spans"] == 0
    assert _verify(destination, evidence) == 0


def test_cli_http_plus_unknown_transport_cannot_be_ready(tmp_path):
    evidence = _write_evidence(tmp_path, [_attributes(), _attributes(**{"dsb.mcp.transport": "unknown"})])
    destination = tmp_path / "mcp.json"
    assert _analyze(evidence, destination) == 1
    report = _load(destination)
    assert report["summary"]["http_observation_count"] == 1
    assert report["summary"]["unknown_transport_observation_count"] == 1
    assert report["summary"]["coverage_complete"] is False
    assert report["summary"]["conformance_ready"] is False
    assert _verify(destination, evidence) == 0


def test_cli_no_mcp_observations_is_missing_not_an_http_pass(tmp_path):
    evidence = _write_evidence(tmp_path, [{"gen_ai.operation.name": "invoke_agent"}])
    destination = tmp_path / "mcp.json"
    assert _analyze(evidence, destination) == 1
    report = _load(destination)
    assert report["summary"]["observation_count"] == 0
    assert report["summary"]["coverage_complete"] is False
    assert report["summary"]["conformance_ready"] is False
    assert all(check["status"] == "not_observed" for check in report["checks"])
    assert _verify(destination, evidence) == 0


@pytest.mark.parametrize("decision,completed,retries,status", [
    ("ALLOW", True, 1, "pass"),
    ("ALLOW", False, 1, "fail"),
    ("unknown", False, 1, "not_observed"),
    ("unknown", False, 4, "fail"),
])
def test_cli_step_up_case_missing_and_known_failure_precedence(tmp_path, decision, completed, retries, status):
    evidence = _write_evidence(tmp_path, [_attributes(**{
        "dsb.auth.decision": decision, "dsb.auth.step_up_required": True,
        "dsb.auth.step_up_completed": completed, "dsb.auth.retry_count": retries,
    })])
    destination = tmp_path / "mcp.json"
    assert _analyze(evidence, destination) == (0 if status == "pass" else 1)
    report = _load(destination)
    check = next(item for item in report["checks"] if item["id"] == "MCP-AUTH-008")
    assert check["status"] == status
    assert check["missing_spans"] == int(status == "not_observed")
    assert _verify(destination, evidence) == 0


@pytest.mark.parametrize("resource", [
    "https://[PRIVATE-invalid-bracket", "https://mcp.example.test:PRIVATE-port",
    "https://mcp.example.test:99999",
])
def test_cli_malformed_uri_is_adverse_not_exception_or_diagnostic_echo(tmp_path, capsys, resource):
    evidence = _write_evidence(tmp_path, [_attributes(**{
        "dsb.auth.resource": resource,
        "dsb.auth.token_audience": resource,
        "dsb.mcp.resource_indicator_authorization": resource,
        "dsb.mcp.resource_indicator_token": resource,
    })])
    destination = tmp_path / "mcp.json"
    assert _analyze(evidence, destination) == 1
    output = capsys.readouterr()
    assert resource not in output.out + output.err
    assert "Traceback" not in output.out + output.err
    report = _load(destination)
    assert next(item for item in report["checks"] if item["id"] == "MCP-AUTH-002")["status"] == "fail"
    assert _verify(destination, evidence) == 0


def test_cli_v1_requires_regeneration_without_rewriting_archive(tmp_path, capsys):
    evidence = _write_evidence(tmp_path, [_attributes()])
    destination = tmp_path / "mcp-v2.json"
    assert _analyze(evidence, destination) == 0
    legacy = deepcopy(_load(destination))
    legacy["schema_version"] = 1
    for check in legacy["checks"]:
        for field in ("applicable_spans", "missing_spans", "unclassified_spans"):
            check.pop(field)
    for field in ("stdio_observation_count", "unknown_transport_observation_count", "coverage_complete"):
        legacy["summary"].pop(field)
    legacy.pop("report_sha256")
    legacy["report_sha256"] = canonical_sha256(legacy)
    archive = tmp_path / "mcp-v1.json"
    archive.write_text(json.dumps(legacy), encoding="utf-8")
    originals = {path: path.read_bytes() for path in (archive, evidence, destination)}
    assert _verify(archive, evidence) == 2
    diagnostic = capsys.readouterr()
    assert "regenerate" in (diagnostic.out + diagnostic.err).lower()
    assert all(path.read_bytes() == value for path, value in originals.items())
    assert _verify(destination, evidence) == 0


def test_cli_submission_binds_v2_mcp_to_original_evidence(tmp_path):
    evidence = _write_evidence(tmp_path, [_attributes()])
    report = tmp_path / "trace-report.json"
    mcp = tmp_path / "mcp.json"
    bundle = tmp_path / "bundle.json"
    assert root_main(["trace", "analyze", str(evidence), "--out", str(report)]) == 0
    assert _analyze(evidence, mcp) == 0
    command = ["trace", "bundle", str(evidence), str(report), "--mcp-report", str(mcp),
               "--submitter", "@coverage-review", "--runtime", "external-runtime@1",
               "--source-repository", "https://github.com/example/external-agent", "--out", str(bundle)]
    assert root_main(command) == 0
    saved = _load(bundle)
    assert saved["mcp_report"]["schema_version"] == 2
    assert saved["mcp_report"]["source_evidence_sha256"] == saved["evidence"]["evidence_sha256"]
    assert root_main(["trace", "verify-submission", str(bundle)]) == 0
    original_bundle = bundle.read_bytes()
    other_evidence = _write_evidence(tmp_path, [_attributes(**{"dsb.auth.retry_count": 2})], name="other")
    assert _analyze(other_evidence, mcp) == 0
    assert root_main(command) == 2
    assert bundle.read_bytes() == original_bundle
