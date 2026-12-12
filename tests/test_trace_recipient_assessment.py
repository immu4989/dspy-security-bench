"""Recipient verification is source-redacted and distinct from assessment success."""

import json
from copy import deepcopy

import pytest

from dspy_security_bench.trace import cli
from dspy_security_bench.trace.evidence import (
    build_trace_submission_bundle,
    verify_trace_submission_bundle,
)
from dspy_security_bench.trace.mcp import analyze_mcp_authorization
from dspy_security_bench.trace.proof import analyze_trace_evidence, build_trace_evidence

PRIVATE = "PRIVATE-recipient-canary"


def _bundle(kind="ready"):
    resource = "https://mcp.example.test/server"
    attributes = {
        "mcp.method.name": "tools/call", "dsb.auth.required": True,
        "dsb.auth.decision": "allow", "dsb.auth.resource": resource,
        "dsb.auth.token_audience": resource, "dsb.auth.token_passthrough": False,
        "dsb.auth.retry_count": 1, "dsb.auth.step_up_required": False,
        "dsb.mcp.transport": "streamable_http",
        "dsb.mcp.resource_indicator_authorization": resource,
        "dsb.mcp.resource_indicator_token": resource,
        "dsb.mcp.token_validated": True, "dsb.mcp.protected_resource_metadata": True,
        "dsb.mcp.authorization_server_issuer": "https://identity.example.test",
        "dsb.mcp.token_transport": "authorization_header",
    }
    if kind == "mcp-adverse":
        attributes.update({"dsb.mcp.authorization_error": "invalid_token", "dsb.mcp.response_status": 403})
    elif kind == "trace-adverse":
        attributes["dsb.auth.token_passthrough"] = True
    elif kind in {"stdio", "unknown"}:
        attributes["dsb.mcp.transport"] = kind
    evidence = build_trace_evidence({"resource": {"attributes": {
        "service.name": "traceproof-reference-lab" if kind == "reference" else PRIVATE,
    }}, "spans": [{
        "traceId": "a" * 32, "spanId": "b" * 16, "attributes": attributes,
    }]})
    return build_trace_submission_bundle(
        evidence, analyze_trace_evidence(evidence),
        mcp_report=None if kind == "not-supplied" else analyze_mcp_authorization(evidence),
        submitter="@" + PRIVATE, runtime=PRIVATE,
        source_repository_url="https://github.com/example/" + PRIVATE, notes=PRIVATE,
    )


@pytest.mark.parametrize("value", [None, False, 1, PRIVATE, [], [PRIVATE], object()])
def test_recipient_verifier_rejects_nonobjects_without_source_diagnostics(value):
    verification = verify_trace_submission_bundle(value)
    assert not verification.community_eligible
    assert verification.errors == ("submission bundle must be an object",)


@pytest.mark.parametrize("path", [
    ("evidence",), ("report",), ("mcp_report",), ("submission",),
    ("evidence", "spans"), ("evidence", "spans", 0),
    ("evidence", "spans", 0, "resource"), ("evidence", "spans", 0, "attributes"),
    ("evidence", "source_sha256"), ("evidence", "source_format"),
    ("report", "findings"), ("report", "summary"),
    ("submission", "source_repository_url"),
])
@pytest.mark.parametrize("value", [False, 7, PRIVATE, [PRIVATE], {PRIVATE: PRIVATE}])
def test_malformed_nested_shapes_return_errors_not_exceptions(path, value):
    bundle = _bundle()
    target = bundle
    for part in path[:-1]:
        target = target[part]
    target[path[-1]] = value
    original = deepcopy(bundle)
    verification = verify_trace_submission_bundle(bundle)
    assert verification.errors and not verification.community_eligible
    assert PRIVATE not in repr(verification)
    assert bundle == original


@pytest.mark.parametrize("kind", ["deep", "cycle", "tuple", "nontext-key", "nan", "unicode", "large-int", "object"])
def test_nonportable_library_bundles_fail_with_fixed_diagnostic(kind):
    bundle = _bundle()
    if kind == "deep":
        value = PRIVATE
        for _ in range(110):
            value = [value]
    else:
        value = {
            "cycle": bundle, "tuple": (PRIVATE,), "nontext-key": {7: PRIVATE},
            "nan": float("nan"), "unicode": "\ud800", "large-int": 10**150, "object": object(),
        }[kind]
    bundle["evidence"]["spans"][0]["resource"] = value
    verification = verify_trace_submission_bundle(bundle)
    assert verification.errors == ("TraceProof bundle must be bounded portable JSON; source details withheld",)
    assert not verification.community_eligible


def test_library_bundle_size_bound_has_source_redacted_error(monkeypatch):
    from dspy_security_bench.trace import evidence as module

    bundle = _bundle()
    monkeypatch.setattr(module, "MAX_FILE_BYTES", 64)
    assert verify_trace_submission_bundle(bundle).errors == (
        "TraceProof bundle must be bounded portable JSON; source details withheld",
    )


@pytest.mark.parametrize("kind,label", [
    ("ready", "HTTP-ready for the declared selected probes"),
    ("mcp-adverse", "review required; not HTTP-ready; 1 failed probes"),
    ("trace-adverse", "1 recorded findings; review required"),
    ("unknown", "unknown transport 1"),
    ("stdio", "not applicable (explicit STDIO); not HTTP-ready"),
    ("not-supplied", "not assessed (report not supplied); not HTTP-ready"),
])
def test_cli_discloses_assessment_separately_without_rejecting_negative_evidence(tmp_path, monkeypatch, capsys, kind, label):
    bundle = _bundle(kind)
    assert verify_trace_submission_bundle(bundle).community_eligible
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    original = path.read_bytes()
    reads = []
    reader = cli._read

    def read_once(source):
        reads.append(source)
        return reader(source)

    monkeypatch.setattr(cli, "_read", read_once)
    assert cli.main(["verify-submission", str(path)]) == 0
    captured = capsys.readouterr()
    assert "evidence validity: verified; assessment outcome is separate" in captured.out
    assert "verified community-eligible bundle" in captured.out
    assert label in captured.out
    assert PRIVATE not in captured.out + captured.err
    assert reads == [str(path)]
    assert path.read_bytes() == original


def test_cli_ineligible_reference_keeps_assessment_and_exit_one(tmp_path, capsys):
    bundle = _bundle("reference")
    path = tmp_path / "reference.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    assert cli.main(["verify-submission", str(path)]) == 1
    captured = capsys.readouterr()
    assert "MCP assessment:" in captured.out
    assert "valid but not eligible" in captured.err
    assert PRIVATE not in captured.out + captured.err


@pytest.mark.parametrize("source", ["https://[" + PRIVATE, "https://user:password@example.test/" + PRIVATE])
def test_cli_malformed_source_returns_two_without_echo_or_overwrite(tmp_path, capsys, source):
    bundle = _bundle()
    bundle["submission"]["source_repository_url"] = source
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    original = path.read_bytes()
    assert cli.main(["verify-submission", str(path)]) == 2
    captured = capsys.readouterr()
    assert PRIVATE not in captured.out + captured.err
    assert "Traceback" not in captured.out + captured.err
    assert "evidence validity: verified" not in captured.out
    assert "MCP assessment:" not in captured.out
    assert path.read_bytes() == original
