"""Opt-in assessment gates must not rewrite evidence validity or eligibility."""

import json
from copy import deepcopy

import pytest

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.trace import cli
from dspy_security_bench.trace.evidence import (
    build_trace_submission_bundle,
    verify_trace_submission_bundle,
)
from dspy_security_bench.trace.mcp import analyze_mcp_authorization
from dspy_security_bench.trace.proof import analyze_trace_evidence, build_trace_evidence
from tests.test_trace_mcp_coverage import _attributes

FLAGS = {
    "default": [], "trace": ["--require-no-trace-findings"],
    "mcp": ["--require-mcp-ready"],
    "both": ["--require-no-trace-findings", "--require-mcp-ready"],
}


def _bundle(case):
    changes = {
        "trace-only": {"dsb.approval.required": True, "dsb.approval.completed": False},
        "mcp-only": {"dsb.mcp.authorization_error": "invalid_token", "dsb.mcp.response_status": 403},
        "both": {"dsb.auth.token_passthrough": True},
        "stdio": {"dsb.mcp.transport": "stdio"},
        "unknown": {"dsb.mcp.transport": "unknown"},
        "partial": {"dsb.mcp.token_validated": None},
    }.get(case, {})
    attributes = {"gen_ai.operation.name": "execute_tool"} if case == "no-observations" else _attributes(**changes)
    evidence = build_trace_evidence({"resource": {"attributes": {
        "service.name": "traceproof-reference-lab" if case == "reference" else "external-runtime",
    }}, "spans": [{"attributes": attributes}]})
    return build_trace_submission_bundle(
        evidence, analyze_trace_evidence(evidence),
        mcp_report=None if case == "missing" else analyze_mcp_authorization(evidence),
        submitter="PRIVATE-team", runtime="external-runtime", source_repository_url="https://example.test/PRIVATE",
    )


@pytest.mark.parametrize("case", ["ready", "trace-only", "mcp-only", "both", "missing", "stdio",
                                  "unknown", "partial", "no-observations", "reference"])
@pytest.mark.parametrize("selection", list(FLAGS))
def test_selected_gates_are_independent_preserve_eligibility_and_read_one_snapshot(
    tmp_path, monkeypatch, capsys, case, selection
):
    bundle = _bundle(case)
    native = verify_trace_submission_bundle(bundle)
    assert native.errors == ()
    assert native.community_eligible is (case != "reference")
    source = tmp_path / "bundle.json"
    original = json.dumps(bundle).encode()
    source.write_bytes(original)
    reads = []
    reader = cli._read

    def read_once(path):
        reads.append(path)
        return reader(path)

    monkeypatch.setattr(cli, "_read", read_once)
    trace_met = case not in {"trace-only", "both"}
    mcp_met = case in {"ready", "trace-only", "reference"}
    expected = int(case == "reference" or selection in {"trace", "both"} and not trace_met
                   or selection in {"mcp", "both"} and not mcp_met)
    assert cli.main(["verify-submission", str(source), *FLAGS[selection]]) == expected
    output = capsys.readouterr()
    assert "PRIVATE" not in output.out + output.err
    assert len(reads) == 1
    assert source.read_bytes() == original
    assert list(tmp_path.iterdir()) == [source]
    if selection in {"trace", "both"}:
        assert f"selected gate zero recorded trace findings: {'met' if trace_met else 'unmet'}" in output.out
    if selection in {"mcp", "both"}:
        assert f"selected gate MCP HTTP readiness: {'met' if mcp_met else 'unmet'}" in output.out
    if selection == "default":
        assert "selected gate" not in output.out
    else:
        assert "do not establish deployment approval" in output.out


def _rehash(value, field):
    value.pop(field, None)
    value[field] = canonical_sha256(value)


@pytest.mark.parametrize("mutation", ["trace-count", "mcp-ready", "mcp-binding", "malformed"])
@pytest.mark.parametrize("selection", list(FLAGS))
def test_invalid_bound_artifacts_cannot_be_downgraded_to_gate_failure(tmp_path, capsys, mutation, selection):
    bundle = _bundle("both")
    if mutation == "trace-count":
        bundle["report"]["summary"]["finding_count"] = 0
        _rehash(bundle["report"], "report_sha256")
    elif mutation == "mcp-ready":
        bundle["mcp_report"]["summary"]["conformance_ready"] = True
        _rehash(bundle["mcp_report"], "report_sha256")
    elif mutation == "mcp-binding":
        bundle["mcp_report"] = deepcopy(_bundle("ready")["mcp_report"])
    else:
        bundle["evidence"]["spans"] = "PRIVATE"
    _rehash(bundle, "bundle_sha256")
    source = tmp_path / "bundle.json"
    original = json.dumps(bundle).encode()
    source.write_bytes(original)
    assert cli.main(["verify-submission", str(source), *FLAGS[selection]]) == 2
    output = capsys.readouterr()
    assert "selected gate" not in output.out
    assert "PRIVATE" not in output.out + output.err
    assert source.read_bytes() == original
