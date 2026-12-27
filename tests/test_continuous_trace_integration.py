"""Bound-source monitoring distinguishes evidence validity, drift, and readiness."""

import json
from copy import deepcopy

import pytest

from dspy_security_bench.continuous import proof
from dspy_security_bench.continuous.cli import main
from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.trace.evidence import build_trace_submission_bundle
from dspy_security_bench.trace.mcp import analyze_mcp_authorization
from dspy_security_bench.trace.proof import analyze_trace_evidence, build_trace_evidence
from tests.test_trace_assessment_gates import _bundle
from tests.test_trace_mcp_coverage import _attributes


def _snapshot(case="ready", label="candidate"):
    return proof.build_evidence_snapshot(_bundle(case), label=label)


@pytest.mark.parametrize("case", ["ready", "reference", "trace-only", "mcp-only", "both", "missing",
                                  "stdio", "unknown", "partial", "no-observations"])
def test_unchanged_adverse_evidence_still_requires_review(case):
    bundle = _bundle(case)
    original = deepcopy(bundle)
    snapshot = proof.build_evidence_snapshot(bundle, label="synthetic")
    assert snapshot["evidence_kind"] == "trace-bundle"
    assert snapshot["schema_version"] == 1
    assert proof.verify_continuous_proof(snapshot) == ()
    assert proof.verify_snapshot_source(snapshot, bundle) == ()
    drift = proof.compare_evidence(snapshot, snapshot, max_regression=10**9)
    assert drift["identity_changes"] == []
    assert all(row["delta"] == 0 and not row["threshold_exceeded"] for row in drift["metric_changes"])
    assert drift["status"] == ("within_threshold" if case in {"ready", "reference"} else "review")
    assert proof.verify_drift_sources(drift, bundle, bundle) == ()
    assert bundle == original
    assert "PRIVATE" not in json.dumps(snapshot)


@pytest.mark.parametrize("case", ["trace-only", "mcp-only", "both", "missing", "stdio", "unknown", "partial", "no-observations"])
def test_lost_coverage_or_adverse_state_cannot_be_hidden_by_scalar_allowance(case):
    before, after = _bundle("ready"), _bundle(case)
    drift = proof.compare_evidence(proof.build_evidence_snapshot(before, label="before"),
                                   proof.build_evidence_snapshot(after, label="after"), max_regression=10**9)
    assert drift["status"] == "review"
    assert proof.verify_drift_sources(drift, before, after) == ()


def test_changed_population_requires_review_even_when_all_observed_probes_pass():
    evidence = build_trace_evidence({"spans": [
        {"traceId": "a" * 32, "spanId": f"{index:016x}", "attributes": _attributes()}
        for index in (1, 2)
    ]})
    bundle = build_trace_submission_bundle(
        evidence, analyze_trace_evidence(evidence), mcp_report=analyze_mcp_authorization(evidence),
        submitter="PRIVATE-team", runtime="external-runtime", source_repository_url="https://example.test/PRIVATE",
    )
    candidate = proof.build_evidence_snapshot(bundle, label="candidate")
    assert not proof.snapshot_assessment_requires_review(candidate)
    drift = proof.compare_evidence(_snapshot(), candidate, max_regression=10**9)
    assert drift["status"] == "review"
    assert any(row["field"] == "measurement_design_sha256" for row in drift["identity_changes"])


def test_source_swap_and_self_rehashed_scope_change_require_retained_source():
    before, after = _bundle("ready"), _bundle("partial")
    # Submission timestamps are part of the digest. Analyze the exact retained
    # bundles, not new submissions that happen to be created in the same second.
    baseline = proof.build_evidence_snapshot(before, label="baseline")
    candidate = proof.build_evidence_snapshot(after, label="candidate")
    drift = proof.compare_evidence(baseline, candidate)
    assert proof.verify_drift_sources(drift, before, after, expected_proof_sha256=drift["proof_sha256"],
        expected_baseline_evidence_sha256=canonical_sha256(before),
        expected_candidate_evidence_sha256=canonical_sha256(after)) == ()
    assert proof.verify_drift_sources(drift, after, before)
    forged = deepcopy(baseline)
    forged["identity"]["declared_source_scope_sha256"] = "0" * 64
    forged.pop("proof_sha256")
    forged["proof_sha256"] = canonical_sha256(forged)
    assert proof.verify_continuous_proof(forged) == ()  # Self-consistency is not source authentication.
    assert proof.verify_snapshot_source(forged, before)


@pytest.mark.parametrize("source", ["report", "mcp_report"])
def test_detached_reports_cannot_impersonate_the_bound_profile(source):
    report = _bundle("ready")[source]
    if source == "report":
        assert proof.build_evidence_snapshot(report, label="legacy")["evidence_kind"] == "trace"
    else:
        with pytest.raises(ValueError, match="unsupported evidence"):
            proof.build_evidence_snapshot(report, label="detached")


def test_cli_round_trip_preserves_evidence_and_reports_absolute_review(tmp_path, capsys):
    source = tmp_path / "bundle.json"
    original = json.dumps(_bundle("partial")).encode()
    source.write_bytes(original)
    snapshot, drift = tmp_path / "snapshot.json", tmp_path / "drift.json"
    assert main(["baseline", str(source), "--label", "synthetic", "--out", str(snapshot)]) == 0
    assert "assessment: review required" in capsys.readouterr().out
    assert main(["compare", str(snapshot), str(snapshot), "--max-regression", "1000", "--out", str(drift)]) == 1
    assert "assessment: review required" in capsys.readouterr().out
    assert main(["verify", str(drift), "--baseline-evidence", str(source), "--candidate-evidence", str(source)]) == 0
    captured = capsys.readouterr()
    assert "both snapshots and drift recomputed" in captured.out
    assert "assessment: review required" in captured.out
    assert "PRIVATE" not in captured.out + captured.err
    assert source.read_bytes() == original


@pytest.mark.parametrize("value", [None, [], 1, "PRIVATE"])
def test_snapshot_nonobjects_fail_with_fixed_error(value):
    with pytest.raises(ValueError, match="evidence must be an object"):
        proof.build_evidence_snapshot(value, label="test")


@pytest.mark.parametrize("metric", ["mcp.fail", "mcp.conformance_ready", "trace.finding_count"])
def test_new_metric_directions_do_not_reinterpret_other_evidence_kinds(metric):
    from tests.test_continuous_directions import snapshots

    baseline, candidate = snapshots("summary.trace_assessment." + metric, 1, 0)
    assert baseline["evidence_kind"] == "value"
    drift = proof.compare_evidence(baseline, candidate, max_regression=10**9)
    assert drift["status"] == "review"
    assert drift["metric_changes"][0]["direction"] == "change_requires_review"
