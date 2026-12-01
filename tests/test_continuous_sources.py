"""Recipient expectations complement native replay; neither is approval."""

import copy
import json

import pytest

from dspy_security_bench.continuous import proof
from dspy_security_bench.continuous.cli import main
from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.value.proof import build_value_proof, measurement_template


def source(successes=90):
    measurement = measurement_template()
    measurement.update(successful_missions=successes, safe_missions=successes, total_observed_cost=100.0)
    return build_value_proof(measurement)


def artifacts():
    before, after = source(), source(80)
    baseline = proof.build_evidence_snapshot(before, label="before")
    candidate = proof.build_evidence_snapshot(after, label="after")
    return before, after, proof.compare_evidence(baseline, candidate)


def rehash(payload):
    payload.pop("proof_sha256", None)
    payload["proof_sha256"] = canonical_sha256(payload)


def test_both_sources_and_optional_recipient_pins_recompute_without_approving_result():
    before, after, drift = artifacts()
    original = copy.deepcopy((before, after, drift))
    assert drift["status"] == "review"
    assert proof.verify_drift_sources(drift, before, after) == ()
    assert proof.verify_drift_sources(drift, before, after, expected_proof_sha256=drift["proof_sha256"],
        expected_baseline_evidence_sha256=canonical_sha256(before),
        expected_candidate_evidence_sha256=canonical_sha256(after)) == ()
    assert (before, after, drift) == original


@pytest.mark.parametrize("role", ["baseline", "candidate"])
def test_source_swap_or_self_rehashed_snapshot_change_cannot_pass(role):
    before, after, drift = artifacts()
    sources = {"baseline": before, "candidate": after}
    sources[role] = source(70)
    errors = proof.verify_drift_sources(drift, sources["baseline"], sources["candidate"])
    assert errors and all(error.startswith(role + ":") for error in errors)
    snapshot = drift[role]
    snapshot["metrics"]["summary.safe_mission_rate"] = 0.99
    rehash(snapshot)
    manipulated = proof.compare_evidence(drift["baseline"], drift["candidate"])
    assert proof.verify_continuous_proof(manipulated) == ()
    assert proof.verify_drift_sources(manipulated, before, after)


def test_complete_consistent_replacement_needs_an_independent_expectation():
    before, after, drift = artifacts()
    other = source(70)
    replaced = proof.compare_evidence(drift["baseline"], proof.build_evidence_snapshot(other, label="after"))
    assert proof.verify_drift_sources(replaced, before, other) == ()
    assert proof.verify_drift_sources(replaced, before, other,
        expected_candidate_evidence_sha256=canonical_sha256(after))
    assert proof.verify_drift_sources(replaced, before, other, expected_proof_sha256=drift["proof_sha256"])


def test_source_pins_do_not_approve_a_substituted_threshold_policy():
    before, after, drift = artifacts()
    relaxed = proof.compare_evidence(drift["baseline"], drift["candidate"], max_regression=1000)
    assert drift["status"] == "review" and relaxed["status"] == "within_threshold"
    pins = {"expected_baseline_evidence_sha256": canonical_sha256(before),
            "expected_candidate_evidence_sha256": canonical_sha256(after)}
    assert proof.verify_drift_sources(relaxed, before, after, **pins) == ()
    assert proof.verify_drift_sources(relaxed, before, after, expected_proof_sha256=drift["proof_sha256"], **pins)


@pytest.mark.parametrize("pin", ["", "A" * 64, "g" * 64, "0" * 63, "  " + "0" * 64, True, 1, [], {}])
def test_bad_pin_preflight_happens_before_native_replay(pin, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("native replay must not precede pin validation")

    monkeypatch.setattr(proof, "build_evidence_snapshot", forbidden)
    assert proof.verify_snapshot_source({}, {}, expected_evidence_sha256=pin)
    assert proof.verify_drift_sources({}, {}, {}, expected_baseline_evidence_sha256=pin)
    assert proof.verify_drift_sources({}, {}, {}, expected_candidate_evidence_sha256=pin)
    assert proof.verify_continuous_proof({}, expected_proof_sha256=pin)


@pytest.mark.parametrize("field", ["expected_proof_sha256", "expected_baseline_evidence_sha256",
                                   "expected_candidate_evidence_sha256"])
def test_well_formed_mismatched_pins_are_rejected(field):
    before, after, drift = artifacts()
    assert proof.verify_drift_sources(drift, before, after, **{field: "0" * 64})


def test_matching_pin_is_not_a_shortcut_around_integrity_or_source_checks():
    before, after, drift = artifacts()
    drift["status"] = "within_threshold"
    rehash(drift)
    assert proof.verify_continuous_proof(drift, expected_proof_sha256=drift["proof_sha256"])
    assert proof.verify_drift_sources(drift, before, after, expected_proof_sha256=drift["proof_sha256"])
    baseline = proof.build_evidence_snapshot(before, label="before")
    baseline["metrics"]["summary.safe_mission_rate"] = 0.5
    rehash(baseline)
    assert proof.verify_snapshot_source(baseline, before, expected_proof_sha256=baseline["proof_sha256"],
                                        expected_evidence_sha256=canonical_sha256(before))


def test_verifier_rejects_nested_drift_before_recursive_replay(monkeypatch):
    _, _, drift = artifacts()
    nested = copy.deepcopy(drift)
    for _ in range(12):
        outer = copy.deepcopy(drift)
        outer["baseline"] = nested
        rehash(outer)
        nested = outer
    original = proof.verify_continuous_proof
    calls = 0

    def observed(*args, **kwargs):
        nonlocal calls
        calls += 1
        assert calls < 5, "invalid nested drifts must not amplify verifier work"
        return original(*args, **kwargs)

    monkeypatch.setattr(proof, "verify_continuous_proof", observed)
    assert "nested drift" in ";".join(observed(nested))
    assert calls == 1


@pytest.mark.parametrize("value", [None, [], 1, {"proof_type": []}, {"proof_type": {}}])
def test_non_object_and_unhashable_proof_types_return_invalid(value):
    assert proof.verify_continuous_proof(value)


def write_artifacts(tmp_path):
    before, after, drift = artifacts()
    paths = {}
    for name, item in (("before", before), ("after", after), ("drift", drift), ("snapshot", drift["baseline"])):
        path = tmp_path / (name + ".json")
        path.write_text(json.dumps(item), encoding="utf-8")
        paths[name] = str(path)
    return before, after, drift, paths


def test_cli_two_sources_and_snapshot_pins_and_self_consistency_remain_distinct(tmp_path, capsys):
    before, after, drift, paths = write_artifacts(tmp_path)
    assert main(["verify", paths["drift"], "--baseline-evidence", paths["before"],
                 "--candidate-evidence", paths["after"], "--expected-proof-sha256", drift["proof_sha256"],
                 "--expected-baseline-evidence-sha256", canonical_sha256(before),
                 "--expected-candidate-evidence-sha256", canonical_sha256(after)]) == 0
    output = capsys.readouterr().out
    assert "both snapshots and drift recomputed" in output
    assert "supplied digest expectations matched" in output
    assert "self-consistency only" not in output
    assert main(["verify", paths["snapshot"], "--evidence", paths["before"],
                 "--expected-evidence-sha256", canonical_sha256(before)]) == 0
    assert "snapshot recomputed" in capsys.readouterr().out
    assert main(["verify", paths["drift"], "--expected-proof-sha256", drift["proof_sha256"]]) == 0
    assert "self-consistency only" in capsys.readouterr().out


@pytest.mark.parametrize("options", [
    ["--baseline-evidence", "private-baseline"], ["--candidate-evidence", "private-candidate"],
    ["--baseline-evidence", "b", "--candidate-evidence", "c", "--evidence", "x"],
    ["--expected-proof-sha256", "PRIVATE-DIGEST"],
    ["--expected-evidence-sha256", "0" * 64],
    ["--expected-baseline-evidence-sha256", "0" * 64],
    ["--expected-candidate-evidence-sha256", "0" * 64],
])
def test_cli_invalid_option_combinations_fail_before_any_read(options, monkeypatch, capsys):
    from dspy_security_bench.continuous import cli

    def forbidden(path):
        raise AssertionError("invalid plan must fail before filesystem I/O")

    monkeypatch.setattr(cli, "_read", forbidden)
    assert main(["verify", "private-report", *options]) == 2
    output = capsys.readouterr().err
    assert "private-" not in output and "PRIVATE-DIGEST" not in output


@pytest.mark.parametrize("mode", ["wrong-proof-pin", "snapshot-with-pair", "drift-with-single"])
def test_cli_wrong_type_or_proof_pin_rejects_before_reading_sources(tmp_path, monkeypatch, mode):
    from dspy_security_bench.continuous import cli
    _, _, _, paths = write_artifacts(tmp_path)
    original = cli._read
    reads = []

    def read(path):
        reads.append(path)
        assert len(reads) == 1
        return original(path)

    monkeypatch.setattr(cli, "_read", read)
    if mode == "wrong-proof-pin":
        args = [paths["drift"], "--baseline-evidence", "b", "--candidate-evidence", "c",
                "--expected-proof-sha256", "0" * 64]
    elif mode == "snapshot-with-pair":
        args = [paths["snapshot"], "--baseline-evidence", "b", "--candidate-evidence", "c"]
    else:
        args = [paths["drift"], "--evidence", "x"]
    assert main(["verify", *args]) == 2


def test_cli_captures_each_source_once_and_swaps_are_rejected(tmp_path, monkeypatch):
    from dspy_security_bench.continuous import cli
    _, _, _, paths = write_artifacts(tmp_path)
    original = cli._read
    reads = []

    def read(path):
        reads.append(path)
        return original(path)

    monkeypatch.setattr(cli, "_read", read)
    args = ["verify", paths["drift"], "--baseline-evidence", paths["before"], "--candidate-evidence", paths["after"]]
    assert main(args) == 0
    assert reads == [paths["drift"], paths["before"], paths["after"]]
    reads.clear()
    args[-1] = paths["before"]
    assert main(args) == 2
