"""A scan preflight pin is fixed within a study, but comparable across snapshots."""

import json

import pytest

from dspy_security_bench.continuous.proof import (
    build_evidence_snapshot,
    compare_evidence,
    verify_continuous_proof,
    verify_drift_sources,
    verify_snapshot_source,
)
from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.scan.cli import main
from dspy_security_bench.scan.config import GateSpec
from dspy_security_bench.scan.evidence import build_scan_evidence, evidence_policy
from dspy_security_bench.scan.outcomes import MATCHED_PROTOCOL
from dspy_security_bench.scan.study import build_study_plan, validate_study_plan
from dspy_security_bench.scan.study_bundle import build_study_bundle, verify_study_bundle
from dspy_security_bench.scan.study_html import render_scan_study_html
from tests.test_scan_evidence import rows, scope
from tests.test_scan_study_clean_schema import VALIDATORS
from tests.test_watch_scan_clean import _control

PIN, OTHER = "a" * 64, "b" * 64


def _source(pin, version=4):
    gate = {2: GateSpec(min_utility=0.5), 3: GateSpec(min_joint_success=0.5)}.get(version, GateSpec())
    declaration, cases = scope(2), rows(2)
    clean = None
    if version == 4:
        declaration["measurement_protocol"] = MATCHED_PROTOCOL
        clean = [_control(row, 1) for row in cases]
    source = build_scan_evidence(declaration, evidence_policy(gate, "error"), cases,
                                 clean_observations=clean, scan_plan_sha256=pin)
    assert source["schema_version"] == version
    return source


def _bundle(plan, source):
    first, second = plan["trial_ids"]
    trials = [{"trial_id": first, "status": "complete", "evidence_sha256": source["evidence_sha256"]},
              {"trial_id": second, "status": "execution_error"}]
    return build_study_bundle(plan, trials, {first: source}, plan["plan_sha256"])


def _rehash(payload, key):
    del payload[key]
    payload[key] = canonical_sha256(payload)


@pytest.mark.parametrize("clean", [False, True])
def test_study_plan_binds_pilot_pin_in_both_versions_and_requires_exact_presence(clean):
    def plan(pin):
        return build_study_plan(_source(pin), "repeated", 2, include_clean_controls=clean)

    original, upgrade, legacy = plan(PIN), plan(OTHER), plan(None)
    assert original["scan_plan_sha256"] == PIN and "scan_plan_sha256" not in legacy
    assert len({item["plan_sha256"] for item in (original, upgrade, legacy)}) == 3
    with pytest.raises(ValueError, match="independently retained pin"):
        validate_study_plan(upgrade, original["plan_sha256"])
    for pilot, trial in ((original, OTHER), (original, None), (legacy, PIN)):
        with pytest.raises(ValueError, match="scan plan mismatch"):
            _bundle(pilot, _source(trial))
    for pilot, pin in ((original, PIN), (legacy, None)):
        bundle = _bundle(pilot, _source(pin))
        VALIDATORS["bundle"].validate(bundle)
        assert verify_study_bundle(bundle, pilot["plan_sha256"])["complete_trials"] == 1
        page = render_scan_study_html(bundle["study"])
        assert ("Required scan preflight plan" in page) == (pin is not None)
        assert pilot["plan_sha256"] in page and (pin is None or pin in page)

    before, after = _bundle(original, _source(PIN)), _bundle(upgrade, _source(OTHER))
    snapshots = [build_evidence_snapshot(item, label="study") for item in (before, after)]
    drift = compare_evidence(*snapshots)
    assert [change["field"] for change in drift["identity_changes"]] == ["study_plan_sha256"]
    assert drift["status"] == "review" and verify_drift_sources(drift, before, after) == ()
    # A substituted plan cannot bless a different preflight in retained trials.
    before["study"]["plan"] = upgrade
    _rehash(before["study"], "study_sha256")
    _rehash(before, "bundle_sha256")
    with pytest.raises(ValueError, match="scan plan mismatch"):
        verify_study_bundle(before)


@pytest.mark.parametrize("bad", [None, True, 3, "A" * 64, "a" * 63, PIN + "\n"])
def test_rehashed_study_plan_and_scan_snapshot_require_strict_digests(bad):
    plan = build_study_plan(_source(PIN), "repeated", 2)
    plan["scan_plan_sha256"] = bad
    _rehash(plan, "plan_sha256")
    assert not VALIDATORS["plan"].is_valid(plan)
    with pytest.raises(ValueError, match="scan_plan_sha256"):
        validate_study_plan(plan)
    for version in (1, 4):
        snapshot = build_evidence_snapshot(_source(PIN, version), label="run")
        snapshot["identity"]["scan_plan_sha256"] = bad
        _rehash(snapshot, "proof_sha256")
        assert verify_continuous_proof(snapshot)


@pytest.mark.parametrize("version", [1, 2, 3, 4])
def test_scan_pin_changes_require_identity_review_even_for_identical_outcomes(version):
    sources = {pin: _source(pin, version) for pin in (None, PIN, OTHER)}
    snapshots = {pin: build_evidence_snapshot(source, label="run") for pin, source in sources.items()}
    assert "scan_plan_sha256" not in snapshots[None]["identity"]
    assert snapshots[PIN]["identity"]["scan_plan_sha256"] == PIN
    for left, right in ((None, PIN), (PIN, None), (PIN, OTHER), (PIN, PIN), (None, None)):
        baseline, candidate = snapshots[left], snapshots[right]
        assert baseline["metrics"] == candidate["metrics"]
        drift = compare_evidence(baseline, candidate, max_regression=1)
        assert drift["status"] == ("review" if left != right else "within_threshold")
        assert [item["field"] for item in drift["identity_changes"]] == (
            ["scan_plan_sha256"] if left != right else []
        )
        assert verify_drift_sources(drift, sources[left], sources[right]) == ()
    del snapshots[PIN]["identity"]["scan_plan_sha256"]
    _rehash(snapshots[PIN], "proof_sha256")
    assert verify_snapshot_source(snapshots[PIN], sources[PIN])


def test_study_cli_distinguishes_plan_pins_and_rejects_mixed_sources_before_output(tmp_path, capsys):
    pilot, trial = tmp_path / "pilot.json", tmp_path / "trial.json"
    pilot.write_text(json.dumps(_source(PIN)))
    changed = _source(OTHER)
    trial.write_text(json.dumps(changed))
    path, output = tmp_path / "manifest.json", tmp_path / "rejected.json"
    assert main(["study", "init", str(pilot), "--study-id", "repeated", "--trials", "2",
                 "--out", str(path)]) == 0
    manifest = json.loads(path.read_text())
    study_pin = manifest["plan"]["plan_sha256"]
    text = capsys.readouterr().out
    assert PIN in text and study_pin in text
    assert main(["study", "review", str(path), "--expected-plan-sha256", PIN]) == 2
    assert "study plan_sha256, not the scan" in capsys.readouterr().err
    assert main(["study", "record", str(path), "--trial", "trial-001", "--status", "complete",
                 "--evidence", trial.name, "--expected-plan-sha256", study_pin, "--out", str(output)]) == 2
    assert "scan plan mismatch" in capsys.readouterr().err and not output.exists()
    manifest["trials"][0].update(status="complete", evidence=trial.name, evidence_sha256=changed["evidence_sha256"])
    path.write_text(json.dumps(manifest))
    for command, flag in (("review", "--html"), ("bundle", "--out")):
        assert main(["study", command, str(path), "--expected-plan-sha256", study_pin, flag, str(output)]) == 2
        error = capsys.readouterr().err
        assert "scan plan mismatch" in error and OTHER not in error and not output.exists()
