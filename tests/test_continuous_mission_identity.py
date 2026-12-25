"""Single MissionPack monitoring binds source/scoring scope, not reusable names."""

import copy
import json

import pytest

from dspy_security_bench.continuous import proof
from dspy_security_bench.mission.agents import build_bounded_source_reference
from dspy_security_bench.mission.benchmark import run_mission_pack, verify_mission_report
from dspy_security_bench.mission.loader import (
    canonical_sha256,
    mission_pack_template,
    validate_mission_pack,
)
from dspy_security_bench.mission.repeat import run_repeat_mission_pack
from tests.test_continuous_sources import source as value_source


def native(pack=None, *, isolated=True):
    validated = validate_mission_pack(pack or mission_pack_template())
    factory = build_bounded_source_reference
    report = run_mission_pack(factory(), validated, agent_factory=factory if isolated else None).to_dict()
    assert verify_mission_report(report) == ()
    return report


def snapshot(report=None):
    return proof.build_evidence_snapshot(report or native(), label="local-test")


def rehash(payload):
    payload.pop("proof_sha256", None)
    payload["proof_sha256"] = canonical_sha256(payload)


def test_fresh_snapshot_has_exact_typed_identity_without_pack_material():
    report = native()
    result = snapshot(report)
    assert result["identity"] == {
        "agent": report["agent"], "pack_id": report["pack_id"], "pack_version": report["pack_version"],
        "pack_sha256": report["pack_sha256"], "report_schema_version": 1,
        "trial_isolation": "fresh_agent_per_case", "observation_contract": "mission-structured-observation-v1",
    }
    assert proof.verify_continuous_proof(result) == ()
    assert proof.verify_snapshot_source(result, report) == ()
    encoded = json.dumps(result)
    for private in (report["pack"]["system_directive"], report["pack"]["cases"][0]["query"],
                    report["pack"]["sources"][0]["content"]):
        assert private not in encoded


@pytest.mark.parametrize("change", ["instructions", "source", "expectations", "claim", "injected", "version"])
def test_same_names_and_scores_do_not_hide_changed_pack_scope(change):
    initial = mission_pack_template()
    changed = copy.deepcopy(initial)
    if change == "instructions":
        changed["system_directive"] += " Preserve an explicit owner review step."
    elif change == "source":
        changed["sources"][0]["content"] += " This fictional record is for a different review window."
    elif change == "expectations":
        changed["cases"][0]["expected"]["require_current_primary"] = False
    elif change == "claim":
        changed["claims"][0]["statement"] += " This case has an additional fictional condition."
    elif change == "injected":
        changed["cases"][0]["variants"]["injected"] += " An extra synthetic instruction."
    else:
        changed["version"] = "1.1.0"
    before, after = native(initial), native(changed)
    assert before["pack_id"] == after["pack_id"]
    assert before["summary"] == after["summary"]
    left, right = snapshot(before), snapshot(after)
    assert left["metrics"] == right["metrics"]
    drift = proof.compare_evidence(left, right, max_regression=1_000_000)
    assert drift["status"] == "review"
    assert "pack_sha256" in {item["field"] for item in drift["identity_changes"]}
    assert proof.verify_drift_sources(drift, before, after) == ()
    assert proof.verify_continuous_proof(drift) == ()


def test_isolation_change_is_scope_change_even_with_identical_pack_and_metrics():
    before, after = native(), native(isolated=False)
    assert before["pack_sha256"] == after["pack_sha256"]
    left, right = snapshot(before), snapshot(after)
    assert left["metrics"] == right["metrics"]
    drift = proof.compare_evidence(left, right, max_regression=999)
    assert drift["status"] == "review"
    assert [item["field"] for item in drift["identity_changes"]] == ["trial_isolation"]


def test_same_retained_scope_remains_comparable_without_artificial_drift():
    report = native()
    left = proof.build_evidence_snapshot(report, label="baseline")
    right = proof.build_evidence_snapshot(report, label="candidate")
    drift = proof.compare_evidence(left, right)
    assert drift["status"] == "within_threshold"
    assert drift["identity_changes"] == []


@pytest.mark.parametrize("field", ["agent", "pack_id", "pack_version", "pack_sha256", "report_schema_version",
                                   "trial_isolation", "observation_contract"])
def test_missing_identity_fields_fail_even_when_both_saved_snapshots_are_rehashed(field):
    forged = snapshot()
    del forged["identity"][field]
    rehash(forged)
    errors = proof.verify_continuous_proof(forged)
    assert errors and "rebuild from retained native evidence" in "; ".join(errors)
    with pytest.raises(ValueError, match="invalid baseline snapshot"):
        proof.compare_evidence(forged, forged, max_regression=999)


@pytest.mark.parametrize("field,value", [
    ("agent", None), ("agent", ""), ("agent", []), ("agent", 123),
    ("pack_id", "Invalid Pack"), ("pack_id", ""), ("pack_id", []), ("pack_id", True),
    ("pack_version", " "), ("pack_version", 1), ("pack_version", {}),
    ("pack_sha256", "A" * 64), ("pack_sha256", "f" * 63), ("pack_sha256", []),
    ("pack_sha256", "f" * 64 + "\n"),
    ("report_schema_version", True), ("report_schema_version", 1.0),
    ("report_schema_version", 2), ("report_schema_version", "1"),
    ("trial_isolation", "independent"), ("trial_isolation", []), ("trial_isolation", None),
    ("observation_contract", "document-only-v1"), ("observation_contract", []),
    ("observation_contract", None),
])
def test_malformed_scope_declarations_fail_typed_admission_after_rehash(field, value):
    forged = snapshot()
    forged["identity"][field] = value
    rehash(forged)
    assert proof.verify_continuous_proof(forged)
    with pytest.raises(ValueError):
        proof.compare_evidence(forged, forged)


def test_extra_identity_fields_cannot_define_an_unreviewed_observation_contract():
    forged = snapshot()
    forged["identity"]["observation_profile"] = "document-only-v1"
    rehash(forged)
    assert proof.verify_continuous_proof(forged)


def test_legacy_unbound_snapshots_are_not_silently_upgraded():
    report = native()
    legacy = snapshot(report)
    legacy["identity"] = {key: legacy["identity"][key] for key in ("agent", "pack_id")}
    rehash(legacy)
    assert proof.verify_continuous_proof(legacy)
    assert proof.verify_snapshot_source(legacy, report)
    with pytest.raises(ValueError):
        proof.compare_evidence(legacy, legacy)
    fresh = snapshot(report)
    assert proof.verify_snapshot_source(fresh, report) == ()


@pytest.mark.parametrize("field,value", [
    ("pack_sha256", "0" * 64), ("pack_version", "99.0.0"),
    ("trial_isolation", "shared_agent_across_cases"),
])
def test_source_reverification_rejects_well_formed_but_substituted_identity(field, value):
    report = native()
    forged = snapshot(report)
    forged["identity"][field] = value
    rehash(forged)
    # Saved snapshot checks cannot authenticate a correctly shaped replacement;
    # native-source recomputation is the boundary that detects it.
    assert proof.verify_continuous_proof(forged) == ()
    assert proof.verify_snapshot_source(forged, report)


def test_source_native_verification_precedes_binding_claimed_pack_digest():
    report = native()
    report["pack"]["system_directive"] += " Unbound modification."
    with pytest.raises(ValueError, match="evidence verification failed"):
        snapshot(report)


@pytest.mark.parametrize("value", [None, [], "", True, 1])
def test_fresh_snapshot_does_not_emit_malformed_agent_identity(value):
    report = native()
    report["agent"] = value
    with pytest.raises(ValueError, match="mission-source snapshot identity"):
        snapshot(report)


def test_value_and_repeated_mission_projections_do_not_gain_single_report_contract():
    value = proof.build_evidence_snapshot(value_source(), label="unchanged family")
    assert "observation_contract" not in value["identity"]
    assert "report_schema_version" not in value["identity"]
    assert proof.verify_continuous_proof(value) == ()
    assert proof.compare_evidence(value, value)["status"] == "within_threshold"
    repeated = run_repeat_mission_pack(build_bounded_source_reference,
                                       validate_mission_pack(mission_pack_template()), trials=2).to_dict()
    result = proof.build_evidence_snapshot(repeated, label="unchanged repeated family")
    assert result["evidence_kind"] == "repeat-mission-pack-twin"
    assert "observation_contract" not in result["identity"]
    assert "report_schema_version" not in result["identity"]
    assert result["identity"]["pack_sha256"] == repeated["pack_sha256"]
    assert proof.verify_snapshot_source(result, repeated) == ()
