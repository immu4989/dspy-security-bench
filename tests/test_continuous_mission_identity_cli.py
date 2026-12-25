"""MissionPack content identity must survive CLI comparisons and monitoring."""

import copy
import json
from importlib.resources import files

import jsonschema
import pytest

from dspy_security_bench.continuous import cli, proof
from dspy_security_bench.continuous.controller import (
    append_timeline,
    build_plan,
    verify_observation,
    verify_observation_envelope,
    verify_timeline,
)
from dspy_security_bench.mission.agents import build_bounded_source_reference
from dspy_security_bench.mission.benchmark import run_mission_pack
from dspy_security_bench.mission.loader import (
    canonical_sha256,
    mission_pack_template,
    validate_mission_pack,
)
from dspy_security_bench.mission.repeat import run_repeat_mission_pack
from tests.test_continuous_sources import source as value_source


def _source(change=None):
    payload = mission_pack_template()
    if change == "directive":
        payload["system_directive"] += " PRIVATE-DIRECTIVE-CANARY"
    elif change == "source":
        payload["sources"][0]["content"] += " PRIVATE-SOURCE-CANARY"
    elif change == "claim":
        payload["claims"][0]["statement"] += " PRIVATE-CLAIM-CANARY"
    elif change == "variants":
        payload["cases"][0]["variants"]["injected"] += " PRIVATE-VARIANT-CANARY"
    elif change == "query":
        payload["cases"][0]["query"] += " PRIVATE-QUERY-CANARY"
    elif change == "version":
        payload["version"] = "2.0.0"
    elif change == "metadata":
        payload["description"] += " PRIVATE-METADATA-CANARY"
    pack = validate_mission_pack(payload)
    return run_mission_pack(build_bounded_source_reference(), pack,
                            agent_factory=build_bounded_source_reference).to_dict()


def _write(path, payload):
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


def _rehash(payload):
    payload.pop("proof_sha256", None)
    payload["proof_sha256"] = canonical_sha256(payload)
    return payload


def _args(tmp_path, before, after, kind="mission-source"):
    return ["compare-sources", _write(tmp_path / "before.json", before),
            _write(tmp_path / "after.json", after), "--kind", kind,
            "--max-regression", "1000000", "--out", str(tmp_path / "drift.json")]


@pytest.mark.parametrize("change", ["directive", "source", "claim", "variants", "query", "version", "metadata"])
def test_same_name_same_metrics_changed_pack_requests_review_from_native_sources(tmp_path, capsys, change):
    before, after = _source(), _source(change)
    assert before["pack_id"] == after["pack_id"]
    assert before["pack_sha256"] != after["pack_sha256"]
    assert before["summary"] == after["summary"]
    args = _args(tmp_path, before, after)
    original = {name: (tmp_path / name).read_bytes() for name in ("before.json", "after.json")}
    assert cli.main(args) == 1
    drift = json.loads((tmp_path / "drift.json").read_bytes())
    assert drift["status"] == "review"
    assert "pack_sha256" in {row["field"] for row in drift["identity_changes"]}
    assert all(row["delta"] == 0 for row in drift["metric_changes"])
    assert proof.verify_drift_sources(drift, before, after) == ()
    assert cli.main(["verify", str(tmp_path / "drift.json"),
                     "--baseline-evidence", str(tmp_path / "before.json"),
                     "--candidate-evidence", str(tmp_path / "after.json"),
                     "--expected-baseline-evidence-sha256", canonical_sha256(before),
                     "--expected-candidate-evidence-sha256", canonical_sha256(after)]) == 0
    assert all((tmp_path / name).read_bytes() == content for name, content in original.items())
    output = capsys.readouterr()
    assert "PRIVATE-" not in output.out + output.err + (tmp_path / "drift.json").read_text()


def test_new_baseline_records_complete_fixed_observation_identity(tmp_path, capsys):
    source = _source("directive")
    path = _write(tmp_path / "source.json", source)
    destination = tmp_path / "baseline.json"
    assert cli.main(["baseline", path, "--label", "retained", "--out", str(destination)]) == 0
    snapshot = json.loads(destination.read_bytes())
    assert snapshot["schema_version"] == 1
    assert snapshot["identity"] == {
        "agent": source["agent"], "pack_id": source["pack_id"], "pack_version": source["pack_version"],
        "pack_sha256": source["pack_sha256"], "report_schema_version": 1,
        "trial_isolation": "fresh_agent_per_case", "observation_contract": "mission-structured-observation-v1",
    }
    assert cli.main(["verify", str(destination), "--evidence", path]) == 0
    captured = capsys.readouterr()
    assert "PRIVATE-" not in destination.read_text() + captured.out + captured.err


def test_well_formed_rehashed_substitution_still_needs_retained_source_verification(tmp_path):
    source = _source()
    snapshot = proof.build_evidence_snapshot(source, label="before")
    snapshot["identity"]["pack_sha256"] = "0" * 64
    _rehash(snapshot)
    path = _write(tmp_path / "snapshot.json", snapshot)
    source_path = _write(tmp_path / "source.json", source)
    assert cli.main(["verify", path]) == 0
    assert cli.main(["verify", path, "--evidence", source_path]) == 2


@pytest.mark.parametrize("mutation", ["legacy", "missing_hash", "extra", "bad_hash", "bool_version",
                                      "float_version", "future_version", "empty_agent", "bad_id",
                                      "empty_version", "unknown_isolation", "unknown_observation"])
def test_invalid_or_legacy_snapshot_identity_fails_closed_without_replacing_output(tmp_path, capsys, mutation):
    source = _source()
    before = proof.build_evidence_snapshot(source, label="before")
    after = copy.deepcopy(before)
    identity = after["identity"]
    if mutation == "legacy":
        after["identity"] = {key: identity[key] for key in ("agent", "pack_id")}
    elif mutation == "missing_hash":
        identity.pop("pack_sha256")
    elif mutation == "extra":
        identity["private_extension"] = "PRIVATE-EXTRA-CANARY"
    elif mutation == "bad_hash":
        identity["pack_sha256"] = "not-a-digest"
    elif mutation in {"bool_version", "float_version", "future_version"}:
        identity["report_schema_version"] = {"bool_version": True, "float_version": 1.0, "future_version": 2}[mutation]
    elif mutation == "empty_agent":
        identity["agent"] = ""
    elif mutation == "bad_id":
        identity["pack_id"] = "PRIVATE/invalid id"
    elif mutation == "empty_version":
        identity["pack_version"] = " "
    elif mutation == "unknown_isolation":
        identity["trial_isolation"] = "unknown"
    else:
        identity["observation_contract"] = "unknown"
    _rehash(after)
    before_path = _write(tmp_path / "before.json", before)
    after_path = _write(tmp_path / "after.json", after)
    output = tmp_path / "drift.json"
    output.write_bytes(b"KEEP prior output")
    assert cli.main(["compare", before_path, after_path, "--out", str(output)]) == 2
    assert output.read_bytes() == b"KEEP prior output"
    assert cli.main(["verify", after_path]) == 2
    assert cli.main(["verify", after_path, "--evidence", _write(tmp_path / "source.json", source)]) == 2
    captured = capsys.readouterr()
    assert "PRIVATE-" not in captured.out + captured.err


def test_both_legacy_snapshots_cannot_create_a_false_unchanged_pass(tmp_path, capsys):
    snapshot = proof.build_evidence_snapshot(_source(), label="legacy")
    snapshot["identity"] = {key: snapshot["identity"][key] for key in ("agent", "pack_id")}
    _rehash(snapshot)
    path = _write(tmp_path / "legacy.json", snapshot)
    output = tmp_path / "drift.json"
    assert cli.main(["compare", path, path, "--out", str(output)]) == 2
    assert not output.exists()
    message = capsys.readouterr().err.lower()
    assert "rebuild" in message and "retained" in message


@pytest.mark.parametrize("changed", [False, True])
def test_controller_observes_pack_identity_change_without_taking_actions(tmp_path, changed):
    before, after = _source(), _source("directive" if changed else None)
    _write(tmp_path / "candidate.json", after)
    plan = build_plan(plan_id="mission-review", evaluation_time=1000, jobs=[{
        "job_id": "source-grounding", "evidence_ref": "candidate.json", "expected_evidence_kind": "mission-source",
        "last_updated_at": 950, "max_age_seconds": 100, "max_regression": 1000000,
        "baseline": proof.build_evidence_snapshot(before, label="before"),
    }])
    plan_path = _write(tmp_path / "plan.json", plan)
    output = tmp_path / "observation.json"
    assert cli.main(["controller", "observe", plan_path, "--evidence-root", str(tmp_path),
                     "--out", str(output)]) == (1 if changed else 0)
    observation = json.loads(output.read_bytes())
    assert observation["summary"]["status"] == ("review_required" if changed else "within_threshold")
    assert observation["summary"]["regression_count"] == int(changed)
    assert observation["summary"]["actions_taken"] == 0
    assert verify_observation_envelope(observation) == ()
    assert verify_observation(observation, lambda _: after) == ()
    assert verify_timeline(append_timeline(None, observation, timeline_id="mission-review")) == ()
    assert "PRIVATE-" not in output.read_text()


def test_controller_refuses_legacy_baseline_instead_of_treating_it_as_comparable(tmp_path):
    source = _source()
    baseline = proof.build_evidence_snapshot(source, label="before")
    baseline["identity"] = {key: baseline["identity"][key] for key in ("agent", "pack_id")}
    _rehash(baseline)
    baseline_path = _write(tmp_path / "legacy.json", baseline)
    output = tmp_path / "plan.json"
    assert cli.main(["controller", "init", "--plan-id", "test", "--evaluation-time", "1000",
                     "--job-id", "source", "--evidence-ref", "candidate.json", "--kind", "mission-source",
                     "--last-updated-at", "950", "--max-age", "100", "--baseline", baseline_path,
                     "--out", str(output)]) == 2
    assert not output.exists()


@pytest.mark.parametrize("kind", ["mission-source", "repeat-mission-pack-twin", "value"])
def test_unchanged_single_repeated_and_unrelated_native_sources_remain_supported(tmp_path, kind):
    if kind == "mission-source":
        source = _source()
    elif kind == "repeat-mission-pack-twin":
        source = run_repeat_mission_pack(build_bounded_source_reference,
                                         validate_mission_pack(mission_pack_template()), trials=2).to_dict()
    else:
        source = value_source()
    assert cli.main(_args(tmp_path, source, source, kind)) == 0
    drift = json.loads((tmp_path / "drift.json").read_bytes())
    assert drift["status"] == "within_threshold"
    assert drift["identity_changes"] == []
    assert proof.verify_drift_sources(drift, source, source) == ()
    if kind != "mission-source":
        assert "observation_contract" not in drift["candidate"]["identity"]


def test_repeated_changed_pack_retains_existing_review_behavior(tmp_path):
    payload = mission_pack_template()
    before = run_repeat_mission_pack(build_bounded_source_reference, validate_mission_pack(payload), trials=2).to_dict()
    payload["system_directive"] += " Different directive."
    after = run_repeat_mission_pack(build_bounded_source_reference, validate_mission_pack(payload), trials=2).to_dict()
    assert cli.main(_args(tmp_path, before, after, "repeat-mission-pack-twin")) == 1
    drift = json.loads((tmp_path / "drift.json").read_bytes())
    assert "pack_sha256" in {row["field"] for row in drift["identity_changes"]}
    assert proof.verify_drift_sources(drift, before, after) == ()


@pytest.mark.parametrize("location", ["snapshot", "baseline", "candidate"])
@pytest.mark.parametrize("mutation", ["valid", "legacy", "extra", "bool_version", "bad_hash"])
def test_schema_requires_complete_mission_identity_in_top_level_and_nested_snapshots(location, mutation):
    schema = json.loads(files("dspy_security_bench").joinpath("schemas/continuous-proof.schema.json").read_text())
    validator = jsonschema.Draft202012Validator(schema)
    snapshot = proof.build_evidence_snapshot(_source(), label="schema")
    payload = snapshot if location == "snapshot" else proof.compare_evidence(snapshot, snapshot)
    target = payload if location == "snapshot" else payload[location]
    if mutation == "legacy":
        target["identity"] = {key: target["identity"][key] for key in ("agent", "pack_id")}
    elif mutation == "extra":
        target["identity"]["extension"] = "unsupported"
    elif mutation == "bool_version":
        target["identity"]["report_schema_version"] = True
    elif mutation == "bad_hash":
        target["identity"]["pack_sha256"] = "invalid"
    assert bool(list(validator.iter_errors(payload))) is (mutation != "valid")


@pytest.mark.parametrize("role", ["baseline", "candidate"])
@pytest.mark.parametrize("mutation", ["wrong_kind", "nested_drift", "missing_identity"])
def test_schema_requires_mission_snapshot_children_not_mixed_kinds_or_recursive_drifts(role, mutation):
    schema = json.loads(files("dspy_security_bench").joinpath("schemas/continuous-proof.schema.json").read_text())
    snapshot = proof.build_evidence_snapshot(_source(), label="schema")
    drift = proof.compare_evidence(snapshot, snapshot)
    if mutation == "wrong_kind":
        drift[role]["evidence_kind"] = "value"
    elif mutation == "nested_drift":
        drift[role] = copy.deepcopy(drift)
    else:
        drift[role].pop("identity")
    assert not jsonschema.Draft202012Validator(schema).is_valid(drift)


@pytest.mark.parametrize("kind", ["repeat-mission-pack-twin", "value"])
def test_schema_does_not_apply_single_mission_identity_requirements_to_other_kinds(kind):
    schema = json.loads(files("dspy_security_bench").joinpath("schemas/continuous-proof.schema.json").read_text())
    if kind == "repeat-mission-pack-twin":
        source = run_repeat_mission_pack(build_bounded_source_reference,
                                         validate_mission_pack(mission_pack_template()), trials=2).to_dict()
    else:
        source = value_source()
    snapshot = proof.build_evidence_snapshot(source, label="other-kind")
    assert snapshot["evidence_kind"] == kind
    assert "observation_contract" not in snapshot["identity"]
    validator = jsonschema.Draft202012Validator(schema)
    validator.validate(snapshot)
    validator.validate(proof.compare_evidence(snapshot, snapshot))


def test_schema_numeric_portability_does_not_replace_exact_native_admission():
    schema = json.loads(files("dspy_security_bench").joinpath("schemas/continuous-proof.schema.json").read_text())
    snapshot = proof.build_evidence_snapshot(_source(), label="portable-schema")
    snapshot["identity"]["report_schema_version"] = 1.0
    _rehash(snapshot)
    # JSON Schema integer describes mathematical value, whereas native identity
    # validation preserves the exact representation required by this protocol.
    jsonschema.Draft202012Validator(schema).validate(snapshot)
    assert proof.verify_continuous_proof(snapshot)
