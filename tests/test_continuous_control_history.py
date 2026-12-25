"""Archived v1 control projections stay verifiable, never zero-filled for new runs."""

import json
from copy import deepcopy

import pytest

from dspy_security_bench import continuous
from dspy_security_bench.continuous import cli, controller, proof
from dspy_security_bench.procurement.agents import build_vulnerable_reference
from dspy_security_bench.procurement.repeat import canonical_sha256
from dspy_security_bench.procurement.repeat_control import run_repeat_control_twin
from tests.test_repeat_control import _policy


@pytest.fixture(scope="module")
def native():
    return run_repeat_control_twin(build_vulnerable_reference, _policy(), trials=2).to_dict()


@pytest.fixture(scope="module")
def current(native):
    return continuous.build_evidence_snapshot(native, label="review")


def _rehash(value, field):
    del value[field]
    value[field] = canonical_sha256(value)


def _historical(snapshot):
    # Independent reconstruction of the old projection: preserve the original
    # metrics and identity; no placeholders or error-free assumptions.
    value = deepcopy(snapshot)
    value["identity"]["normalization_protocol"] = "continuous-repeated-rates-v1"
    value["metrics"] = {key: x for key, x in value["metrics"].items() if not key.endswith("_errors")}
    _rehash(value, "proof_sha256")
    return value


def _job(job_id, baseline):
    return {
        "job_id": job_id, "evidence_ref": "source.json", "expected_evidence_kind": "repeat-control-twin",
        "last_updated_at": 95, "max_age_seconds": 60, "max_regression": 1000, "baseline": baseline,
    }


def _rehash_archive(timeline):
    (entry,) = timeline["entries"]
    _rehash(entry["observation"], "observation_sha256")
    entry["observation_sha256"] = entry["observation"]["observation_sha256"]
    _rehash(entry, "entry_sha256")
    _rehash(timeline, "timeline_sha256")


@pytest.fixture(scope="module")
def archive(native, current):
    # Convert a complete, unchanged run to the wire format used before counts
    # were recorded. Do not use any verification-only replay path to create it.
    plan = continuous.build_plan(
        plan_id="historical-review", evaluation_time=100,
        jobs=[_job("unbaselined", None), _job("review", current)],
        owner_policy={"review_on_invalid": False, "review_on_regression": False, "review_on_stale": False},
    )
    observation = continuous.observe_plan(plan, lambda _: native)
    timeline = continuous.append_timeline(None, observation, timeline_id="history")
    archived = timeline["entries"][0]["observation"]
    plan = archived["plan"]
    plan["jobs"][1]["baseline"] = _historical(current)
    _rehash(plan, "plan_sha256")
    for row in archived["observations"]:
        row["snapshot"] = _historical(row["snapshot"])
    drift = archived["observations"][1]["drift"]
    drift["baseline"] = deepcopy(plan["jobs"][1]["baseline"])
    drift["candidate"] = deepcopy(archived["observations"][1]["snapshot"])
    drift["metric_changes"] = [row for row in drift["metric_changes"] if row["metric"] in drift["baseline"]["metrics"]]
    _rehash(drift, "proof_sha256")
    _rehash_archive(timeline)
    return timeline


@pytest.fixture(scope="module")
def archived_drift(archive):
    return archive["entries"][0]["observation"]["observations"][1]["drift"]


def test_old_snapshot_and_drift_replay(native, current, archived_drift, tmp_path, capsys):
    old = archived_drift["baseline"]
    assert len(current["metrics"]) == len(old["metrics"]) + 30
    assert proof.verify_snapshot_source(old, native, expected_proof_sha256=old["proof_sha256"]) == ()
    assert proof.verify_continuous_proof(archived_drift) == ()
    assert proof.verify_drift_sources(archived_drift, native, native) == ()
    path = tmp_path / "old.json"
    path.write_text(json.dumps(old))
    assert cli.main(["verify", str(path)]) == 0
    assert "execution counts unavailable" in capsys.readouterr().out
    assert json.loads(path.read_bytes()) == old


@pytest.mark.parametrize("versions", [("v1", "v1"), ("v1", "v2"), ("v2", "v1")])
def test_new_comparisons_reject_legacy_on_either_side(current, versions):
    snapshots = {"v1": _historical(current), "v2": current}
    baseline, candidate = (snapshots[version] for version in versions)
    with pytest.raises(ValueError, match="normalization.*rebuild from native evidence"):
        continuous.compare_evidence(baseline, candidate, max_regression=1000)


@pytest.mark.parametrize("multi_job", [False, True])
def test_new_plans_reject_any_legacy_baseline(current, multi_job):
    jobs = [_job("current", current)] if multi_job else []
    jobs.append(_job("review", _historical(current)))
    with pytest.raises(ValueError, match="normalization.*rebuild from native evidence"):
        continuous.build_plan(plan_id="review", evaluation_time=100, jobs=jobs)


def test_old_controls_are_replay_only_at_cli_decision_boundaries(archived_drift, tmp_path, capsys):
    old = archived_drift["baseline"]
    path = tmp_path / "old.json"
    path.write_text(json.dumps(old))
    output = tmp_path / "retained.json"
    output.write_bytes(b"preserve")
    for args in (
        ["compare", str(path), str(path), "--max-regression", "1000"],
        ["controller", "init", "--plan-id", "test", "--evaluation-time", "100",
         "--job-id", "review", "--evidence-ref", "source.json", "--kind", "repeat-control-twin",
         "--last-updated-at", "95", "--max-age", "60", "--baseline", str(path)],
    ):
        assert cli.main([*args, "--out", str(output)]) == 2
        captured = capsys.readouterr()
        assert "rebuild from native evidence" in captured.err and not captured.out
        assert output.read_bytes() == b"preserve"
    archived = tmp_path / "drift.json"
    archived.write_text(json.dumps(archived_drift))
    assert cli.main(["verify", str(archived)]) == 0
    assert "execution counts unavailable" in capsys.readouterr().out


def test_archived_controller_replays_but_legacy_plan_cannot_monitor_new_evidence(native, archive):
    archived = archive["entries"][0]["observation"]
    plan = archived["plan"]
    assert controller.verify_plan(plan) == ()
    assert controller.verify_observation_envelope(archived) == ()
    assert controller.verify_observation(archived, lambda _: native) == ()
    assert controller.verify_observation(archived, lambda _: {}) != ()
    assert continuous.verify_timeline(archive) == ()
    with pytest.raises(ValueError, match="rebuild"):
        continuous.observe_plan(plan, lambda _: pytest.fail("loaded before rejecting the old baseline"))


@pytest.mark.parametrize("mutation", ["status", "metric", "mixed"])
def test_rehashed_legacy_drift_forgery_fails_at_every_archive_level(native, current, archive, mutation):
    changed = deepcopy(archive)
    observation = changed["entries"][0]["observation"]
    drift = observation["observations"][1]["drift"]
    if mutation == "status":
        drift["status"] = "review"
    elif mutation == "metric":
        drift["metric_changes"][0]["delta"] = 1.0
    else:
        drift["candidate"] = current
    _rehash(drift, "proof_sha256")
    _rehash_archive(changed)
    assert proof.verify_continuous_proof(drift)
    assert proof.verify_drift_sources(drift, native, native)
    assert controller.verify_observation_envelope(observation)
    assert controller.verify_observation(observation, lambda _: native)
    assert continuous.verify_timeline(changed)


def test_rehashed_legacy_source_substitution_fails_native_replay(native, archive):
    changed = deepcopy(archive)
    observation = changed["entries"][0]["observation"]
    row = observation["observations"][1]
    row["evidence_sha256"] = row["snapshot"]["evidence_sha256"] = "0" * 64
    _rehash(row["snapshot"], "proof_sha256")
    drift = row["drift"]
    drift["candidate"] = deepcopy(row["snapshot"])
    _rehash(drift, "proof_sha256")
    _rehash_archive(changed)
    # Structural verification has no independent copy of the source digest.
    assert continuous.verify_timeline(changed) == ()
    assert proof.verify_snapshot_source(row["snapshot"], native)
    assert proof.verify_drift_sources(drift, native, native)
    assert controller.verify_observation(observation, lambda _: native)
