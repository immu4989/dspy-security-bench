"""Archived v1 control projections stay verifiable, never zero-filled for new runs."""

import json

import pytest

from dspy_security_bench.continuous import cli, controller, proof
from dspy_security_bench.procurement.agents import build_vulnerable_reference
from dspy_security_bench.procurement.repeat import canonical_sha256
from dspy_security_bench.procurement.repeat_control import run_repeat_control_twin
from tests.test_repeat_control import _policy


@pytest.fixture(scope="module")
def native():
    return run_repeat_control_twin(build_vulnerable_reference, _policy(), trials=2).to_dict()


def historical(native, label="review"):
    # Independent reconstruction of the old projection: preserve the original
    # metrics and identity; no placeholders or error-free assumptions.
    value = proof.build_evidence_snapshot(native, label=label)
    value["identity"]["normalization_protocol"] = "continuous-repeated-rates-v1"
    value["metrics"] = {key: x for key, x in value["metrics"].items() if not key.endswith("_errors")}
    del value["proof_sha256"]
    value["proof_sha256"] = canonical_sha256(value)
    return value


def test_old_snapshot_and_drift_replay_without_mixing_versions(native, tmp_path, capsys):
    old = historical(native)
    new = proof.build_evidence_snapshot(native, label="review")
    assert len(new["metrics"]) == len(old["metrics"]) + 30
    assert proof.verify_snapshot_source(old, native, expected_proof_sha256=old["proof_sha256"]) == ()
    assert proof.verify_drift_sources(proof.compare_evidence(old, old), native, native) == ()
    for sides in ((old, new), (new, old)):
        with pytest.raises(ValueError, match="normalization"):
            proof.compare_evidence(*sides, max_regression=1000)
    path = tmp_path / "old.json"
    path.write_text(json.dumps(old))
    assert cli.main(["verify", str(path)]) == 0
    assert "execution counts unavailable" in capsys.readouterr().out
    assert json.loads(path.read_bytes()) == old


def test_old_controls_are_replay_only_at_cli_decision_boundaries(native, tmp_path, capsys):
    old = historical(native)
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
    archived.write_text(json.dumps(proof.compare_evidence(old, old)))
    assert cli.main(["verify", str(archived)]) == 0
    assert "execution counts unavailable" in capsys.readouterr().out


def test_archived_controller_replays_but_legacy_plan_cannot_monitor_new_evidence(native, monkeypatch):
    old = historical(native)
    plan = controller.build_plan(
        plan_id="historical-review", evaluation_time=100, jobs=[{
            "job_id": "review", "evidence_ref": "source.json", "expected_evidence_kind": "repeat-control-twin",
            "last_updated_at": 95, "max_age_seconds": 60, "max_regression": 0, "baseline": old,
        }], owner_policy={"review_on_invalid": False, "review_on_regression": False, "review_on_stale": False},
    )
    # Reconstruct an archived observation using only v1 snapshot values.
    with monkeypatch.context() as patch:
        patch.setattr(controller, "_build_snapshot", lambda *args, **kwargs: old)
        archived = controller._observe_plan(plan, lambda _: native, replay=[{"snapshot": old}])
    assert controller.verify_observation(archived, lambda _: native) == ()
    assert controller.verify_observation(archived, lambda _: {}) != ()
    with pytest.raises(ValueError, match="rebuild"):
        controller.observe_plan(plan, lambda _: pytest.fail("loaded before rejecting the old baseline"))
