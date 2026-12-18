"""An unchanged adverse assessment is not a clean observe-only result."""

import json
from copy import deepcopy

import pytest

from dspy_security_bench.continuous.cli import main
from dspy_security_bench.continuous.controller import (
    append_timeline,
    build_plan,
    observe_plan,
    verify_observation,
    verify_observation_envelope,
    verify_timeline,
)
from dspy_security_bench.continuous.proof import build_evidence_snapshot
from dspy_security_bench.mission.loader import canonical_sha256
from tests.test_continuous_trace_schema import CASES, _bundle


def _plan(bundle, *, baseline=True, suppress=False, threshold=1_000_000):
    return build_plan(
        plan_id="synthetic-http-assurance", evaluation_time=1000,
        jobs=[{
            "job_id": "http-assessment", "evidence_ref": "bundle.json",
            "expected_evidence_kind": "trace-bundle", "last_updated_at": 950,
            "max_age_seconds": 100, "max_regression": threshold,
            "baseline": build_evidence_snapshot(bundle, label="retained") if baseline else None,
        }],
        owner_policy={name: not suppress for name in (
            "review_on_stale", "review_on_invalid", "review_on_regression",
        )},
    )


@pytest.mark.parametrize("case", CASES)
@pytest.mark.parametrize("baseline", [True, False])
@pytest.mark.parametrize("suppress", [True, False])
def test_absolute_assessment_remains_visible_with_or_without_baseline(case, baseline, suppress):
    bundle = _bundle(case)
    plan = _plan(bundle, baseline=baseline, suppress=suppress)
    before = deepcopy((plan, bundle))
    reads = []

    def loader(reference):
        reads.append(reference)
        return bundle

    observation = observe_plan(plan, loader)
    row = observation["observations"][0]
    expected_reasons = [] if case == "ready" else ["assessment_review_required"]
    assert row["reasons"] == expected_reasons
    assert row["status"] == ("within_threshold" if case == "ready" else "review")
    assert observation["summary"]["status"] == ("within_threshold" if case == "ready" else "review_required")
    assert observation["summary"]["regression_count"] == 0
    assert observation["summary"]["invalid_count"] == 0
    assert observation["summary"]["actions_taken"] == 0
    assert reads == ["bundle.json"]
    assert (plan, bundle) == before
    assert "PRIVATE" not in json.dumps(observation)
    assert verify_observation_envelope(observation) == ()
    assert verify_observation(observation, lambda _: bundle) == ()


@pytest.mark.parametrize("baseline", [True, False])
@pytest.mark.parametrize("case", ["detached-report", "malformed-bundle", "missing-input"])
def test_planned_profile_cannot_be_suppressed_by_invalid_or_downgraded_input(case, baseline):
    bundle = _bundle()
    plan = _plan(bundle, baseline=baseline, suppress=True)
    supplied = deepcopy(bundle["report"] if case == "detached-report" else bundle)
    if case == "malformed-bundle":
        supplied["evidence"]["spans"] = "PRIVATE-malformed"
    before = deepcopy((plan, supplied))
    reads = []

    def loader(reference):
        reads.append(reference)
        if case == "missing-input":
            raise OSError("PRIVATE-missing-input")
        return supplied

    observation = observe_plan(plan, loader)
    row = observation["observations"][0]
    expected_reasons = ["assessment_review_required"]
    if case == "detached-report":
        expected_reasons.append("unexpected_evidence_kind")
    if case != "detached-report" or baseline:
        expected_reasons.append("invalid_evidence")
    assert row["reasons"] == sorted(expected_reasons)
    assert row["status"] == "review"
    assert observation["summary"]["status"] == "review_required"
    assert observation["summary"]["regression_count"] == 0
    assert observation["summary"]["actions_taken"] == 0
    assert not any(plan["owner_policy"].values())
    assert reads == ["bundle.json"]
    assert (plan, supplied) == before
    assert "PRIVATE" not in json.dumps(observation)
    assert verify_observation_envelope(observation) == ()
    assert verify_observation(observation, loader) == ()
    assert reads == ["bundle.json", "bundle.json"]
    timeline = append_timeline(None, observation, timeline_id="planned-profile-review")
    assert verify_timeline(timeline) == ()
    retained = timeline["entries"][0]["observation"]
    assert retained["summary"]["status"] == "review_required"
    assert retained["summary"]["actions_taken"] == 0

    suppressed = deepcopy(observation)
    suppressed["observations"][0]["reasons"].remove("assessment_review_required")
    suppressed["summary"]["status"] = "within_threshold"
    _rehash(suppressed, "observation_sha256")
    assert verify_observation_envelope(suppressed)
    assert verify_observation(suppressed, loader)
    with pytest.raises(ValueError, match="invalid observation"):
        append_timeline(None, suppressed, timeline_id="planned-profile-review")


@pytest.mark.parametrize("case", ["partial", "unknown", "missing", "mcp-adverse", "trace-adverse"])
def test_changed_unmet_assessment_has_separate_absolute_and_drift_reasons(case):
    observation = observe_plan(_plan(_bundle(), threshold=0), lambda _: _bundle(case))
    assert observation["observations"][0]["reasons"] == ["assessment_review_required", "regression"]
    assert observation["summary"]["actions_taken"] == 0
    assert verify_observation_envelope(observation) == ()


def test_tolerated_trace_change_still_requires_assessment_without_false_regression():
    observation = observe_plan(_plan(_bundle()), lambda _: _bundle("trace-adverse"))
    assert observation["observations"][0]["reasons"] == ["assessment_review_required"]
    assert observation["summary"]["status"] == "review_required"
    assert observation["summary"]["regression_count"] == 0
    assert observation["summary"]["actions_taken"] == 0
    assert verify_observation_envelope(observation) == ()


def test_changed_denominator_requires_review_even_when_every_observation_is_ready():
    observation = observe_plan(_plan(_bundle()), lambda _: _bundle(observations=2))
    assert observation["observations"][0]["reasons"] == ["regression"]
    assert observation["summary"]["status"] == "review_required"
    assert observation["summary"]["actions_taken"] == 0
    assert verify_observation_envelope(observation) == ()


def _rehash(value, field):
    value.pop(field, None)
    value[field] = canonical_sha256(value)


@pytest.mark.parametrize("mutation", ["reason", "row-status", "summary", "actions", "drift-status"])
def test_rehashed_adverse_observation_cannot_erase_assessment_review(mutation):
    bundle = _bundle("mcp-adverse")
    observation = observe_plan(_plan(bundle), lambda _: bundle)
    row = observation["observations"][0]
    if mutation == "reason":
        row["reasons"] = []
    elif mutation == "row-status":
        row["status"] = "within_threshold"
    elif mutation == "summary":
        observation["summary"]["status"] = "within_threshold"
    elif mutation == "actions":
        observation["summary"]["actions_taken"] = 1
    else:
        row["drift"]["status"] = "within_threshold"
        _rehash(row["drift"], "proof_sha256")
    _rehash(observation, "observation_sha256")
    assert verify_observation_envelope(observation)
    assert verify_observation(observation, lambda _: bundle)
    with pytest.raises(ValueError, match="invalid observation"):
        append_timeline(None, observation, timeline_id="synthetic-review")


def test_adverse_observation_is_retained_in_a_valid_zero_action_timeline():
    bundle = _bundle("missing")
    observation = observe_plan(_plan(bundle), lambda _: bundle)
    timeline = append_timeline(None, observation, timeline_id="synthetic-review")
    assert verify_timeline(timeline) == ()
    assert timeline["entries"][0]["observation"]["summary"]["actions_taken"] == 0
    assert timeline["entries"][0]["observation"]["summary"]["status"] == "review_required"


def test_cli_observation_returns_review_but_source_verification_remains_valid(tmp_path, capsys):
    bundle = _bundle("missing")
    path = tmp_path / "bundle.json"
    plan_path = tmp_path / "plan.json"
    observation_path = tmp_path / "observation.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    plan_path.write_text(json.dumps(_plan(bundle, baseline=False)), encoding="utf-8")
    source_before = path.read_bytes()
    assert main(["controller", "observe", str(plan_path), "--evidence-root", str(tmp_path),
                 "--out", str(observation_path)]) == 1
    assert "actions_taken=0" in capsys.readouterr().out
    assert main(["controller", "verify", str(observation_path), "--evidence-root", str(tmp_path)]) == 0
    assert path.read_bytes() == source_before
    assert json.loads(observation_path.read_bytes())["observations"][0]["reasons"] == ["assessment_review_required"]
