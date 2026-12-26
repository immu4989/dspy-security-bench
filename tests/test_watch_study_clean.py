"""Clean reliability is a distinct, source-replayed projection of opt-in studies."""

import pytest

from dspy_security_bench.continuous.proof import (
    build_evidence_snapshot,
    compare_evidence,
    verify_continuous_proof,
    verify_drift_sources,
    verify_snapshot_source,
)
from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.scan.study import build_study_plan
from dspy_security_bench.scan.study_bundle import build_study_bundle
from tests.test_watch_scan_clean import _capture

FIRST, SECOND = (1, 0, 0), (0, 1, 0)
UTILITY = "summary.study_clean_utility_rate"
CONSISTENCY = "summary.study_clean_consistency_rate"
VARIED = "summary.study_clean_varied_task_fraction"


def _bundle(*outcomes, clean=True, floor=None):
    pilot = _capture(FIRST, FIRST)
    plan = build_study_plan(pilot, "monitor", len(outcomes), include_clean_controls=clean,
                            min_clean_consistency=floor)
    trials, sources = [], {}
    for i, (name, result) in enumerate(zip(plan["trial_ids"], outcomes, strict=True)):
        if isinstance(result, str):
            trials.append({"trial_id": name, "status": result})
            continue
        # Keep attack rows fixed between studies but distinct in adjacent
        # trials, so an outcome swap cannot also change evidence reuse.
        source = _capture(result, (1, 1, i % 2))
        sources[name] = source
        trials.append({"trial_id": name, "status": "complete", "evidence_sha256": source["evidence_sha256"]})
    return build_study_bundle(plan, trials, sources, plan["plan_sha256"])


def _snapshot(bundle):
    return build_evidence_snapshot(bundle, label="study")


def _rehash(snapshot):
    del snapshot["proof_sha256"]
    snapshot["proof_sha256"] = canonical_sha256(snapshot)


def test_flat_completion_hides_a_swap_but_not_consistency_or_variation():
    before, after = _bundle(FIRST, FIRST), _bundle(FIRST, SECOND)
    stable, swapped = _snapshot(before), _snapshot(after)
    assert stable["metrics"][UTILITY] == swapped["metrics"][UTILITY] == 1 / 3
    assert stable["metrics"][CONSISTENCY] == 1 / 3 and swapped["metrics"][CONSISTENCY] == 0
    assert stable["metrics"][VARIED] == 0 and swapped["metrics"][VARIED] == 2 / 3
    drift = compare_evidence(stable, swapped)
    assert drift["status"] == "review" and drift["identity_changes"] == []
    changed = {row["metric"]: row for row in drift["metric_changes"] if row["delta"]}
    assert set(changed) == {CONSISTENCY, VARIED}
    assert changed[CONSISTENCY]["direction"] == "higher_is_better"
    assert changed[CONSISTENCY]["threshold_exceeded"]
    assert verify_drift_sources(drift, before, after, expected_proof_sha256=drift["proof_sha256"],
                                expected_baseline_evidence_sha256=canonical_sha256(before),
                                expected_candidate_evidence_sha256=canonical_sha256(after)) == ()
    assert verify_drift_sources(drift, before, before)
    for left, right in ((stable, swapped), (swapped, stable)):
        report = compare_evidence(left, right, max_regression=1)
        assert report["status"] == "review"
        (change,) = [row for row in report["metric_changes"] if row["threshold_exceeded"]]
        assert change["metric"] == VARIED and change["direction"] == "change_requires_review"


def test_observed_clean_utility_can_decline_before_consistency_is_known():
    before = _snapshot(_bundle(FIRST, "missing"))
    after = _snapshot(_bundle((0, 0, 0), "missing"))
    assert after["metrics"][UTILITY] == 0
    (change,) = [row for row in compare_evidence(before, after)["metric_changes"] if row["delta"]]
    assert change["metric"] == UTILITY and change["direction"] == "higher_is_better"
    assert change["threshold_exceeded"]
    assert compare_evidence(after, before)["status"] == "within_threshold"


@pytest.mark.parametrize("status", ["missing", "execution_error"])
def test_missing_outcomes_do_not_become_zero_or_imply_stability(status):
    empty = _snapshot(_bundle(status, status, status))
    one = _snapshot(_bundle(FIRST, status, status))
    two = _snapshot(_bundle(FIRST, SECOND, status))
    assert {UTILITY, CONSISTENCY, VARIED}.isdisjoint(empty["metrics"])
    assert one["metrics"][UTILITY] == 1 / 3 and {CONSISTENCY, VARIED}.isdisjoint(one["metrics"])
    assert two["metrics"][VARIED] == 2 / 3 and CONSISTENCY not in two["metrics"]
    with pytest.raises(ValueError, match="metric coverage"):
        compare_evidence(two, _snapshot(_bundle(FIRST, SECOND, FIRST)))


def test_same_metrics_still_bind_the_completed_subset_and_consistency_floor():
    for left, right, field in (
        (_bundle(FIRST, "missing", "missing"), _bundle("missing", "missing", FIRST),
         "study_completed_trial_ids_sha256"),
        (_bundle(FIRST, SECOND), _bundle(FIRST, SECOND, floor=0.0), "study_plan_sha256"),
    ):
        baseline, candidate = _snapshot(left), _snapshot(right)
        assert baseline["metrics"] == candidate["metrics"]
        report = compare_evidence(baseline, candidate, max_regression=1)
        assert report["status"] == "review"
        assert [item["field"] for item in report["identity_changes"]] == [field]
        assert verify_snapshot_source(candidate, right, expected_evidence_sha256=canonical_sha256(left))


def test_stripping_both_complete_snapshots_cannot_hide_a_consistency_regression():
    snapshots = _snapshot(_bundle(FIRST, FIRST)), _snapshot(_bundle(FIRST, SECOND))
    assert compare_evidence(*snapshots)["status"] == "review"
    for snapshot in snapshots:
        del snapshot["metrics"][CONSISTENCY], snapshot["metrics"][VARIED]
        _rehash(snapshot)
        assert verify_continuous_proof(snapshot)
    with pytest.raises(ValueError, match="invalid clean study"):
        compare_evidence(*snapshots)


@pytest.mark.parametrize("trials,key,value", [
    (("missing", "execution_error"), UTILITY, 0),
    ((FIRST, "missing"), CONSISTENCY, 0),
    ((FIRST, "missing"), "summary.study_requirements_met", 1),
    ((FIRST, "missing"), "summary.study_execution_error_rate", 0.6),
    ((FIRST, "missing"), "summary.study_reused_trial_fraction", 0.5),
    ((FIRST, SECOND, "missing"), VARIED, None),
    ((FIRST, SECOND), VARIED, None),
    ((FIRST, SECOND), UTILITY, None),
    ((FIRST, SECOND), CONSISTENCY, None),
    ((FIRST, SECOND), CONSISTENCY, 0.5),
    ((FIRST, SECOND), VARIED, 1.1),
    ((FIRST, SECOND), UTILITY, -0.1),
    ((FIRST, FIRST), UTILITY, 0.5),
    ((FIRST, SECOND), "summary.study_secure_and_useful_rate", 1),
    ((FIRST, SECOND), "summary.study_unrecognized", 0),
])
def test_standalone_study_rejects_impossible_metrics(trials, key, value):
    snapshot = _snapshot(_bundle(*trials))
    assert verify_continuous_proof(snapshot) == ()
    if value is None:
        del snapshot["metrics"][key]
    else:
        snapshot["metrics"][key] = value
    _rehash(snapshot)
    assert verify_continuous_proof(snapshot)


def test_partial_fraction_alone_cannot_identify_the_number_of_complete_trials():
    one, two = _bundle(FIRST, "missing"), _bundle(FIRST, SECOND, "missing", "missing")
    for source in (one, two):
        snapshot = _snapshot(source)
        assert snapshot["metrics"]["summary.study_coverage_rate"] == 0.5
        assert verify_snapshot_source(snapshot, source) == ()
        if VARIED in snapshot["metrics"]:
            del snapshot["metrics"][VARIED]
        else:
            snapshot["metrics"][VARIED] = 0
        _rehash(snapshot)
        assert verify_continuous_proof(snapshot) == ()
        assert verify_snapshot_source(snapshot, source)


def test_rehashed_clean_claims_cannot_replace_native_replay():
    bundle = _bundle(FIRST, SECOND)
    snapshot = _snapshot(bundle)
    snapshot["metrics"][UTILITY] = 0.5
    _rehash(snapshot)
    assert verify_continuous_proof(snapshot) == ()
    assert verify_snapshot_source(snapshot, bundle)
    bundle["study"]["summary"]["clean_consistency_rate"] = 1.0
    for obj, field in ((bundle["study"], "study_sha256"), (bundle, "bundle_sha256")):
        del obj[field]
        obj[field] = canonical_sha256(obj)
    with pytest.raises(ValueError, match="does not recompute"):
        _snapshot(bundle)


def test_v1_matched_sources_remain_attacked_only():
    archived = _bundle(FIRST, SECOND, clean=False)
    snapshot = _snapshot(archived)
    assert snapshot["identity"]["study_protocol_version"] == "scan-study-v1"
    assert snapshot["metrics"] == {
        "summary.study_coverage_rate": 1, "summary.study_execution_error_rate": 0,
        "summary.study_requirements_met": 1, "summary.study_reused_trial_fraction": 0,
        "summary.study_security_rate": 1, "summary.study_utility_rate": 5 / 6,
        "summary.study_secure_and_useful_rate": 5 / 6,
    }
    assert verify_snapshot_source(snapshot, archived) == ()
    with pytest.raises(ValueError, match="metric coverage"):
        compare_evidence(snapshot, _snapshot(_bundle(FIRST, SECOND)))
