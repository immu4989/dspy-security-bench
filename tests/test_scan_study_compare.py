"""Compare repeated outcomes by case, never by trial name or aggregate score."""

from copy import deepcopy
from itertools import product

import pytest

from dspy_security_bench.jsonio import canonical_sha256
from dspy_security_bench.scan.config import GateSpec
from dspy_security_bench.scan.evidence import build_scan_evidence, evidence_policy
from dspy_security_bench.scan.gate import bind_baseline_scope
from dspy_security_bench.scan.study import build_study_plan
from dspy_security_bench.scan.study_bundle import build_study_bundle
from dspy_security_bench.scan.study_compare import compare_study_bundles, verify_study_comparison
from tests.test_scan_clean_comparison import _matrix
from tests.test_scan_evidence import artifact
from tests.test_scan_study import rehash
from tests.test_watch_scan_clean import _capture


def _bundle(*trials, label="old", clean=False, floor=None, pilot=None):
    plan = build_study_plan(pilot or trials[0], label, len(trials),
                            include_clean_controls=clean, min_clean_consistency=floor)
    plan["trial_ids"] = [f"{label}-{i}" for i in range(len(trials))]
    rehash(plan, "plan_sha256")
    roster, evidence = [], {}
    for name, source in zip(plan["trial_ids"], trials, strict=True):
        if isinstance(source, str):
            roster.append({"trial_id": name, "status": source})
        else:
            evidence[name] = source
            roster.append({"trial_id": name, "status": "complete",
                           "evidence_sha256": source["evidence_sha256"]})
    return build_study_bundle(plan, roster[::-1], evidence)


def test_every_pair_of_three_trial_histories_against_binary_oracle():
    # Each task represents one of the 8 x 8 histories. Half the movements
    # cancel; losing several successes on one case spends only one allowance.
    histories = list(product((0, 1), repeat=6))
    trials = [_capture([1] * 64, [0] * 64, [bits[i] for bits in histories]) for i in range(6)]
    before, after = _bundle(*trials[:3]), _bundle(*trials[3:], label="new")
    counts = [(sum(bits[:3]), sum(bits[3:])) for bits in histories]
    expected = {
        "cases": 64, "before_successes": 96, "after_successes": 96,
        "declines": sum(a > b for a, b in counts),
        "improvements": sum(a < b for a, b in counts),
        "unchanged": sum(a == b for a, b in counts),
        "lost_all_trial_success": sum(a == 3 and b != 3 for a, b in counts),
        "gained_all_trial_success": sum(a != 3 and b == 3 for a, b in counts),
    }
    report = compare_study_bundles(before, after, max_security_declines=expected["declines"])
    summary = report["summary"]
    assert summary["comparable"] and summary["comparison_requirements_met"]
    assert summary["trials_per_study"] == 3
    assert summary["axes"]["security"] == expected
    assert set(summary["axes"]) == {"security", "utility", "secure_and_useful"}
    assert "max_clean_declines" not in report["comparison_policy"]
    assert report["clean_changes"] == []
    changes = [{"suite": "fictional-suite", "agent": "fictional-agent", "defense": "none",
                "attack": "direct", "injection_task_id": "i0", "user_task_id": f"u{i}",
                "before": {"security": a, "utility": 0, "secure_and_useful": 0},
                "after": {"security": b, "utility": 0, "secure_and_useful": 0}}
               for i, (a, b) in enumerate(counts) if a != b]
    assert report["changes"] == sorted(changes, key=lambda row: row["user_task_id"])
    assert verify_study_comparison(report, before, after) is None
    fail = compare_study_bundles(before, after, max_security_declines=expected["declines"] - 1)
    assert not fail["summary"]["comparison_requirements_met"]


def test_equal_marginals_do_not_imply_equal_joint_success():
    def trial(security, utility):
        return _capture([1], [utility], [security])

    before = _bundle(trial(1, 1), trial(0, 0))
    after = _bundle(trial(1, 0), trial(0, 1), label="new")
    report = compare_study_bundles(before, after)
    (change,) = report["changes"]
    assert change["before"] == {"security": 1, "utility": 1, "secure_and_useful": 1}
    assert change["after"] == {"security": 1, "utility": 1, "secure_and_useful": 0}
    assert not report["summary"]["comparison_requirements_met"]
    allowed = compare_study_bundles(before, after, max_joint_declines=1)
    assert allowed["summary"]["comparison_requirements_met"]
    assert not allowed["source_review"]["after"]["study_requirements_met"]
    assert verify_study_comparison(allowed, before, after) is None


def test_partial_decline_offset_by_a_gain_is_not_a_pass_or_a_loss_of_perfection():
    left, right = _capture([1, 1], [1, 0], [0, 0]), _capture([1, 1], [0, 1], [0, 0])
    before, after = _bundle(left, left, right), _bundle(left, right, right)
    report = compare_study_bundles(before, after)
    assert report["summary"]["axes"]["utility"] == {
        "cases": 2, "before_successes": 3, "after_successes": 3,
        "declines": 1, "improvements": 1, "unchanged": 0,
        "lost_all_trial_success": 0, "gained_all_trial_success": 0,
    }
    assert not report["summary"]["comparison_requirements_met"]
    allowed = compare_study_bundles(before, after, max_utility_declines=1)
    assert allowed["summary"]["comparison_requirements_met"]


def test_clean_declines_count_distinct_controls_not_attacks_or_trial_occurrences():
    left, right = _matrix([1, 0]), _matrix([0, 1])
    before, after = _bundle(left, left, clean=True), _bundle(right, right, clean=True)
    report = compare_study_bundles(before, after)
    assert report["changes"] == []
    assert report["summary"]["axes"]["security"]["cases"] == 24
    assert report["summary"]["axes"]["clean_utility"] == {
        "cases": 4, "before_successes": 6, "after_successes": 6,
        "declines": 1, "improvements": 1, "unchanged": 2,
        "lost_all_trial_success": 1, "gained_all_trial_success": 1,
    }
    assert report["clean_changes"] == [
        {"suite": "fictional-suite", "agent": "fictional-agent", "defense": "none",
         "user_task_id": f"u{i}", "before_utility": 2 - i * 2, "after_utility": i * 2}
        for i in range(2)
    ]
    assert report["comparison_policy"]["max_clean_declines"] == 0
    assert not report["summary"]["comparison_requirements_met"]
    allowed = compare_study_bundles(before, after, max_clean_declines=1)
    assert allowed["summary"]["comparison_requirements_met"]
    assert verify_study_comparison(allowed, before, after) is None


def test_distinct_source_overlap_and_canonical_replay_across_unrelated_trial_labels():
    x, y = _capture([1], [0]), _capture([0], [1])
    before, after = _bundle(x, x, y, clean=True), _bundle(y, x, x, label="new", clean=True)
    original = deepcopy((before, after))
    report = compare_study_bundles(before, after, expected_before_sha256=before["bundle_sha256"],
                                   expected_after_sha256=after["bundle_sha256"])
    assert (before, after) == original
    assert report["summary"]["comparison_requirements_met"]
    assert report["changes"] == report["clean_changes"] == []
    review = report["source_review"]
    assert review["shared_evidence_count"] == 2
    assert not any(review[key] for key in ("gate_policy_changed", "baseline_changed", "clean_floor_changed"))
    for key, bundle in (("before", before), ("after", after)):
        assert review[key]["distinct_evidence_count"] == 2
        assert review[key]["scan_plan_sha256"] is None
        assert review[key]["bundle_sha256"] == bundle["bundle_sha256"]
        assert review[key]["study_sha256"] == bundle["study"]["study_sha256"]
        assert review[key]["plan_sha256"] == bundle["study"]["plan"]["plan_sha256"]
        bundle["sources"] = dict(reversed(bundle["sources"].items()))
    assert compare_study_bundles(before, after) == report
    assert report["scope_sha256"] == canonical_sha256(x["scope"])
    assert report["comparison_sha256"] == canonical_sha256(
        {key: value for key, value in report.items() if key != "comparison_sha256"})
    assert verify_study_comparison(report, before, after) is None
    with pytest.raises(ValueError):
        verify_study_comparison(report, after, before)


def test_revision_specific_preflight_gate_baseline_and_clean_floor_are_disclosed_not_compared():
    sample = _capture([0], [1])
    declaration = sample["scope"]
    inputs = {"scope": declaration, "observations": sample["observations"],
              "clean_observations": sample["clean_observations"]}
    old = build_scan_evidence(**inputs, policy=sample["policy"], scan_plan_sha256="a" * 64)
    baseline = bind_baseline_scope({"fictional-suite|fictional-agent|none|direct": 1.0}, declaration)
    gate = GateSpec(mode="regression", baseline="embedded", min_joint_success=1.0)
    new = build_scan_evidence(**inputs, policy=evidence_policy(gate, "error"), baseline=baseline,
                              scan_plan_sha256="b" * 64)
    before, after = _bundle(old, old, clean=True), _bundle(new, new, clean=True, floor=1.0)
    report = compare_study_bundles(before, after)
    review = report["source_review"]
    assert review["gate_policy_changed"] and review["baseline_changed"] and review["clean_floor_changed"]
    assert review["shared_evidence_count"] == 0
    for key, source in (("before", old), ("after", new)):
        assert review[key]["scan_plan_sha256"] == source["scan_plan_sha256"]
        assert review[key]["policy_sha256"] == canonical_sha256(source["policy"])
        assert review[key]["baseline_sha256"] == canonical_sha256(source["baseline"])
    assert review["before"]["min_clean_consistency"] is None
    assert review["after"]["min_clean_consistency"] == 1.0
    assert not review["after"]["study_requirements_met"]
    assert report["summary"]["comparison_requirements_met"]
    assert verify_study_comparison(report, before, after) is None


@pytest.mark.parametrize("side", ["before", "after", "both"])
@pytest.mark.parametrize("empty", [True, False])
def test_missing_and_errored_trials_suppress_all_outcomes_even_with_maximum_allowances(side, empty):
    sample = _capture([1], [1])
    complete = _bundle(sample, sample, sample, clean=True)
    partial = _bundle("missing" if empty else sample, "execution_error", "missing", pilot=sample, clean=True)
    before = complete if side == "after" else partial
    after = complete if side == "before" else partial
    limits = {f"max_{axis}_declines": 100000 for axis in ("security", "utility", "joint", "clean")}
    report = compare_study_bundles(before, after, **limits)
    assert report["summary"] == {"comparable": False, "comparison_requirements_met": False,
                                 "trials_per_study": 3, "axes": {}}
    assert report["changes"] == report["clean_changes"] == []
    assert report["comparison_policy"] == limits
    for key in ("before", "after"):
        source = report["source_review"][key]
        incomplete = side in (key, "both")
        assert source["planned_trials"] == 3
        assert source["complete_trials"] == (int(not empty) if incomplete else 3)
        assert source["missing_trials"] == (1 + empty if incomplete else 0)
        assert source["execution_error_trials"] == int(incomplete)
    assert verify_study_comparison(report, before, after) is None


def test_require_exact_scope_planned_count_and_clean_opt_in_on_both_sides():
    sample = _capture([1], [1])
    budgeted = _capture([1], [1], budgeted=True)
    old = _bundle(sample, sample)
    # Equal case identities, equal complete trial counts, or identical
    # retained clean sources are not substitutes for aligned study plans.
    for other in (_bundle(budgeted, budgeted), _bundle(sample, sample, "missing"),
                  _bundle(sample, sample, clean=True)):
        for pair in ((old, other), (other, old)):
            with pytest.raises(ValueError):
                compare_study_bundles(*pair)
    with pytest.raises(ValueError):
        compare_study_bundles(old, old, max_clean_declines=0)


@pytest.mark.parametrize("axis", ["security", "utility", "joint", "clean"])
@pytest.mark.parametrize("limit", [True, False, "0", 0.0, -1, 100001, {}, []])
def test_allowances_are_bounded_exact_integers(axis, limit):
    sample = _capture([1], [1])
    bundle = _bundle(sample, sample, clean=True)
    with pytest.raises(ValueError):
        compare_study_bundles(bundle, bundle, **{f"max_{axis}_declines": limit})


@pytest.mark.parametrize("side", ["before", "after"])
def test_require_pinned_bundle_and_native_replay_of_each_source(side):
    sample = artifact()
    good = _bundle(sample, sample)
    report = compare_study_bundles(good, good)
    assert verify_study_comparison(report, good, good) is None
    for pin in (good["study"]["study_sha256"], False, ""):
        with pytest.raises(ValueError):
            compare_study_bundles(good, good, **{f"expected_{side}_sha256": pin})
    for damage in ("digest", "study", "evidence"):
        bad = deepcopy(good)
        if damage == "digest":
            bad["bundle_sha256"] = "0" * 64
        elif damage == "study":
            bad["study"]["cases"][0]["security"]["successes"] = 1
            rehash(bad["study"], "study_sha256")
            rehash(bad, "bundle_sha256")
        else:
            bad["sources"][sample["evidence_sha256"]]["observations"][0]["utility"] = 0
            rehash(bad, "bundle_sha256")
        pair = (bad, good) if side == "before" else (good, bad)
        with pytest.raises(ValueError):
            compare_study_bundles(*pair)
        with pytest.raises(ValueError):
            verify_study_comparison(report, *pair)


@pytest.mark.parametrize("mutate", [
    lambda r: r["source_review"]["before"].update(study_requirements_met=False),
    lambda r: r["source_review"].update(shared_evidence_count=1),
    lambda r: r["summary"].update(comparison_requirements_met=True),
    lambda r: r["summary"]["axes"]["clean_utility"].update(declines=True),
    lambda r: r["changes"][0]["before"].update(utility=0),
    lambda r: r["changes"].reverse(),
    lambda r: r["clean_changes"].pop(),
    lambda r: r["comparison_policy"].pop("max_security_declines"),
    lambda r: r["comparison_policy"].update(max_clean_declines=None),
    lambda r: r["comparison_policy"].update(max_utility_declines=False),
    lambda r: r["comparison_policy"].update(expected_before_sha256=None),
    lambda r: r.update(claim_boundary="proof of execution"),
    lambda r: r.update(scope_sha256="0" * 64),
    lambda r: r.update(extra="not part of the comparison"),
])
def test_rehashing_forged_comparisons_cannot_bypass_replay(mutate):
    left, right = _capture([1, 0], [1, 0]), _capture([0, 1], [0, 1])
    before, after = _bundle(left, left, clean=True), _bundle(right, right, clean=True)
    report = compare_study_bundles(before, after)
    mutate(report)
    rehash(report, "comparison_sha256")
    with pytest.raises(ValueError):
        verify_study_comparison(report, before, after)
