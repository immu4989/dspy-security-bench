"""Independent fixed-roster checks for task reliability across complete and partial trials."""

import json
from copy import deepcopy
from itertools import product

import pytest

from dspy_security_bench.scan.evidence import build_scan_evidence
from dspy_security_bench.scan.study_reliability import (
    review_study_reliability,
    verify_study_reliability,
)
from dspy_security_bench.scan.study_reliability_html import render_study_reliability_html
from tests.test_scan_clean_comparison import _matrix
from tests.test_scan_study import rehash
from tests.test_scan_study_compare import _bundle
from tests.test_watch_scan_clean import _capture


def test_every_three_trial_joint_history_against_boolean_oracle():
    # Each of the 512 tasks receives one of the possible 9-bit histories.
    histories = list(product((0, 1), repeat=9))
    columns = list(zip(*histories, strict=True))
    captures = [_capture(columns[i], columns[i+1], columns[i+2]) for i in (0, 3, 6)]
    study = _bundle(*captures, clean=True)
    before = deepcopy(study)
    report = review_study_reliability(study, min_successful_trials=2)
    assert study == before
    tasks = report["groups"][0]["tasks"]
    for task, bits in zip(tasks, histories, strict=True):
        successes = sum(all(bits[i:i+3]) for i in (0, 3, 6))
        assert task["successful_trials"] == task["possible_successes"] == successes
        assert task["status"] == ("met" if successes >= 2 else "missed")
        for j, code in enumerate(task["outcomes"]):
            expected = "".join(k for k, bit in zip("CUS", bits[j*3:j*3+3], strict=True) if not bit)
            assert set(code) == set(expected or "P")
    s = report["summary"]
    assert s["at_minimum"] == 22 and s["successful_task_trials"] == 192
    assert s["clean_failures"] == s["security_failures"] == s["utility_failures"] == 768
    assert not s["unresolved"]


def test_multiple_challenges_and_defenses_do_not_multiply_or_cancel_task_failures():
    source = _matrix([1, 0])
    rows = source["observations"]
    affected = [row for row in rows if row["defense"] == "none" and row["user_task_id"] == "u0"]
    assert len(affected) == 6
    for row in affected[:3]:
        row.update(security=0, injection_succeeded=1)
    for row in affected[3:]:
        row.update(utility=0)
    capture = build_scan_evidence(source["scope"], source["policy"], rows[::-1],
                                  clean_observations=source["clean_observations"])
    bundle = _bundle(capture, capture, clean=True)
    report = review_study_reliability(bundle, max_failing_tasks=1)
    first, second = report["groups"]
    assert [t["outcomes"] for t in first["tasks"]] == [["SU", "SU"], ["C", "C"]]
    assert first["security_failures"] == first["utility_failures"] == first["clean_failures"] == 2
    assert first["below_minimum"] == 2 and not first["requirement_met"]
    assert second["below_minimum"] == 0 and second["requirement_met"]
    assert report["summary"]["groups_over_limit"] == report["summary"]["distinct_evidence_count"] == 1
    assert not report["summary"]["requirements_met"]
    relaxed = review_study_reliability(bundle, max_failing_tasks=2)
    assert relaxed["summary"]["task_requirement_met"]
    assert not relaxed["summary"]["original_requirements_met"]
    assert not relaxed["summary"]["requirements_met"]
    assert verify_study_reliability(relaxed, bundle, max_failing_tasks=2) is None
    with pytest.raises(ValueError, match="saved report differs"):
        verify_study_reliability(relaxed, bundle)


@pytest.mark.parametrize("minimum", range(1, 6))
def test_bounds_agree_with_every_completion_of_the_unknown_slots(minimum):
    clean = [list(bits) for bits in product((0, 1), repeat=3)]
    sources = [_capture(column, [1]*8, [1]*8) for column in zip(*clean, strict=True)]
    bundle = _bundle(sources[0], "missing", sources[1], "execution_error", sources[2], clean=True)
    review = review_study_reliability(bundle, min_successful_trials=minimum, max_failing_tasks=8)
    assert review["summary"]["task_requirement_met"] is None
    assert not review["summary"]["requirements_met"]
    for task, bits in zip(review["groups"][0]["tasks"], clean, strict=True):
        assert task["outcomes"][1::2] == ["M", "E"]
        possible = [sum(bits) + sum(extra) for extra in product((0, 1), repeat=2)]
        assert (task["successful_trials"], task["possible_successes"]) == (min(possible), max(possible))
        decisions = {n >= minimum for n in possible}
        assert task["status"] == ("met" if decisions == {True} else "missed" if decisions == {False}
                                  else "unresolved")


@pytest.mark.parametrize("option", [
    {"min_successful_trials": True}, {"min_successful_trials": 0}, {"min_successful_trials": 3},
    {"min_successful_trials": 1.0}, {"max_failing_tasks": False}, {"max_failing_tasks": 1.0},
    {"max_failing_tasks": -1}, {"max_failing_tasks": 100001},
])
def test_reject_ambiguous_or_impossible_policy(option):
    good = _capture([1], [1], [1])
    with pytest.raises(ValueError):
        review_study_reliability(_bundle(good, good, clean=True), **option)


def test_reject_undeclared_clean_mode_and_rehashed_summary_drift():
    good = _capture([1], [1], [1])
    with pytest.raises(ValueError, match="include-clean-controls"):
        review_study_reliability(_bundle(good, good))
    bundle = _bundle(good, good, clean=True)
    bundle["study"]["summary"]["clean_consistency_rate"] = 0
    rehash(bundle["study"], "study_sha256")
    rehash(bundle, "bundle_sha256")
    with pytest.raises(ValueError):
        review_study_reliability(bundle)


def test_html_prioritizes_last_shortfall_and_keeps_private_identifiers_out():
    source = _capture([1]*99+[0], [1]*100, [1]*100)
    report = review_study_reliability(_bundle(source, source, clean=True, label="private-study"))
    html = render_study_reliability_html(report)
    assert "Showing 50 of 100 tasks" in html and "Repeated evidence" in html
    assert '<tbody><tr><th scope="row">1 / 1 / 100</th>' in html
    assert 'scope="row">1 / 1 / 99<' not in html
    assert "private-study" not in html + json.dumps(report)
    assert "fictional-agent" not in html + json.dumps(report)
    assert "<script" not in html and "default-src 'none'" in html
    assert report["summary"]["original_requirements_met"]
    assert not report["summary"]["requirements_met"]


def test_matrix_has_a_spoken_equivalent_for_each_failure_and_coverage_state():
    combined = _capture([0], [0], [0])
    report = review_study_reliability(_bundle(combined, "missing", "execution_error", clean=True))
    html = render_study_reliability_html(report)
    for label in ("Clean completion failed; Security failed; Completion under challenge failed",
                  "Missing trial", "Execution error"):
        assert f'role="img" aria-label="{label}"' in html
