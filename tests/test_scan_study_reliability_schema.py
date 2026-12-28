"""The reliability schema restricts shape; native replay verifies the measurements."""

import json
from importlib.resources import files
from itertools import product

import pytest
from jsonschema import Draft202012Validator as Validator

from dspy_security_bench.scan.study_reliability import (
    review_study_reliability,
    verify_study_reliability,
)
from tests.test_scan_study import rehash
from tests.test_scan_study_compare import _bundle
from tests.test_watch_scan_clean import _capture

SCHEMA = json.loads(files("dspy_security_bench.schemas").joinpath(
    "scan-study-reliability.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Validator(SCHEMA)


def _complete():
    good = _capture([1], [1], [1])
    return _bundle(good, good, clean=True)


def test_unobserved_studies_cannot_contain_measured_task_results():
    bundle = _bundle("missing", "missing", clean=True, pilot=_capture([1], [1], [1]))
    report = review_study_reliability(bundle, min_successful_trials=1)
    VALIDATOR.validate(report)
    task = report["groups"][0]["tasks"][0]
    task.update(status="met", successful_trials=1, outcomes=["P", "M"])
    assert not VALIDATOR.is_valid(report)


def test_native_reviews_include_all_eight_measured_outcomes_and_both_verdicts():
    Validator.check_schema(SCHEMA)
    masks = list(product((1, 0), repeat=3))
    sample = _capture(*zip(*masks, strict=True))
    bundle = _bundle(sample, sample, clean=True)
    report = review_study_reliability(bundle)
    VALIDATOR.validate(report)
    assert {task["outcomes"][0] for task in report["groups"][0]["tasks"]} == {
        "P", "C", "S", "U", "CS", "CU", "SU", "CSU",
    }
    assert not report["summary"]["task_requirement_met"]
    relaxed = review_study_reliability(bundle, min_successful_trials=1, max_failing_tasks=100000)
    assert relaxed["summary"]["task_requirement_met"] and not relaxed["summary"]["requirements_met"]
    VALIDATOR.validate(relaxed)
    passing = review_study_reliability(_complete())
    assert passing["summary"]["requirements_met"]
    VALIDATOR.validate(passing)


@pytest.mark.parametrize("gap", ["missing", "execution_error"])
@pytest.mark.parametrize("complete", [False, True])
def test_incomplete_studies_cannot_replace_unavailable_verdicts_with_a_decision(gap, complete):
    good = _capture([1], [1], [1])
    bundle = _bundle(good if complete else "missing", gap, clean=True, pilot=good)
    for minimum in (1, 2):
        report = review_study_reliability(bundle, min_successful_trials=minimum)
        VALIDATOR.validate(report)
        summary, group = report["summary"], report["groups"][0]
        assert summary["task_requirement_met"] is group["requirement_met"] is None
        for obj, key, value in (
            (summary, "requirements_met", True), (summary, "original_requirements_met", True),
            (summary, "task_requirement_met", False), (group, "requirement_met", True),
            (group["tasks"][0], "outcomes", ["P", "P"]),
            (group["tasks"][0], "outcomes", ["E", "E"] if gap == "missing" else ["M", "M"]),
            (summary, "distinct_evidence_count", 0 if complete else 1),
        ):
            original = obj[key]
            obj[key] = value
            assert not VALIDATOR.is_valid(report), key
            obj[key] = original


def test_reject_missing_or_extra_fields_at_every_level():
    report = review_study_reliability(_complete())
    group = report["groups"][0]
    for obj in (report, report["policy"], report["summary"], group, group["tasks"][0]):
        for key in list(obj):
            value = obj.pop(key)
            assert not VALIDATOR.is_valid(report), key
            obj[key] = value
        obj["private_label"] = "not allowed"
        assert not VALIDATOR.is_valid(report)
        del obj["private_label"]


def test_invalid_digests_counts_decisions_and_outcomes():
    report = review_study_reliability(_complete())
    summary, group = report["summary"], report["groups"][0]
    task = group["tasks"][0]
    for key in ("bundle_sha256", "study_sha256", "plan_sha256", "reliability_sha256"):
        for value in ("a" * 63, "A" * 64, "f" * 64 + "\n", None):
            assert not VALIDATOR.is_valid({**report, key: value}), key
    for obj, key, invalid in (
        (report, "schema_version", [True, 2]), (report, "protocol_version", ["v1"]),
        (report, "groups", [[], None]), (report, "claim_boundary", ["deployment approved"]),
        (report["policy"], "min_successful_trials", [0, True, 101]),
        (report["policy"], "max_failing_tasks", [False, -1, 0.5, 100001]),
        (summary, "planned_trials", [1, 101]), (summary, "distinct_evidence_count", [0, 101]),
        (summary, "group_count", [0, 1001]), (summary, "task_count", [True, 0, 25001]),
        (summary, "utility_failures", [-1, 50001]), (summary, "unresolved", [1]),
        (summary, "task_requirement_met", [None, False]), (summary, "requirements_met", [False, None]),
        (summary, "groups_over_limit", [1]),
        (group, "requirement_met", [None, 1, False]), (group, "suite_index", [0, 21]),
        (group, "defense_index", [True, 51]), (group, "tasks", [[]]),
        (task, "task_index", ["raw label", 0, 1001]), (task, "status", ["unresolved", "passed"]),
        (task, "possible_successes", [-1, 101]), (task, "successful_trials", [True, 1.1]),
        (task, "outcomes", [[], ["P"], ["P"] * 101, ["P", "SC"], ["P", "E"], ["M", "P"],
                            ["P", "unknown"], ["P", None], [True, "P"]]),
    ):
        original = obj[key]
        for value in invalid:
            obj[key] = value
            assert not VALIDATOR.is_valid(report), (key, value)
        obj[key] = original


def test_rehashing_plausible_measured_counts_still_requires_native_replay():
    bundle = _complete()
    report = review_study_reliability(bundle)
    report["summary"]["successful_task_trials"] = 1
    rehash(report, "reliability_sha256")
    VALIDATOR.validate(report)
    with pytest.raises(ValueError, match="differs"):
        verify_study_reliability(report, bundle)
