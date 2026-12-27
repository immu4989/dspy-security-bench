"""Structural intake for repeated comparisons is not a substitute for replay."""

import json
from copy import deepcopy
from importlib.resources import files

import pytest
from jsonschema import Draft202012Validator as Validator

from dspy_security_bench.scan.study_compare import compare_study_bundles, verify_study_comparison
from tests.test_scan_study import rehash
from tests.test_scan_study_compare import _bundle
from tests.test_watch_scan_clean import _capture

SCHEMA = json.loads(files("dspy_security_bench.schemas").joinpath("scan-study-comparison.schema.json").read_text())
VALIDATOR = Validator(SCHEMA)


def _sources(clean=True):
    good = _capture([1], [1], [1])
    bad = _capture([0], [0], [0])
    return _bundle(good, good, clean=clean), _bundle(bad, bad, clean=clean, floor=0.8 if clean else None)


def test_well_formed_schema_and_both_native_study_modes():
    Validator.check_schema(SCHEMA)
    for clean in (False, True):
        before, after = _sources(clean)
        assert before["schema_version"] == after["schema_version"] == (2 if clean else 1)
        VALIDATOR.validate(compare_study_bundles(before, before))
        VALIDATOR.validate(compare_study_bundles(before, after))
        allowed = compare_study_bundles(before, after, max_security_declines=100000, max_utility_declines=1,
                                        max_joint_declines=1, max_clean_declines=1 if clean else None)
        assert allowed["summary"]["comparison_requirements_met"]
        VALIDATOR.validate(allowed)


def test_required_fields_and_closed_objects_at_every_level():
    report = compare_study_bundles(*_sources())
    summary, review = report["summary"], report["source_review"]
    for obj in (report, review, review["before"], report["comparison_policy"], summary, summary["axes"],
                summary["axes"]["security"], report["changes"][0], report["changes"][0]["after"],
                report["clean_changes"][0]):
        for key in list(obj):
            value = obj.pop(key)
            assert not VALIDATOR.is_valid(report), key
            obj[key] = value
        obj["unreviewed"] = True
        assert not VALIDATOR.is_valid(report)
        del obj["unreviewed"]


def test_versions_digests_labels_and_count_limits():
    report = compare_study_bundles(*_sources())
    summary, review = report["summary"], report["source_review"]
    for obj in (report, review["before"], review["after"]):
        for key in obj:
            if key.endswith("_sha256"):
                value = obj[key]
                for invalid in ("0" * 63, "A" * 64, "a" * 64 + "\n"):
                    obj[key] = invalid
                    assert not VALIDATOR.is_valid(report), key
                obj[key] = value
    for obj, key, invalid in (
        (report, "schema_version", [2, True]), (report, "protocol_version", ["scan-study-v1"]),
        (summary, "trials_per_study", [1, 101, True]), (review, "shared_evidence_count", [-1, 101]),
        (review["after"], "min_clean_consistency", [-0.1, 1.1, True]),
        (report["comparison_policy"], "max_joint_declines", [True, -1, 1.5, 100001]),
        (summary["axes"]["security"], "cases", [0, 50001]),
        (summary["axes"]["clean_utility"], "before_successes", [False, -1, 100001]),
        (report["changes"][0], "attack", ["", "bad|name", "bad\n", "x" * 513]),
        (report["changes"][0]["before"], "utility", [True, -1, 101]),
        (report["clean_changes"][0], "after_utility", [False, -1, 101]),
    ):
        value = obj[key]
        for bad in invalid:
            obj[key] = bad
            assert not VALIDATOR.is_valid(report), (key, bad)
        obj[key] = value


def test_clean_allowance_axis_and_changes_belong_together():
    legacy = compare_study_bundles(*_sources(clean=False))
    clean = compare_study_bundles(*_sources())
    assert not VALIDATOR.is_valid(dict(legacy, clean_changes=clean["clean_changes"]))
    assert not VALIDATOR.is_valid(dict(legacy, comparison_policy=clean["comparison_policy"]))
    assert not VALIDATOR.is_valid(dict(legacy, summary=clean["summary"]))
    assert not VALIDATOR.is_valid(dict(legacy, source_review=clean["source_review"]))


@pytest.mark.parametrize("clean", [False, True])
@pytest.mark.parametrize("gap", ["missing", "execution_error"])
def test_incomplete_sources_preclude_a_gate_pass_or_any_reported_outcomes(clean, gap):
    sample = _capture([1], [1], [1])
    before, after = _sources(clean)
    complete = compare_study_bundles(before, after)
    for partial in (_bundle(sample, gap, clean=clean), _bundle(gap, gap, pilot=sample, clean=clean)):
        for left, right in ((before, partial), (partial, after)):
            report = compare_study_bundles(left, right)
            VALIDATOR.validate(report)
            for field in ("axes", "comparison_requirements_met", "comparable"):
                invalid = deepcopy(report)
                invalid["summary"][field] = complete["summary"]["axes"] if field == "axes" else True
                assert not VALIDATOR.is_valid(invalid)
            for field in ("changes", "clean_changes") if clean else ("changes",):
                assert not VALIDATOR.is_valid({**report, field: complete[field]})
            assert not VALIDATOR.is_valid(dict(complete, source_review=report["source_review"]))


def test_rehashing_a_plausible_count_still_requires_native_replay():
    before, after = _sources()
    report = compare_study_bundles(before, after)
    report["summary"]["axes"]["utility"]["after_successes"] = 1
    rehash(report, "comparison_sha256")
    VALIDATOR.validate(report)
    with pytest.raises(ValueError, match="differs"):
        verify_study_comparison(report, before, after)
