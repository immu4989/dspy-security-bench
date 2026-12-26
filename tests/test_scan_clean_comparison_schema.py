"""Comparison versions depend on explicit allowances, not the input scan version."""

import json
from copy import deepcopy
from importlib.resources import files

import jsonschema
import pytest

from dspy_security_bench.scan.compare import compare_scan_evidence, verify_scan_comparison
from tests.test_scan_evidence import artifact
from tests.test_watch_scan_clean import _capture

SCHEMA = json.loads(files("dspy_security_bench.schemas").joinpath("scan-comparison.schema.json").read_text())
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)


@pytest.fixture(scope="module")
def sources():
    return _capture([1, 0], [1, 0]), _capture([0, 1], [1, 0])


@pytest.fixture(scope="module")
def clean(sources):
    return compare_scan_evidence(*sources, max_new_clean_failures=0)


@pytest.mark.parametrize("opts,version,digest", [
    ({}, 1, "179020913d68ce97c44e23f93568e39937276cfda466d60b840a77b99379c7b8"),
    ({"max_new_joint_failures": 0}, 2, "fa084810b9b63859d4835fe32dce1fb008f69870cfa6be28424024f59dc08186"),
])
def test_v4_sources_without_a_clean_allowance_preserve_archived_reports(sources, clean, opts, version, digest):
    # Canonical digests from before the optional v3 comparison was added.
    result = compare_scan_evidence(*sources, **opts)
    assert result["schema_version"] == version and result["comparison_sha256"] == digest
    assert result == compare_scan_evidence(*sources, max_new_clean_failures=None, **opts)
    VALIDATOR.validate(result)
    for location, key in ((None, "clean_groups"), (None, "changed_clean_tasks"),
                          ("comparison_policy", "max_new_clean_failures"),
                          ("summary", "clean_utility"), ("summary", "changed_clean_tasks")):
        mixed = deepcopy(result)
        if location:
            mixed[location][key] = clean[location][key]
        else:
            mixed[key] = clean[key]
        assert not VALIDATOR.is_valid(mixed), (location, key)


@pytest.mark.parametrize("joint", [False, True])
@pytest.mark.parametrize("limit", [0, 100000])
def test_clean_allowance_selects_v3_with_independent_joint_fields(sources, limit, joint):
    opts = {"max_new_clean_failures": limit}
    if joint:
        opts["max_new_joint_failures"] = 0
    report = compare_scan_evidence(*sources, **opts)
    assert report["schema_version"] == 3 and report["protocol_version"] == "scan-comparison-v3"
    assert report["summary"]["changed_clean_tasks"] == len(report["changed_clean_tasks"]) == 2
    assert report["summary"]["clean_utility"] == report["clean_groups"][0]["clean_utility"]
    VALIDATOR.validate(report)
    verify_scan_comparison(report, *sources)
    # Check a non-first cell too: the joint allowance governs every cell.
    report["cells"].append(dict(report["cells"][0], attack="other"))
    VALIDATOR.validate(report)
    for item in (report["summary"], *report["cells"]):
        assert ("secure_and_useful" in item) == joint
        if joint:
            saved = item.pop("secure_and_useful")
        else:
            item["secure_and_useful"] = item["utility"]
        assert not VALIDATOR.is_valid(report)
        if joint:
            item["secure_and_useful"] = saved
        else:
            del item["secure_and_useful"]


def test_clean_allowance_requires_matched_scans_and_can_have_no_changes(sources):
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    old = artifact()
    with pytest.raises(ValueError, match="clean"):
        compare_scan_evidence(old, old, max_new_clean_failures=0)
    same = compare_scan_evidence(sources[0], sources[0], max_new_clean_failures=0)
    assert same["changed_clean_tasks"] == [] and same["summary"]["changed_clean_tasks"] == 0
    VALIDATOR.validate(same)


@pytest.mark.parametrize("key", ["max_new_clean_failures", "max_new_joint_failures"])
@pytest.mark.parametrize("value", [None, True, "1", -1, 0.5, 100001])
def test_allowances_must_be_explicit_bounded_counts(sources, key, value):
    report = compare_scan_evidence(*sources, max_new_clean_failures=0, max_new_joint_failures=0)
    report["comparison_policy"][key] = value
    assert not VALIDATOR.is_valid(report)
    with pytest.raises(ValueError):
        verify_scan_comparison(report, *sources)


@pytest.mark.parametrize("mutation", [
    lambda r: r.update(schema_version=1),
    lambda r: r.update(protocol_version="scan-comparison-v2"),
    lambda r: r["comparison_policy"].pop("max_new_clean_failures"),
    lambda r: r["comparison_policy"].pop("max_new_security_failures"),
    lambda r: r["comparison_policy"].pop("max_new_utility_failures"),
    lambda r: r["comparison_policy"].update(max_new_joint_failures=0),
    lambda r: r.pop("clean_groups"),
    lambda r: r.update(clean_groups=[]),
    lambda r: r.pop("changed_clean_tasks"),
    lambda r: r["summary"].pop("clean_utility"),
    lambda r: r["summary"].pop("changed_clean_tasks"),
    lambda r: r["summary"].update(changed_clean_tasks=False),
    lambda r: r["summary"]["clean_utility"].update(cases=0),
    lambda r: r["clean_groups"][0].pop("defense"),
    lambda r: r["clean_groups"][0].update(attack="direct"),
    lambda r: r["clean_groups"][0]["clean_utility"].pop("new_failures"),
    lambda r: r["clean_groups"][0]["clean_utility"].update(new_successes=None),
    lambda r: r["changed_clean_tasks"][0].pop("user_task_id"),
    lambda r: r["changed_clean_tasks"][0].update(injection_task_id="i0"),
    lambda r: r["changed_clean_tasks"][0].update(before_utility=True),
    lambda r: r["changed_clean_tasks"][0].update(after_utility=2),
    lambda r: r["cells"][0].update(clean_utility=r["summary"]["clean_utility"]),
])
def test_v3_requires_complete_clean_groups_and_separate_task_changes(clean, mutation):
    report = deepcopy(clean)
    mutation(report)
    assert not VALIDATOR.is_valid(report)
