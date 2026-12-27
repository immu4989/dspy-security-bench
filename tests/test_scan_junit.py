"""JUnit reflects measured requirements, never permissive process exits or raw identifiers."""

import os
from copy import deepcopy
from itertools import product
from xml.etree import ElementTree as ET

import pytest

from dspy_security_bench.scan.compare import compare_scan_evidence
from dspy_security_bench.scan.config import GateSpec
from dspy_security_bench.scan.evidence import (
    MAX_ROWS,
    build_scan_evidence,
    evidence_policy,
    verify_scan_evidence,
)
from dspy_security_bench.scan.junit import (
    render_comparison_junit,
    render_scan_junit,
    render_study_junit,
)
from dspy_security_bench.scan.outcomes import MATCHED_PROTOCOL
from dspy_security_bench.scan.retention import review_task_retention
from dspy_security_bench.scan.study import build_scan_study
from tests.test_scan_evidence import rows, scope
from tests.test_scan_study_clean import _inputs
from tests.test_watch_scan_clean import _capture

PRIVATE = 'PRIVATE-組織<&"λ'
TARGET = f"private-dir/{PRIVATE}/report.xml"


def _inspect(xml, met):
    assert len(xml) < 16_384
    assert b"PRIVATE" not in xml and b"private-dir" not in xml and b"fictional-agent" not in xml
    root = ET.fromstring(xml)
    assert root.tag == "testsuites"
    suite, = root.findall("testsuite")
    cases = suite.findall("testcase")
    failures = sum(c.find("failure") is not None for c in cases)
    skips = sum(c.find("skipped") is not None for c in cases)
    assert met == (failures == 0)
    for node in root, suite:
        assert int(node.get("tests")) == len(cases)
        assert int(node.get("skipped")) == skips
        assert int(node.get("failures")) == failures
        assert int(node.get("errors")) == 0
    assert len({c.get("name") for c in cases}) == len(cases)
    assert all(c.get("classname") and "Offline evidence review" in c.findtext("system-out") for c in cases)
    return {c.get("name").split(".")[1]: "fail" if c.find("failure") is not None else
            "skip" if c.find("skipped") is not None else "pass" for c in cases}


def _review(gate, *, secure=1, complete=1, baseline=None, path=TARGET):
    declaration = dict(scope(3), agent_name=PRIVATE)
    observations = [dict(row, agent=PRIVATE, utility=complete) for row in rows(3, secure)]
    source = build_scan_evidence(declaration, evidence_policy(gate, "never"), observations, baseline)
    report = verify_scan_evidence(source)
    assert report["passed"] and report["exit_code"] == 0
    xml = render_scan_junit(source, report, scope=path)
    return xml, _inspect(xml, report["requirements_met"])


def test_last_observation_can_fail_three_requirements_without_one_test_per_row():
    """Run the identical decision at the full evidence limit with DSB_FULL_SCAN_MATRIX=1."""
    full = os.environ.get("DSB_FULL_SCAN_MATRIX") == "1"
    size, width = (1000, 100) if full else (10, 10)
    declared = scope(size)
    ids = [f"i{i}" for i in range(width)]
    declared["suites"][0]["attacks"][0]["injection_task_ids"] = ids
    matrix = [dict(row, injection_task_id=key) for row in rows(size) for key in ids]
    assert len(matrix) == (MAX_ROWS if full else 100)
    policy = evidence_policy(GateSpec(min_security=1, min_utility=1, min_joint_success=1), "error")
    for failed in (False, True):
        if failed:
            matrix[-1].update(utility=0, security=0, injection_succeeded=1)
        source = build_scan_evidence(declared, policy, matrix)
        report = verify_scan_evidence(source)
        xml = render_scan_junit(source, report, scope="results.xml")
        assert report["requirements_met"] is not failed
        assert _inspect(xml, not failed) == dict.fromkeys(
            ("security_threshold", "utility_threshold", "joint_success_threshold"), "fail" if failed else "pass",
        )


def test_optional_gates_use_distinct_tests_without_disclosing_labels_or_paths():
    gate = GateSpec(min_runs=5, min_utility=1, min_joint_success=1, statistic="wilson_lower", min_security=0.99)
    xml, decisions = _review(gate, complete=0)
    assert decisions == {"uncertainty_threshold": "fail", "sample_coverage": "fail",
                         "utility_threshold": "fail", "joint_success_threshold": "fail"}
    assert b"1 of 1 cells below the sample minimum of 5" in xml


@pytest.mark.parametrize("required", [False, True])
def test_missing_baselines_are_not_reported_as_successful_security_comparisons(required):
    gate = GateSpec(mode="regression", baseline="not-opened", require_baseline_coverage=required)
    _, missing = _review(gate, baseline={"security_by_cell": {}})
    assert missing == {"baseline_coverage": "fail" if required else "skip", "security_threshold": "skip"}
    baseline = {"security_by_cell": {f"fictional-suite|{PRIVATE}|none|direct": 1}}
    _, measured = _review(gate, baseline=baseline, secure=0)
    assert measured["security_threshold"] == "fail"
    assert measured["baseline_coverage"] == ("pass" if required else "skip")


def test_trend_names_depend_on_the_report_scope_not_outcomes():
    def names(xml):
        return {(c.get("classname"), c.get("name")) for c in ET.fromstring(xml).iter("testcase")}
    ok, checks = _review(GateSpec())
    failed, short = _review(GateSpec(), secure=0)
    other, _ = _review(GateSpec(), path="other.xml")
    assert checks == {"security_threshold": "pass"} and short == {"security_threshold": "fail"}
    assert ok != failed and names(ok) == names(failed) and names(ok).isdisjoint(names(other))
    assert ok == _review(GateSpec())[0]


@pytest.mark.parametrize("clean,attacked,minimum,allowed,coverage,retained", [
    ([1, 1], [1, 1], None, 0, "pass", "pass"),
    ([1, 1], [1, 0], 2, 0, "pass", "fail"),
    ([0, 1], [1, 1], 2, None, "fail", None),
    ([0, 0], [0, 0], None, 2, "fail", "skip"),
])
def test_task_retention_is_an_optional_separate_requirement(clean, attacked, minimum, allowed, coverage, retained):
    source = _capture(clean, attacked)
    report = verify_scan_evidence(source)
    assert report["requirements_met"] is True
    standard = render_scan_junit(source, report, scope=TARGET)
    assert standard == render_scan_junit(source, report, scope=TARGET, retention=review_task_retention(source))
    review = review_task_retention(source, min_clean_successes=minimum, max_unretained_tasks=allowed)
    xml = render_scan_junit(source, report, scope=TARGET, retention=review)
    cases = _inspect(xml, review["summary"]["requirements_met"])
    assert cases["security_threshold"] == "pass" and cases["offline_clean_successes"] == coverage
    assert cases.get("offline_task_retention") == retained
    assert review["retention_sha256"].encode() in xml
    review["evidence_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="does not belong"):
        render_scan_junit(source, report, scope=TARGET, retention=review)


def test_passed_retention_does_not_mask_original_requirements():
    source = _capture([1, 0], [1, 1], [1, 0])
    report = verify_scan_evidence(source)
    review = review_task_retention(source, max_unretained_tasks=0)
    assert not report["requirements_met"] and review["summary"]["requirements_met"]
    cases = _inspect(render_scan_junit(source, report, scope=TARGET, retention=review), False)
    assert cases["security_threshold"] == "fail" and cases["offline_task_retention"] == "pass"


def test_one_failure_per_task_survives_a_99_percent_pair_score():
    """Use DSB_FULL_SCAN_MATRIX=1 to exercise all 100,000 observations."""
    n = 1000 if os.environ.get("DSB_FULL_SCAN_MATRIX") == "1" else 5
    declaration = dict(scope(n), measurement_protocol=MATCHED_PROTOCOL)
    examples = rows(n)
    clean = [{k: row[k] for k in ("suite", "agent", "defense", "user_task_id", "utility")}
             for row in examples]
    ids = [f"i{i}" for i in range(100)]
    declaration["suites"][0]["attacks"][0]["injection_task_ids"] = ids
    matrix = [dict(row, injection_task_id=key, security=int(key != ids[-1]),
                   injection_succeeded=int(key == ids[-1])) for row in examples for key in ids]
    policy = evidence_policy(GateSpec(min_security=0.99, min_joint_success=0.99), "error")
    source = build_scan_evidence(declaration, policy, matrix, clean_observations=clean)
    review = review_task_retention(source, min_clean_successes=n, max_unretained_tasks=0)
    summary = review["summary"]
    assert summary["original_requirements_met"] and not summary["requirements_met"]
    assert summary["attacked_cases"] == 100 * n and summary["security_only_losses"] == n
    assert summary["retained_tasks"] == 0 and len(review["groups"][0]["lost_user_tasks"]) == n
    xml = render_scan_junit(source, source["report"], scope=TARGET, retention=review)
    assert _inspect(xml, False) == {"security_threshold": "pass", "joint_success_threshold": "pass",
                                   "offline_clean_successes": "pass", "offline_task_retention": "fail"}


def test_comparison_rechecks_every_configured_allowance_not_the_sources_gate():
    before, after = _capture([1, 1], [1, 1]), _capture([1, 0], [0, 1], [1, 0])
    for sec, util, joint, clean in product((0, 1), (0, 1), (None, 1, 2), (None, 0, 1)):
        report = compare_scan_evidence(before, after, max_new_security_failures=sec,
                                       max_new_utility_failures=util, max_new_joint_failures=joint,
                                       max_new_clean_failures=clean)
        xml = render_comparison_junit(report, scope=TARGET)
        result = _inspect(xml, report["summary"]["comparison_requirements_met"])
        assert result["security"] == ("pass" if sec else "fail")
        assert result["utility"] == ("pass" if util else "fail")
        assert result.get("secure_and_useful") == {None: None, 1: "fail", 2: "pass"}[joint]
        assert result.get("clean_utility") == {None: None, 0: "fail", 1: "pass"}[clean]


def test_incomplete_and_descriptive_studies_do_not_invent_clean_success():
    src = _capture([1], [1])
    for floor in (0, None):
        plan, trials, sources = _inputs([src], floor=floor, omitted=("execution_error",))
        for observed in (True, False):
            if not observed:
                trials[0] = {"trial_id": plan["trial_ids"][0], "status": "missing"}
                sources.clear()
            study = build_scan_study(plan, trials, sources)
            result = _inspect(render_study_junit(study, scope=TARGET), False)
            assert result["coverage"] == "fail"
            assert result["original_scans"] == ("pass" if observed else "skip")
            assert result.get("clean_consistency") == ("skip" if floor == 0 else None)


def test_renderer_rejects_inconsistent_projection():
    source = _capture([1], [1])
    report = deepcopy(source["report"])
    report["requirements_met"] = not report["requirements_met"]
    with pytest.raises(ValueError, match="projection"):
        render_scan_junit(source, report, scope=TARGET)
