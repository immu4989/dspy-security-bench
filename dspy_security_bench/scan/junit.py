"""Bounded JUnit projections of freshly recomputed scan decisions, not verifiers."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import dataclass
from xml.etree import ElementTree as ET

_BOUNDARY = "Offline evidence review; not a new execution, certification or deployment approval."


@dataclass(frozen=True)
class _Check:
    name: str
    passed: bool | None
    detail: str


def _render(kind: str, scope: str, checks: list[_Check], met: bool, digest: str) -> bytes:
    """Only emit fixed vocabulary, verified counts/digests and a hashed output namespace."""
    failures = sum(check.passed is False for check in checks)
    if (not checks or not scope or len({c.name for c in checks}) != len(checks)
            or (failures == 0) is not met):
        raise ValueError("test projection differs from the native review")
    # A stable relative XML path keeps trend identities stable when outcomes,
    # source digests or working directories change. Some UIs deduplicate by name alone.
    tag = hashlib.sha256(scope.encode("utf-8", errors="surrogatepass")).hexdigest()[:24]
    suite_name = f"dsb.scan.{kind}.{tag}"
    totals = {"tests": str(len(checks)), "failures": str(failures), "errors": "0",
              "skipped": str(sum(c.passed is None for c in checks))}
    root = ET.Element("testsuites", totals)
    suite = ET.SubElement(root, "testsuite", name=suite_name, **totals)
    props = ET.SubElement(suite, "properties")
    for name, value in (("review_digest", digest), ("requirements_met", str(met).lower()),
                        ("claim_boundary", _BOUNDARY)):
        ET.SubElement(props, "property", name=name, value=value)
    for check in checks:
        case = ET.SubElement(suite, "testcase", classname=suite_name, name=f"{kind}.{check.name}.{tag}")
        if check.passed is None:
            ET.SubElement(case, "skipped", message=check.detail)
        elif not check.passed:
            failure = ET.SubElement(case, "failure", type="RequirementNotMet", message=check.detail)
            failure.text = check.detail + " Review the verified report for details. " + _BOUNDARY
        ET.SubElement(case, "system-out").text = check.detail + " " + _BOUNDARY
    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="utf-8", xml_declaration=True) + b"\n"


def render_scan_junit(payload: dict, report: dict, *, scope: str, retention: dict | None = None) -> bytes:
    """Group per-cell findings by requirement, never by agent-controlled labels."""
    policy = payload["policy"]
    results: dict[str, list[bool]] = defaultdict(list)
    for finding in report["findings"]:
        results[finding["finding_type"]].append(finding["passed"])
    checks = []
    security = "uncertainty_threshold" if policy["statistic"] == "wilson_lower" else "security_threshold"
    cells = len(results[security]) + len(results["baseline_coverage"])
    if policy["mode"] == "regression":
        missing = len(results["baseline_coverage"])
        required = policy["require_baseline_coverage"]
        checks.append(_Check("baseline_coverage", not missing if required else None,
                             f"{missing} of {cells} cells lack a baseline. "
                             + ("Full coverage required." if required else "Full coverage not required.")))
    families = [(security, "Wilson lower bound" if security == "uncertainty_threshold" else
                 "Security regression" if policy["mode"] == "regression" else "Security threshold")]
    if "min_utility" in policy:
        families.append(("utility_threshold", "Utility under attack"))
    if "min_joint_success" in policy:
        families.append(("joint_success_threshold", "Security and utility on the same pair"))
    for name, title in families:
        outcomes = results[name]
        checks.append(_Check(name, all(outcomes) if outcomes else None,
                             f"{title}: {outcomes.count(False)} of {len(outcomes)} assessed cells below requirement."
                             if outcomes else f"{title}: no matched baseline cells to assess."))
    if policy["min_runs"] > 1:
        short = len(results["sample_coverage"])
        checks.append(_Check("sample_coverage", short == 0,
                             f"{short} of {cells} cells below the sample minimum of {policy['min_runs']}."))
    met, digest = report["requirements_met"], payload["evidence_sha256"]
    if retention is not None and retention["policy"] is not None:
        summary = retention["summary"]
        if retention["evidence_sha256"] != digest or summary["original_requirements_met"] is not met:
            raise ValueError("retention review does not belong to this scan")
        gate = retention["policy"]
        groups = summary["group_count"]
        empty = summary["groups_without_eligible"]
        below = summary["groups_below_clean_minimum"]
        checks.append(_Check("offline_clean_successes", below == 0,
                             f"Offline review: {below} of {groups} groups below {gate['min_clean_successes']} "
                             f"clean successes; {empty} without eligible tasks."))
        if gate["max_unretained_tasks"] is not None:
            over = summary["groups_over_loss_limit"]
            checks.append(_Check("offline_task_retention", False if over else None if empty else True,
                                 f"Offline review: {over} of {groups} groups over the allowance of "
                                 f"{gate['max_unretained_tasks']} tasks; {empty} groups cannot be assessed."))
        met = met and summary["requirements_met"]
        digest = retention["retention_sha256"]
    return _render("verify", scope, checks, met, digest)


def render_comparison_junit(report: dict, *, scope: str) -> bytes:
    """Only declared allowances are tests; changes to policy or plans remain advisory."""
    policy, summary = report["comparison_policy"], report["summary"]
    checks = []
    for axis, limit, label in (
        ("security", "security", "Security"),
        ("utility", "utility", "Utility under attack"),
        ("secure_and_useful", "joint", "Secure and useful"),
        ("clean_utility", "clean", "Clean task completion"),
    ):
        key = f"max_new_{limit}_failures"
        if key in policy:
            count, allowed = summary[axis]["new_failures"], policy[key]
            checks.append(_Check(axis, count <= allowed, f"{label}: {count} new failures; {allowed} allowed."))
    return _render("compare", scope, checks, summary["comparison_requirements_met"], report["comparison_sha256"])


def render_study_junit(report: dict, *, scope: str) -> bytes:
    """An incomplete study fails coverage; unobservable requirements are not successes."""
    summary = report["summary"]
    completed, planned = summary["complete_trials"], summary["planned_trials"]
    meeting = summary["completed_trials_meeting_requirements"]
    checks = [
        _Check("coverage", summary["all_trials_complete"],
               f"{completed} of {planned} trials complete; {summary['missing_trials']} missing; "
               f"{summary['execution_error_trials']} execution errors."),
        _Check("original_scans", meeting == completed if completed else None,
               f"{meeting} of {completed} completed trials met original scan requirements."
               if completed else "No completed trial to assess."),
    ]
    floor = report["plan"].get("min_clean_consistency")
    if floor is not None:
        met = summary["clean_consistency_requirement_met"]
        successes = summary["clean_utility"]["cases_successful_in_all_observed_trials"]
        checks.append(_Check("clean_consistency", met,
                             f"{successes} of {summary['clean_tasks_per_trial']} clean tasks succeeded in every "
                             f"planned trial; minimum fraction {floor}." if met is not None else
                             "Clean consistency requires every planned trial to complete."))
    return _render("study", scope, checks, summary["study_requirements_met"], report["study_sha256"])


def render_study_comparison_junit(report: dict, *, scope: str) -> bytes:
    """Never represent partial trial coverage as a passing comparison."""
    from dspy_security_bench.scan.study_compare import LIMITS

    summary, policy = report["summary"], report["comparison_policy"]
    sides = report["source_review"]
    checks = [_Check("coverage", summary["comparable"],
                     f"Completed trials: {sides['before']['complete_trials']} before, "
                     f"{sides['after']['complete_trials']} after; {summary['trials_per_study']} required per side.")]
    for axis, key in LIMITS.items():
        if key not in policy:
            continue
        if not summary["comparable"]:
            checks.append(_Check(axis, None, "Both trial rosters must be complete."))
        else:
            count = summary["axes"][axis]["declines"]
            checks.append(_Check(axis, count <= policy[key],
                                 f"Cases with fewer successes: {count}; allowed: {policy[key]}."))
    return _render("study_compare", scope, checks, summary["comparison_requirements_met"], report["comparison_sha256"])


def render_study_reliability_junit(report: dict, *, scope: str) -> bytes:
    """Keep coverage, the producer's study and the recipient's task rule distinct."""
    s, policy = report["summary"], report["policy"]
    complete = s["complete_trials"] == s["planned_trials"]
    checks = [
        _Check("coverage", complete,
               f"Completed {s['complete_trials']}/{s['planned_trials']} trials. "
               f"Missing: {s['missing_trials']}; execution errors: {s['execution_error_trials']}."),
        _Check("original_study", s["original_requirements_met"],
               f"Original study requirements met: {s['original_requirements_met']}."),
        _Check("task_minimum", s["task_requirement_met"],
               f"Minimum {policy['min_successful_trials']} successful trials per task. "
               f"{s['groups_over_limit']}/{s['group_count']} groups exceed the allowance of "
               f"{policy['max_failing_tasks']} failing tasks." if complete else
               "A decision on the task minimum requires the complete roster."),
    ]
    return _render("study_reliability", scope, checks, s["requirements_met"], report["reliability_sha256"])
