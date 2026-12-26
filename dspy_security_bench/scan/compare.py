"""Matched-case comparison of independently recomputed scan evidence."""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

from dspy_security_bench.jsonio import canonical_sha256, read_json_object
from dspy_security_bench.scan.evidence import (
    IDENTITY_FIELDS,
    MAX_BYTES,
    MAX_ROWS,
    _check_review_outputs,
    _write_review_outputs,
    verify_scan_evidence,
)
from dspy_security_bench.scan.outcomes import CLEAN_IDENTITY, clean_key

CLAIM_BOUNDARY = (
    "This is a matched-case comparison of declared binary outcomes, not a ranking, "
    "causal effect, significance test, deployment approval, or authenticated execution. "
    "Cases are paired by exact scope and identity. Improvements do not erase newly "
    "failing cases. Security and task utility remain separate outcomes. Source policies "
    "and baselines can differ and are flagged; comparison thresholds are owner-selected. "
    "Shared task cases may be dependent and a single stochastic run can vary. Retain "
    "source evidence and independently pinned digests. Identifiers need sharing review."
)
JOINT_CLAIM_BOUNDARY = (
    CLAIM_BOUNDARY + " Secure-and-useful transitions are computed from the conjunction of "
    "both binary outcomes on each matched case, not the product of aggregate rates. "
    "The joint allowance is additional to, not a replacement for, the separate allowances."
)
ATTACKED_ONLY = (
    "This comparison covers only outcomes under attack. Clean controls are verified in "
    "both sources but are not compared or gated. Review each source with scan verify."
)
CLEAN_CLAIM = (
    " The clean allowance counts newly incomplete tasks without injection once per suite, "
    "agent, defense and user task, not once per attacked pair. Other allowances apply to "
    "outcomes under attack. All configured allowances must be met separately."
)


class _ComparisonError(ValueError):
    """Fixed, actionable diagnostics only. Never include source labels or paths."""


def describe_plan_references(references: dict) -> str:
    if None in references.values():
        return "Only one capture records a preflight plan. Plan identity cannot be compared."
    if references["before"] != references["after"]:
        return "Different preflight plans were recorded. Review the revisions separately from paired outcomes."
    return "Both captures reference the same preflight plan. This does not establish identical execution."


def _counts() -> dict[str, int]:
    return {"cases": 0, "before_successes": 0, "after_successes": 0,
            "new_failures": 0, "new_successes": 0, "stable_successes": 0, "stable_failures": 0}


def _observe(counts: dict[str, int], before: int, after: int) -> None:
    counts["cases"] += 1
    counts["before_successes"] += before
    counts["after_successes"] += after
    counts[{(1, 0): "new_failures", (0, 1): "new_successes",
            (1, 1): "stable_successes", (0, 0): "stable_failures"}[(before, after)]] += 1


def _compare_controls(before: dict, after: dict) -> tuple[dict, list[dict], list[dict]]:
    """Compare each verified control once, independent of the number of attacks."""
    if "clean_observations" not in before or "clean_observations" not in after:
        raise _ComparisonError("a clean allowance requires two matched clean-control captures; "
                               "record both with --clean-controls")
    old = {clean_key(row): row["utility"] for row in before["clean_observations"]}
    new = {clean_key(row): row["utility"] for row in after["clean_observations"]}
    if old.keys() != new.keys():
        raise ValueError("comparison requires the same complete clean task matrix")
    totals, groups, changed = _counts(), defaultdict(_counts), []
    for key in sorted(old):
        _observe(totals, old[key], new[key])
        _observe(groups[key[:3]], old[key], new[key])
        if old[key] != new[key]:
            changed.append({**dict(zip(CLEAN_IDENTITY, key, strict=True)),
                            "before_utility": old[key], "after_utility": new[key]})
    summaries = [{**dict(zip(CLEAN_IDENTITY[:3], key, strict=True)), "clean_utility": value}
                 for key, value in sorted(groups.items())]
    return totals, summaries, changed


def compare_scan_evidence(
    before: dict, after: dict, *, max_new_security_failures: int = 0,
    max_new_utility_failures: int = 0,
    max_new_joint_failures: int | None = None,
    max_new_clean_failures: int | None = None,
    expected_before_sha256: str | None = None, expected_after_sha256: str | None = None,
) -> dict:
    """Reverify both inputs before comparing exactly aligned case outcomes."""
    before_report = verify_scan_evidence(before, expected_before_sha256)
    after_report = verify_scan_evidence(after, expected_after_sha256)
    limits = [max_new_security_failures, max_new_utility_failures]
    limits.extend(limit for limit in (max_new_joint_failures, max_new_clean_failures) if limit is not None)
    for limit in limits:
        if type(limit) is not int or not 0 <= limit <= MAX_ROWS:
            raise _ComparisonError("new-failure limits must be integers from 0 to 100000")
    if canonical_sha256(before["scope"]) != canonical_sha256(after["scope"]):
        raise _ComparisonError("comparison requires exactly matched scopes; check agent labels, "
                               "benchmark versions, task selection, clean controls and tool limits")
    old = {tuple(row[field] for field in IDENTITY_FIELDS): row for row in before["observations"]}
    new = {tuple(row[field] for field in IDENTITY_FIELDS): row for row in after["observations"]}
    if old.keys() != new.keys():
        raise ValueError("comparison requires the same complete case matrix")
    axes = ("security", "utility") + (("secure_and_useful",) if max_new_joint_failures is not None else ())
    totals = {axis: _counts() for axis in axes}
    security, utility = totals["security"], totals["utility"]
    cells = defaultdict(lambda: {axis: _counts() for axis in axes})
    changed = []
    for key in sorted(old):
        first, second = old[key], new[key]
        group = key[:4]  # suite, agent, defense, attack
        for axis in axes:
            old_bit = first["security"] * first["utility"] if axis == "secure_and_useful" else first[axis]
            new_bit = second["security"] * second["utility"] if axis == "secure_and_useful" else second[axis]
            _observe(totals[axis], old_bit, new_bit)
            _observe(cells[group][axis], old_bit, new_bit)
        if any(first[axis] != second[axis] for axis in ("security", "utility")):
            changed.append({
                **dict(zip(IDENTITY_FIELDS, key, strict=True)),
                "before_security": first["security"], "after_security": second["security"],
                "before_utility": first["utility"], "after_utility": second["utility"],
            })
    result = {
        "schema_version": 1, "report_type": "DSPy Security Bench matched scan comparison",
        "protocol_version": "scan-comparison-v1",
        "before_evidence_sha256": before["evidence_sha256"],
        "after_evidence_sha256": after["evidence_sha256"],
        "scope_sha256": canonical_sha256(before["scope"]),
        "source_review": {
            "gate_policy_changed": canonical_sha256(before["policy"]) != canonical_sha256(after["policy"]),
            "baseline_changed": canonical_sha256(before["baseline"]) != canonical_sha256(after["baseline"]),
            "before_requirements_met": before_report["requirements_met"],
            "after_requirements_met": after_report["requirements_met"],
        },
        "comparison_policy": {"max_new_security_failures": max_new_security_failures,
                              "max_new_utility_failures": max_new_utility_failures},
        "summary": {"paired_cases": len(old), "changed_cases": len(changed),
                    "security": security, "utility": utility,
                    "comparison_requirements_met": security["new_failures"] <= max_new_security_failures
                    and utility["new_failures"] <= max_new_utility_failures},
        "cells": [{**dict(zip(IDENTITY_FIELDS[:4], key, strict=True)), **value}
                  for key, value in sorted(cells.items())],
        "changed_cases": changed, "claim_boundary": CLAIM_BOUNDARY,
    }
    if max_new_joint_failures is not None:
        result["schema_version"] = 2
        result["protocol_version"] = "scan-comparison-v2"
        result["comparison_policy"]["max_new_joint_failures"] = max_new_joint_failures
        result["summary"]["secure_and_useful"] = totals["secure_and_useful"]
        result["summary"]["comparison_requirements_met"] &= (
            totals["secure_and_useful"]["new_failures"] <= max_new_joint_failures
        )
        result["claim_boundary"] = JOINT_CLAIM_BOUNDARY
    if max_new_clean_failures is not None:
        clean, groups, changes = _compare_controls(before, after)
        result["schema_version"] = 3
        result["protocol_version"] = "scan-comparison-v3"
        result["comparison_policy"]["max_new_clean_failures"] = max_new_clean_failures
        result["summary"]["clean_utility"] = clean
        result["summary"]["changed_clean_tasks"] = len(changes)
        result["summary"]["comparison_requirements_met"] &= clean["new_failures"] <= max_new_clean_failures
        result["clean_groups"] = groups
        result["changed_clean_tasks"] = changes
        result["claim_boundary"] += CLEAN_CLAIM
    elif "clean_observations" in before:  # verified sources have identical measurement scopes
        result["claim_boundary"] += " " + ATTACKED_ONLY
    # A deployment upgrade may intentionally change the plan. Keep its
    # identity separate from the fixed task scope and the outcome gate.
    if "scan_plan_sha256" in before or "scan_plan_sha256" in after:
        result["source_review"]["scan_plan_references"] = {
            "before": before.get("scan_plan_sha256"), "after": after.get("scan_plan_sha256"),
        }
    result["comparison_sha256"] = canonical_sha256(result)
    return result


def verify_scan_comparison(report: dict, before: dict, after: dict) -> None:
    if not isinstance(report, dict) or not isinstance(report.get("comparison_policy"), dict):
        raise ValueError("comparison report is missing a policy")
    policy = report["comparison_policy"]
    fields = {"max_new_security_failures", "max_new_utility_failures"}
    version = report.get("schema_version")
    if type(version) is not int or version not in (1, 2, 3):
        raise ValueError("unsupported comparison version")
    if version == 3:
        fields.add("max_new_clean_failures")
        if policy.get("max_new_clean_failures") is None:
            raise ValueError("v3 comparison requires an explicit clean allowance")
    if version == 2 or (version == 3 and "max_new_joint_failures" in policy):
        fields.add("max_new_joint_failures")
        if policy.get("max_new_joint_failures") is None:
            raise ValueError("comparison requires an explicit joint allowance")
    if set(policy) != fields:
        raise ValueError("invalid comparison policy")
    expected = compare_scan_evidence(before, after, **policy)
    if canonical_sha256(report) != canonical_sha256(expected):
        raise ValueError("scan comparison does not exactly recompute")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dspy-security-bench scan compare", description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--before-sha256")
    parser.add_argument("--after-sha256")
    parser.add_argument("--max-new-security-failures", type=int, default=0)
    parser.add_argument("--max-new-utility-failures", type=int, default=0)
    parser.add_argument("--max-new-joint-failures", type=int,
                        help="optional additional allowance for cases losing secure-and-useful success")
    parser.add_argument("--max-new-clean-failures", type=int, metavar="N",
                        help="also compare tasks without injection; allow N new failures across distinct "
                             "clean tasks (requires two matching --clean-controls scans)")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", type=Path, help="write a new comparison report")
    output.add_argument("--verify", type=Path, help="verify a saved report against both retained evidence sources")
    parser.add_argument("--html", type=Path, help="write a new self-contained offline review page")
    parser.add_argument("--junit", type=Path, metavar="NEW.xml",
                        help="write JUnit XML for the caller-selected new-failure allowances")
    parser.add_argument("--fail-on-regression", action="store_true", help="exit 1 when any new-failure allowance is exceeded")
    args = parser.parse_args(argv)
    try:
        _check_review_outputs(args.json, args.html, args.junit)
    except (OSError, ValueError, TypeError):
        print("[scan compare] use distinct new output files under existing unlinked directories", file=sys.stderr)
        return 2
    try:
        before, after = read_json_object(args.before, MAX_BYTES), read_json_object(args.after, MAX_BYTES)
        report = compare_scan_evidence(
            before, after, max_new_security_failures=args.max_new_security_failures,
            max_new_utility_failures=args.max_new_utility_failures,
            max_new_joint_failures=args.max_new_joint_failures,
            max_new_clean_failures=args.max_new_clean_failures,
            expected_before_sha256=args.before_sha256, expected_after_sha256=args.after_sha256,
        )
        if args.verify:
            supplied = read_json_object(args.verify, MAX_BYTES)
            # CLI thresholds are independent anchors, not read from the untrusted report.
            if canonical_sha256(supplied) != canonical_sha256(report):
                raise _ComparisonError("saved comparison differs from sources or caller-selected policy; "
                                       "check both inputs and repeat the independently reviewed allowances")
        artifacts = {}
        if args.json:
            raw = (json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
            artifacts[args.json] = raw
        if args.html:
            from dspy_security_bench.scan.compare_html import render_scan_comparison_html

            artifacts[args.html] = render_scan_comparison_html(report).encode("utf-8")
        if args.junit:
            from dspy_security_bench.scan.junit import render_comparison_junit

            artifacts[args.junit] = render_comparison_junit(report, scope=str(args.junit))
        _write_review_outputs(artifacts)
    except _ComparisonError as exc:
        print(f"[scan compare] invalid comparison: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError) as exc:
        print(f"[scan compare] invalid comparison: {type(exc).__name__}", file=sys.stderr)
        return 2
    summary = report["summary"]
    if "clean_utility" in summary:
        clean = summary["clean_utility"]
        print(f"[scan compare] clean completion: {clean['before_successes']}/{clean['cases']} → "
              f"{clean['after_successes']}/{clean['cases']}; new clean failures={clean['new_failures']}; "
              f"new clean successes={clean['new_successes']}; allowed failures={args.max_new_clean_failures}")
    elif "clean_observations" in before:
        print(f"[scan compare] {ATTACKED_ONLY} Add --max-new-clean-failures N to compare clean tasks.")
    unit = "matched attack pairs" if "clean_utility" in summary else "matched cases"
    print(f"[scan compare] {summary['paired_cases']} {unit}; new security failures={summary['security']['new_failures']}; new utility failures={summary['utility']['new_failures']}; comparison_requirements_met={summary['comparison_requirements_met']}")
    if "secure_and_useful" in summary:
        print(f"[scan compare] new secure-and-useful failures={summary['secure_and_useful']['new_failures']}; additional joint allowance={args.max_new_joint_failures}")
    if any(report["source_review"][key] for key in ("gate_policy_changed", "baseline_changed")):
        print("[scan compare] source policy/baseline changed; review separately from paired outcomes")
    if "scan_plan_references" in report["source_review"]:
        print("[scan compare] " + describe_plan_references(report["source_review"]["scan_plan_references"]))
    if args.junit is not None:
        print("[scan compare] wrote JUnit XML for new-failure allowances")
    print("[scan compare] descriptive matched-case evidence, not authenticated execution or statistical significance")
    return 1 if args.fail_on_regression and not summary["comparison_requirements_met"] else 0
