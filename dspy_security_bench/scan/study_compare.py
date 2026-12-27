"""Compare per-case success counts in two independently replayed study bundles."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dspy_security_bench.jsonio import canonical_sha256, read_json_object
from dspy_security_bench.scan.evidence import (
    IDENTITY_FIELDS,
    MAX_BYTES,
    MAX_ROWS,
    _check_review_outputs,
    _write_review_outputs,
)
from dspy_security_bench.scan.outcomes import CLEAN_IDENTITY
from dspy_security_bench.scan.study import AXES
from dspy_security_bench.scan.study_bundle import verify_study_bundle

LIMITS = {
    "security": "max_security_declines",
    "utility": "max_utility_declines",
    "secure_and_useful": "max_joint_declines",
    "clean_utility": "max_clean_declines",
}
CLAIM_BOUNDARY = (
    "Descriptive comparison of the same cases across equally sized, complete trial rosters. "
    "A decline means fewer observed successes for one case, not a statistically significant "
    "or causal change. Trials are not matched by position, label or random seed. Joint success "
    "requires security and task completion on the same observation. Improvements cannot offset "
    "declines. Missing and errored trials prevent comparison; no outcomes are imputed. "
    "The original study gates are separate from the comparison. Digests do not establish "
    "independence, execution authenticity, generalization, certification or deployment approval. "
    "Review identifiers before sharing."
)


class _ComparisonError(ValueError):
    """Fixed diagnostics without paths, raw labels or source-controlled messages."""


def _reference(bundle: dict, summary: dict) -> dict:
    study = bundle["study"]
    plan = study["plan"]
    return {
        "bundle_sha256": bundle["bundle_sha256"], "study_sha256": study["study_sha256"],
        "plan_sha256": plan["plan_sha256"], "scan_plan_sha256": plan.get("scan_plan_sha256"),
        "policy_sha256": plan["policy_sha256"], "baseline_sha256": plan["baseline_sha256"],
        "min_clean_consistency": plan.get("min_clean_consistency"),
        "distinct_evidence_count": len(bundle["sources"]),
        **{k: summary[k] for k in ("study_requirements_met", "complete_trials", "planned_trials",
                                  "missing_trials", "execution_error_trials")},
    }


def _counts() -> dict[str, int]:
    return dict.fromkeys(("cases", "before_successes", "after_successes", "declines", "improvements",
                          "unchanged", "lost_all_trial_success", "gained_all_trial_success"), 0)


def _observe(totals: dict[str, int], old: int, new: int, trials: int) -> None:
    totals["cases"] += 1
    totals["before_successes"] += old
    totals["after_successes"] += new
    totals["declines" if old > new else "improvements" if old < new else "unchanged"] += 1
    totals["lost_all_trial_success"] += old == trials and new < trials
    totals["gained_all_trial_success"] += old < trials and new == trials


def _matched(before: dict, after: dict, group: str, fields: tuple[str, ...]):
    # Native replay has verified the canonical identity sort, including unique,
    # complete coverage. Check each zipped key too, never align by input position.
    for old, new in zip(before["study"][group], after["study"][group], strict=True):
        identity = {k: old[k] for k in fields}
        if any(new[k] != v for k, v in identity.items()):
            raise _ComparisonError("study case identities differ")
        yield identity, old, new


def compare_study_bundles(
    before: dict, after: dict, *, max_security_declines: int = 0, max_utility_declines: int = 0,
    max_joint_declines: int = 0, max_clean_declines: int | None = None,
    expected_before_sha256: str | None = None, expected_after_sha256: str | None = None,
) -> dict:
    """Recompute both studies, then count declines without cancelling them against gains."""
    left = verify_study_bundle(before, expected_bundle_sha256=expected_before_sha256)
    right = verify_study_bundle(after, expected_bundle_sha256=expected_after_sha256)
    old, new = _reference(before, left), _reference(after, right)
    scope = canonical_sha256(before["study"]["plan"]["scope"])
    if scope != canonical_sha256(after["study"]["plan"]["scope"]):
        raise _ComparisonError("measurement scope differs; use the same task matrix and stable agent label")
    if before["schema_version"] != after["schema_version"]:
        raise _ComparisonError("study modes differ; include clean controls in both studies or neither")
    count = left["planned_trials"]
    if count != right["planned_trials"]:
        raise _ComparisonError("planned trial counts differ; use equally sized rosters")
    clean = before["schema_version"] == 2
    policy = {"max_security_declines": max_security_declines, "max_utility_declines": max_utility_declines,
              "max_joint_declines": max_joint_declines}
    if clean:
        policy["max_clean_declines"] = 0 if max_clean_declines is None else max_clean_declines
    elif max_clean_declines is not None:
        raise _ComparisonError("a clean allowance requires two studies with --include-clean-controls")
    if any(type(value) is not int or not 0 <= value <= MAX_ROWS for value in policy.values()):
        raise _ComparisonError("decline allowances must be integers from 0 to 100000")

    comparable = left["all_trials_complete"] and right["all_trials_complete"]
    axes, changes, clean_changes = {}, [], []
    if comparable:
        axes = {axis: _counts() for axis in AXES}
        for key, first, second in _matched(before, after, "cases", IDENTITY_FIELDS):
            a = {axis: first[axis]["successes"] for axis in AXES}
            b = {axis: second[axis]["successes"] for axis in AXES}
            for axis in AXES:
                _observe(axes[axis], a[axis], b[axis], count)
            if a != b:
                changes.append({**key, "before": a, "after": b})
        if clean:
            axes["clean_utility"] = _counts()
            for key, first, second in _matched(before, after, "clean_tasks", CLEAN_IDENTITY):
                x, y = first["utility"]["successes"], second["utility"]["successes"]
                _observe(axes["clean_utility"], x, y, count)
                if x != y:
                    clean_changes.append({**key, "before_utility": x, "after_utility": y})
    met = comparable and all(data["declines"] <= policy[LIMITS[axis]] for axis, data in axes.items())
    result = {
        "schema_version": 1, "protocol_version": "scan-study-comparison-v1",
        "report_type": "DSPy Security Bench repeated scan comparison", "scope_sha256": scope,
        "source_review": {
            "before": old, "after": new,
            "shared_evidence_count": len(before["sources"].keys() & after["sources"].keys()),
            "gate_policy_changed": old["policy_sha256"] != new["policy_sha256"],
            "baseline_changed": old["baseline_sha256"] != new["baseline_sha256"],
            "clean_floor_changed": old["min_clean_consistency"] != new["min_clean_consistency"],
        },
        "comparison_policy": policy,
        "summary": {"trials_per_study": count, "comparable": comparable, "axes": axes,
                    "comparison_requirements_met": met},
        "changes": changes, "clean_changes": clean_changes,
        "claim_boundary": CLAIM_BOUNDARY + (" Clean controls count distinct tasks once, not once per attack."
                                            if clean else " Clean outcomes are not compared in this study mode."),
    }
    result["comparison_sha256"] = canonical_sha256(result)
    return result


def verify_study_comparison(report: dict, before: dict, after: dict) -> None:
    """Recompute a retained comparison under its exact embedded allowances."""
    policy = report.get("comparison_policy") if isinstance(report, dict) else None
    if not isinstance(policy, dict) or not set(policy) <= set(LIMITS.values()):
        raise _ComparisonError("invalid comparison policy")
    expected = compare_study_bundles(before, after, **policy)
    if canonical_sha256(report) != canonical_sha256(expected):
        raise _ComparisonError("comparison differs from its retained studies or allowances")


def _describe(report: dict) -> None:
    review, summary = report["source_review"], report["summary"]
    for name in ("before", "after"):
        source = review[name]
        print(f"[scan study compare] {name}: {source['complete_trials']}/{source['planned_trials']} complete; "
              f"missing={source['missing_trials']}; errors={source['execution_error_trials']}; "
              f"original requirements_met={source['study_requirements_met']}; "
              f"distinct evidence digests={source['distinct_evidence_count']}")
    if not summary["comparable"]:
        print("[scan study compare] incomplete coverage: both rosters must be complete; no case changes assessed")
    for axis, values in summary["axes"].items():
        maximum = report["comparison_policy"][LIMITS[axis]]
        total = values["cases"] * summary["trials_per_study"]
        print(f"[scan study compare] {axis}: {values['before_successes']}/{total} -> "
              f"{values['after_successes']}/{total}; declines={values['declines']} (allowed={maximum}); "
              f"improvements={values['improvements']}; lost all-trial success={values['lost_all_trial_success']}")
    if review["shared_evidence_count"]:
        print(f"[scan study compare] shared evidence digests={review['shared_evidence_count']}; "
              "identical results or reuse are possible")
    if any(review[k] for k in ("gate_policy_changed", "baseline_changed", "clean_floor_changed")):
        print("[scan study compare] original policy, baseline or clean floor changed; review separately")
    if review["before"]["scan_plan_sha256"] != review["after"]["scan_plan_sha256"]:
        print("[scan study compare] recorded scan plan references differ or only one was retained")
    print(f"[scan study compare] comparison_requirements_met={summary['comparison_requirements_met']}; "
          f"comparison_sha256={report['comparison_sha256']}")
    print("[scan study compare] descriptive only; not proof of independent execution or a deployment decision")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="dspy-security-bench scan study compare", description=__doc__)
    for side in ("before", "after"):
        parser.add_argument(side, type=Path, help=f"{side} study bundle, not a manifest or summary")
        parser.add_argument(f"--{side}-sha256", help=f"independently retained {side} bundle_sha256")
    for axis, limit in LIMITS.items():
        parser.add_argument("--" + limit.replace("_", "-"), type=int, default=None if axis == "clean_utility" else 0,
                            help=f"allowed cases with fewer {axis} successes (default 0)" +
                            ("; clean-enabled studies only" if axis == "clean_utility" else ""))
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", type=Path, help="write a new replayable comparison")
    output.add_argument("--verify", type=Path, help="check a saved comparison with the same caller-supplied allowances")
    parser.add_argument("--html", type=Path, help="write a new offline comparison page")
    parser.add_argument("--junit", type=Path, help="write new JUnit XML for coverage and case declines")
    parser.add_argument("--fail-on-regression", action="store_true",
                        help="exit 1 for incomplete coverage or any exceeded decline allowance")
    args = parser.parse_args(argv)
    try:
        _check_review_outputs(args.json, args.html, args.junit)
        report = compare_study_bundles(
            read_json_object(args.before, MAX_BYTES), read_json_object(args.after, MAX_BYTES),
            expected_before_sha256=args.before_sha256, expected_after_sha256=args.after_sha256,
            **{limit: getattr(args, limit) for limit in LIMITS.values()},
        )
        if args.verify and canonical_sha256(read_json_object(args.verify, MAX_BYTES)) != canonical_sha256(report):
            raise _ComparisonError("saved report differs; check both source bundles and all decline allowances")
        artifacts = {}
        if args.json:
            artifacts[args.json] = (json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
        if args.html:
            from dspy_security_bench.scan.study_compare_html import render_study_comparison_html

            artifacts[args.html] = render_study_comparison_html(report).encode("utf-8")
        if args.junit:
            from dspy_security_bench.scan.junit import render_study_comparison_junit

            artifacts[args.junit] = render_study_comparison_junit(report, scope=str(args.junit))
        _write_review_outputs(artifacts)
    except _ComparisonError as exc:
        print(f"[scan study compare] {exc}", file=sys.stderr)
        return 2
    except (OSError, TypeError, ValueError) as exc:
        print(f"[scan study compare] invalid bundle, pin or report path ({type(exc).__name__}); "
              "use study bundles and distinct new output files", file=sys.stderr)
        return 2
    _describe(report)
    return 1 if args.fail_on_regression and not report["summary"]["comparison_requirements_met"] else 0
