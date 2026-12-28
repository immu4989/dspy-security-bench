"""Offline, fixed-scope repeated-trial accounting from retained scan evidence."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

from dspy_security_bench.jsonio import (
    canonical_sha256,
    decode_json_object,
    read_json_object,
    read_json_snapshot,
    read_regular_bytes,
)
from dspy_security_bench.outputio import check_new_path, write_new_file
from dspy_security_bench.scan.evidence import (
    IDENTITY_FIELDS,
    MAX_BYTES,
    MAX_ROWS,
    _check_review_outputs,
    _write_review_outputs,
    declared_clean_keys,
    expected_observation_keys,
    required_row_bytes,
    verify_scan_evidence,
)
from dspy_security_bench.scan.outcomes import CLEAN_IDENTITY, MATCHED_PROTOCOLS, clean_key

MAX_TRIALS = 100
AXES = ("security", "utility", "secure_and_useful")
CLAIM_BOUNDARY = (
    "Descriptive repeated observations on a declared fixed matrix, not independent trials, "
    "a population estimate, confidence interval, pass-at-k estimate, causal effect, or approval. "
    "Rates condition on complete trials; missing runs and execution errors are not successes "
    "or measured failures. Every planned trial remains visible. Identical evidence digests "
    "can reflect identical outcomes or replay; neither independence nor distinct execution "
    "is established. Plan pins establish identity, not when a plan was made or execution "
    "authenticity. Truth, completeness outside the plan, and unreported attempts cannot be "
    "verified. Review identifiers before sharing; retain source evidence and provenance."
)
ATTACKED_ONLY = (
    "Study rates, case counts and variability cover only outcomes under attack. "
    "Clean controls are verified in each complete source but are not pooled or gated. "
    "Review individual sources with scan verify."
)
CLEAN_BOUNDARY = (
    "Clean completion counts each user task once per suite, agent, defense and complete trial. "
    "Clean consistency is the fraction of those distinct tasks completed in every planned trial "
    "and is unavailable while any trial is missing or errored. It is not an estimated probability. "
    "A configured consistency floor is additional to all original scan requirements."
)


class _StudyOptionError(ValueError):
    """Only fixed public guidance; never include labels or source paths."""


def has_clean_controls(plan: dict) -> bool:
    """Read the validated scope, even when no trial has complete evidence."""
    return plan["scope"]["measurement_protocol"] in MATCHED_PROTOCOLS


def study_boundary(plan: dict, base: str) -> str:
    if plan.get("include_clean_controls"):
        return base + " " + CLEAN_BOUNDARY
    return base + " " + ATTACKED_ONLY if has_clean_controls(plan) else base


def _identifier(value) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value) is not None


def _digest(value) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def validate_study_plan(plan: dict, expected_sha256: str | None = None) -> set[tuple[str, ...]]:
    fields = {"schema_version", "protocol_version", "study_id", "scope", "policy_sha256",
              "baseline_sha256", "trial_ids", "plan_sha256"}
    version = plan.get("schema_version") if isinstance(plan, dict) else None
    if type(version) is not int or version not in (1, 2):
        raise ValueError("invalid scan study plan")
    if "scan_plan_sha256" in plan:
        fields.add("scan_plan_sha256")
        if not _digest(plan["scan_plan_sha256"]):
            raise _StudyOptionError("scan_plan_sha256 must be a lowercase SHA-256 digest")
    if version == 2:
        fields.update(("include_clean_controls", "min_clean_consistency"))
    if (set(plan) != fields or plan["protocol_version"] != f"scan-study-plan-v{version}"
            or not _identifier(plan["study_id"])):
        raise ValueError("invalid scan study plan")
    if version == 2:
        floor = plan["min_clean_consistency"]
        if plan["include_clean_controls"] is not True:
            raise ValueError("a v2 study must include clean controls")
        if floor is not None and (type(floor) not in (float, int) or not 0 <= floor <= 1):
            raise _StudyOptionError("clean consistency must be a number between 0 and 1")
    trials = plan["trial_ids"]
    if (not isinstance(trials, list) or not 2 <= len(trials) <= MAX_TRIALS
            or not all(_identifier(item) for item in trials) or len(set(trials)) != len(trials)):
        raise ValueError("study requires 2 to 100 unique bounded trial IDs")
    if not all(_digest(plan[key]) for key in ("policy_sha256", "baseline_sha256", "plan_sha256")):
        raise ValueError("study plan digests must be lowercase SHA-256")
    if canonical_sha256({k: v for k, v in plan.items() if k != "plan_sha256"}) != plan["plan_sha256"]:
        raise ValueError("study plan digest does not recompute")
    if expected_sha256 is not None and (not _digest(expected_sha256) or expected_sha256 != plan["plan_sha256"]):
        if expected_sha256 == plan.get("scan_plan_sha256"):
            raise _StudyOptionError("study commands require the study plan_sha256, not the scan preflight digest")
        raise ValueError("study plan differs from the independently retained pin")
    keys = expected_observation_keys(plan["scope"])
    planned = len(keys) * len(trials)
    if version == 2:
        if not has_clean_controls(plan):
            raise _StudyOptionError("clean studies require a pilot and trials captured with scan --clean-controls")
        tasks = sum(len(suite["user_task_ids"]) for suite in plan["scope"]["suites"])
        planned += tasks * len(plan["scope"]["defenses"]) * len(trials)
    if planned > MAX_ROWS:
        raise ValueError("study exceeds 100000 planned case-trial observations")
    if version == 2 and required_row_bytes(plan["scope"], keys, compact=True) * len(trials) > MAX_BYTES:
        raise _StudyOptionError("required clean and attacked rows exceed the 50 MB combined source limit; "
                                "shorten labels or reduce tasks or trials before collecting evidence")
    return keys


def build_study_plan(evidence: dict, study_id: str, trial_count: int, *,
                     include_clean_controls: bool = False, min_clean_consistency: float | None = None) -> dict:
    verify_scan_evidence(evidence)
    if type(include_clean_controls) is not bool:
        raise ValueError("include_clean_controls must be boolean")
    if min_clean_consistency is not None and not include_clean_controls:
        raise _StudyOptionError("--min-clean-consistency requires --include-clean-controls")
    if type(trial_count) is not int or not 2 <= trial_count <= MAX_TRIALS:
        raise ValueError("study requires 2 to 100 trials")
    plan = {"schema_version": 1, "protocol_version": "scan-study-plan-v1", "study_id": study_id,
            "scope": json.loads(json.dumps(evidence["scope"])),
            "policy_sha256": canonical_sha256(evidence["policy"]),
            "baseline_sha256": canonical_sha256(evidence["baseline"]),
            "trial_ids": [f"trial-{i:03d}" for i in range(1, trial_count + 1)]}
    if "scan_plan_sha256" in evidence:
        plan["scan_plan_sha256"] = evidence["scan_plan_sha256"]
    if include_clean_controls:
        plan.update(schema_version=2, protocol_version="scan-study-plan-v2",
                    include_clean_controls=True, min_clean_consistency=min_clean_consistency)
    plan["plan_sha256"] = canonical_sha256(plan)
    validate_study_plan(plan)
    return plan


def _trial_index(plan: dict, trials: list) -> dict:
    if not isinstance(trials, list) or len(trials) != len(plan["trial_ids"]):
        raise ValueError("every planned trial must be declared, including missing runs")
    indexed = {}
    for trial in trials:
        if not isinstance(trial, dict):
            raise ValueError("invalid trial declaration")
        status = trial.get("status")
        fields = {"trial_id", "status"} | ({"evidence_sha256"} if status == "complete" else set())
        trial_id = trial.get("trial_id")
        if (set(trial) != fields or status not in ("complete", "missing", "execution_error")
                or not _identifier(trial_id) or trial_id not in plan["trial_ids"] or trial_id in indexed
                or (status == "complete" and not _digest(trial["evidence_sha256"]))):
            raise ValueError("invalid, unknown, or repeated trial declaration")
        indexed[trial_id] = trial
    return indexed


def _case_axis(successes: int, completed: int) -> dict:
    return {"successes": successes, "failures": completed - successes,
            "observed_trials": completed, "observed_rate": successes / completed if completed else None,
            "varied": 0 < successes < completed}


def _summary_axis(successes_by_case: list[int], completed: int) -> dict:
    observations = len(successes_by_case) * completed
    successes = sum(successes_by_case)
    return {
        "successes": successes, "failures": observations - successes,
        "observed_rate": successes / observations if observations else None,
        "cases_with_observed_failure": sum(n < completed for n in successes_by_case),
        "cases_with_varied_outcomes": sum(0 < n < completed for n in successes_by_case),
        "cases_successful_in_all_observed_trials": sum(completed > 0 and n == completed for n in successes_by_case),
    }


def _add_clean_results(report: dict, failures: dict[tuple[str, ...], list[str]]) -> None:
    """One opportunity per distinct clean task per completed trial, never per attack pair."""
    summary = report["summary"]
    completed, planned = summary["complete_trials"], summary["planned_trials"]
    tasks = []
    for key, trial_ids in sorted(failures.items()):
        tasks.append({**dict(zip(CLEAN_IDENTITY, key, strict=True)),
                      "utility": _case_axis(completed - len(trial_ids), completed),
                      "failed_trial_ids": trial_ids})
    totals = _summary_axis([task["utility"]["successes"] for task in tasks], completed)
    rate = None
    if summary["all_trials_complete"]:
        rate = totals["cases_successful_in_all_observed_trials"] / len(tasks)
    floor = report["plan"]["min_clean_consistency"]
    met = None if floor is None or rate is None else rate >= floor
    summary.update(clean_tasks_per_trial=len(tasks), planned_clean_observations=planned * len(tasks),
                   observed_clean_observations=completed * len(tasks), clean_utility=totals,
                   clean_consistency_rate=rate, clean_consistency_requirement_met=met)
    if floor is not None:
        summary["study_requirements_met"] &= met is True
    report["clean_tasks"] = tasks


def build_scan_study(plan: dict, trials: list, evidence_by_trial: dict,
                     expected_plan_sha256: str | None = None) -> dict:
    """Reverify every complete source; incomplete attempts stay in the denominator audit."""
    keys = validate_study_plan(plan, expected_plan_sha256)
    indexed = _trial_index(plan, trials)
    complete_ids = {key for key, value in indexed.items() if value["status"] == "complete"}
    if not isinstance(evidence_by_trial, dict) or set(evidence_by_trial) != complete_ids:
        raise ValueError("source evidence must exactly match complete trial declarations")
    counts = {key: dict.fromkeys(AXES, 0) for key in keys}
    clean_failures = ({key: [] for key in declared_clean_keys(plan["scope"])}
                      if plan.get("include_clean_controls") else None)
    sources, digest_groups = [], defaultdict(list)
    for trial_id in plan["trial_ids"]:
        trial = indexed[trial_id]
        source = dict(trial)
        if trial["status"] == "complete":
            evidence = evidence_by_trial[trial_id]
            verified = verify_scan_evidence(evidence, trial["evidence_sha256"])
            if evidence.get("scan_plan_sha256") != plan.get("scan_plan_sha256"):
                raise _StudyOptionError(
                    "scan plan mismatch: every complete trial must match the pilot's scan_plan_sha256. "
                    "Do not mix pinned and unpinned evidence; start a new study for a different scan plan."
                )
            if (canonical_sha256(evidence["scope"]) != canonical_sha256(plan["scope"])
                    or canonical_sha256(evidence["policy"]) != plan["policy_sha256"]
                    or canonical_sha256(evidence["baseline"]) != plan["baseline_sha256"]):
                raise ValueError("trial scope, policy, or baseline differs from the study plan")
            source["requirements_met"] = verified["requirements_met"]
            digest_groups[evidence["evidence_sha256"]].append(trial_id)
            if clean_failures is not None:
                # Native replay guaranteed exactly one binary row per declared control.
                for row in evidence["clean_observations"]:
                    if not row["utility"]:
                        clean_failures[clean_key(row)].append(trial_id)
            for row in evidence["observations"]:
                count = counts[tuple(row[field] for field in IDENTITY_FIELDS)]
                count["security"] += row["security"]
                count["utility"] += row["utility"]
                count["secure_and_useful"] += row["security"] * row["utility"]
        sources.append(source)
    completed = len(complete_ids)
    cases = []
    for key, count in sorted(counts.items()):
        case = dict(zip(IDENTITY_FIELDS, key, strict=True))
        for axis in AXES:
            case[axis] = _case_axis(count[axis], completed)
        cases.append(case)
    observations = completed * len(keys)
    summary = {
        "planned_trials": len(trials), "complete_trials": completed,
        "missing_trials": sum(t["status"] == "missing" for t in trials),
        "execution_error_trials": sum(t["status"] == "execution_error" for t in trials),
        "cases_per_trial": len(keys), "planned_observations": len(keys) * len(trials),
        "observed_observations": observations,
        "all_trials_complete": completed == len(trials),
        "completed_trials_meeting_requirements": sum(t.get("requirements_met", False) for t in sources),
        "study_requirements_met": completed == len(trials) and all(t["requirements_met"] for t in sources),
    }
    for axis in AXES:
        summary[axis] = _summary_axis([count[axis] for count in counts.values()], completed)
    version = plan["schema_version"]
    report = {
        "schema_version": version, "protocol_version": f"scan-study-v{version}",
        "report_type": "DSPy Security Bench fixed-scope scan study", "plan": plan,
        "trials": sources, "summary": summary, "cases": cases,
        "repeated_evidence_groups": [{"evidence_sha256": digest, "trial_ids": ids}
                                     for digest, ids in sorted(digest_groups.items()) if len(ids) > 1],
        "claim_boundary": study_boundary(plan, CLAIM_BOUNDARY),
    }
    if clean_failures is not None:
        _add_clean_results(report, clean_failures)
    report["study_sha256"] = canonical_sha256(report)
    return report


def verify_scan_study(report: dict, plan: dict, trials: list, evidence_by_trial: dict,
                      expected_plan_sha256: str | None = None) -> None:
    expected = build_scan_study(plan, trials, evidence_by_trial, expected_plan_sha256)
    if canonical_sha256(report) != canonical_sha256(expected):
        raise ValueError("scan study does not exactly recompute from retained inputs")


def _local_source(parent: Path, name: str) -> Path:
    if (not isinstance(name, str) or not name or len(name) > 1024 or "\\" in name
            or ":" in name or any(part in ("", ".", "..") for part in name.split("/"))):
        raise ValueError("study source paths must be relative files beneath the manifest directory")
    path = parent
    for part in name.split("/"):
        path = path / part
        if path.is_symlink():
            raise ValueError("study source paths must not traverse symbolic links")
    if not path.is_file():
        raise ValueError("a complete trial must reference a retained regular source file")
    return path


def load_study_manifest(path: Path, expected_plan_sha256: str | None = None) -> tuple[dict, list, dict]:
    manifest = read_json_object(path, MAX_BYTES)
    return _load_manifest_document(manifest, path.resolve().parent, expected_plan_sha256)


def _load_manifest_document(manifest: dict, parent: Path,
                            expected_plan_sha256: str | None = None) -> tuple[dict, list, dict]:
    if (set(manifest) != {"schema_version", "plan", "trials"}
            or type(manifest["schema_version"]) is not int):
        raise ValueError("invalid study manifest")
    plan = manifest["plan"]
    validate_study_plan(plan, expected_plan_sha256)
    if manifest["schema_version"] != plan["schema_version"]:
        raise ValueError("manifest version must match the study plan")
    declared = manifest["trials"]
    if not isinstance(declared, list) or len(declared) > MAX_TRIALS:
        raise ValueError("invalid study manifest trials")
    trials, paths = [], {}
    for item in declared:
        if not isinstance(item, dict):
            raise ValueError("invalid study manifest trial")
        trial = dict(item)
        if trial.get("status") == "complete":
            if "evidence" not in trial:
                raise ValueError("complete trial is missing its source reference")
            paths[trial.get("trial_id")] = _local_source(parent, trial.pop("evidence"))
        trials.append(trial)
    _trial_index(plan, trials)
    remaining, evidence = MAX_BYTES, {}
    for trial_id, source in paths.items():
        raw = read_regular_bytes(source, remaining)
        if len(raw) > remaining:
            raise ValueError("study sources exceed the combined 50 MB limit")
        evidence[trial_id] = decode_json_object(raw, remaining)
        remaining -= len(raw)
    return plan, trials, evidence


def record_study_trial(path: Path, trial_id: str, status: str, evidence_path: str | None = None,
                       expected_plan_sha256: str | None = None) -> dict:
    """Build a new manifest revision without replacing any recorded attempt.

    Complete inputs are replayed, not executed. The caller must retain the new
    manifest alongside the original so relative source references remain fixed.
    """
    manifest = read_json_object(path, MAX_BYTES)
    parent = path.resolve().parent
    plan, trials, sources = _load_manifest_document(manifest, parent, expected_plan_sha256)
    build_scan_study(plan, trials, sources, expected_plan_sha256)
    if status not in ("complete", "execution_error") or not _identifier(trial_id):
        raise ValueError("record requires a planned trial and complete or execution_error status")
    if (status == "complete") != (evidence_path is not None):
        raise ValueError("only complete trials require a source evidence path")
    selected = next((trial for trial in manifest["trials"] if trial["trial_id"] == trial_id), None)
    if selected is None or selected["status"] != "missing":
        raise ValueError("record can only fill a planned missing trial; recorded attempts cannot be replaced")
    selected["status"] = status
    if status == "complete":
        source = read_json_object(_local_source(parent, evidence_path), MAX_BYTES)
        verify_scan_evidence(source)
        selected.update(evidence=evidence_path, evidence_sha256=source["evidence_sha256"])
    # Recheck the combined byte limit and every retained source against the
    # unchanged plan, including the just-added source's retained digest.
    plan, trials, sources = _load_manifest_document(manifest, parent, expected_plan_sha256)
    build_scan_study(plan, trials, sources, expected_plan_sha256)
    return manifest


def describe_controls(plan: dict, summary: dict | None = None) -> str:
    if not plan.get("include_clean_controls"):
        return ATTACKED_ONLY
    floor = plan["min_clean_consistency"]
    policy = "no consistency minimum" if floor is None else f"minimum={floor}"
    if summary is None:
        return f"Clean task consistency included; {policy}. Every planned trial must complete."
    if floor is not None:
        met = summary["clean_consistency_requirement_met"]
        decision = "not evaluated" if met is None else "met" if met else "unmet"
        policy += f" ({decision})"
    result = summary["clean_utility"]
    count = summary["clean_tasks_per_trial"]
    consistent = (f"{result['cases_successful_in_all_observed_trials']}/{count}"
                  if summary["all_trials_complete"] else "unavailable (incomplete study)")
    observed = summary["observed_clean_observations"]
    successes = f"{result['successes']}/{observed}" if observed else "unavailable (no complete trials)"
    varied = (str(result["cases_with_varied_outcomes"]) if summary["complete_trials"] >= 2
              else "unavailable (fewer than two complete trials)")
    return (f"Clean task completion={successes}; varied tasks={varied}; "
            f"completed in every planned trial={consistent}; {policy}.")


def _write_study_outputs(report: dict, *, json_path: Path | None = None,
                         html: Path | None = None, junit: Path | None = None) -> None:
    """Render and bound every requested artifact before creating any files."""
    artifacts = {}
    if json_path is not None:
        artifacts[json_path] = (json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    if html is not None:
        from dspy_security_bench.scan.study_html import render_scan_study_html

        artifacts[html] = render_scan_study_html(report).encode("utf-8")
    if junit is not None:
        from dspy_security_bench.scan.junit import render_study_junit

        artifacts[junit] = render_study_junit(report, scope=str(junit))
    _write_review_outputs(artifacts)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "reliability":
        from dspy_security_bench.scan.study_reliability import main as reliability_main

        return reliability_main(argv[1:])
    if argv and argv[0] == "compare":
        from dspy_security_bench.scan.study_compare import main as comparison_main

        return comparison_main(argv[1:])
    if argv and argv[0] in ("bundle", "verify-bundle"):
        from dspy_security_bench.scan.study_bundle import main as bundle_main

        return bundle_main(argv)
    parser = argparse.ArgumentParser(prog="dspy-security-bench scan study", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("bundle", help="export a self-contained, source-verified study bundle")
    commands.add_parser("verify-bundle", help="recompute a portable bundle without original paths")
    commands.add_parser("compare", help="find case-level declines between two retained study bundles")
    commands.add_parser("reliability", help="count clean and secure task successes across entire trials")
    demo = commands.add_parser("demo", help="write a fictional no-model study walkthrough")
    demo.add_argument("--out", type=Path, required=True, help="new directory beneath an existing parent")
    example = demo.add_mutually_exclusive_group()
    example.add_argument("--include-clean-controls", action="store_true",
                         help="show how two identical completion rates can hide inconsistent clean tasks")
    example.add_argument("--compare", action="store_true",
                         help="show a repeated upgrade where unchanged totals hide a newly failing task")
    example.add_argument("--reliability", action="store_true",
                         help="see how equal scores can hide tasks that never succeed in a full trial")
    init = commands.add_parser("init", help="derive an unexecuted fixed-scope plan from verified pilot evidence")
    init.add_argument("evidence", type=Path)
    init.add_argument("--study-id", required=True)
    init.add_argument("--trials", type=int, default=3)
    init.add_argument("--include-clean-controls", action="store_true",
                      help="track task completion without injections in matched clean-control captures")
    init.add_argument("--min-clean-consistency", type=float, metavar="RATE",
                      help="require this fraction of distinct clean tasks to succeed in every planned trial "
                           "(0 to 1; requires --include-clean-controls)")
    init.add_argument("--out", type=Path, required=True, help="new manifest file; all trials initially missing")
    record = commands.add_parser("record", help="record one missing trial in a new manifest revision")
    record.add_argument("manifest", type=Path)
    record.add_argument("--trial", required=True)
    record.add_argument("--status", choices=("complete", "execution_error"), required=True)
    record.add_argument("--evidence", help="relative source path beneath the manifest directory; complete only")
    record.add_argument("--expected-plan-sha256")
    record.add_argument("--out", type=Path, required=True, help="new manifest alongside the original")
    review = commands.add_parser("review", help="recompute a repeated study without model calls")
    review.add_argument("manifest", type=Path)
    review.add_argument("--expected-plan-sha256")
    output = review.add_mutually_exclusive_group()
    output.add_argument("--json", type=Path, help="new report file")
    output.add_argument("--verify", type=Path, help="retained report to recompute")
    review.add_argument("--html", type=Path, help="new self-contained offline review page")
    review.add_argument("--junit", type=Path, metavar="NEW.xml", help="new JUnit XML of verified study requirements")
    review.add_argument("--fail-on-shortfalls", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            from dspy_security_bench.scan.study_demo import (
                build_clean_study_demo_artifacts,
                build_study_demo_artifacts,
            )

            if args.reliability:
                from dspy_security_bench.scan.study_reliability_demo import (
                    build_study_reliability_demo_artifacts,
                )

                artifacts = build_study_reliability_demo_artifacts()
            elif args.compare:
                from dspy_security_bench.scan.study_compare_demo import (
                    build_study_comparison_demo_artifacts,
                )

                artifacts = build_study_comparison_demo_artifacts()
            else:
                artifacts = build_clean_study_demo_artifacts() if args.include_clean_controls else build_study_demo_artifacts()
            check_new_path(args.out).mkdir(mode=0o700)
            for name, content in artifacts.items():
                write_new_file(args.out / name, content.encode("utf-8"))
            print("[scan study] fictional teaching files created; open review.html. No model was executed.")
            return 0
        if args.command == "review":
            _check_review_outputs(args.json, args.html, args.junit)
        else:
            check_new_path(args.out)
        if args.command == "record":
            if args.out.parent.resolve() != args.manifest.resolve().parent:
                raise ValueError("recorded manifest must stay alongside its original source references")
            report = record_study_trial(args.manifest, args.trial, args.status, args.evidence,
                                        args.expected_plan_sha256)
        elif args.command == "init":
            raw_pilot, pilot = read_json_snapshot(args.evidence, MAX_BYTES)
            plan = build_study_plan(pilot, args.study_id, args.trials,
                                    include_clean_controls=args.include_clean_controls,
                                    min_clean_consistency=args.min_clean_consistency)
            if args.include_clean_controls and len(raw_pilot) * args.trials > MAX_BYTES:
                print("[scan study] warning: trials the size of this pilot would exceed the 50 MB "
                      "combined source limit; review the scope and file sizes before collection", file=sys.stderr)
            report = {"schema_version": plan["schema_version"], "plan": plan,
                      "trials": [{"trial_id": name, "status": "missing"} for name in plan["trial_ids"]]}
        else:
            plan, trials, evidence = load_study_manifest(args.manifest, args.expected_plan_sha256)
            report = build_scan_study(plan, trials, evidence, args.expected_plan_sha256)
            if args.verify:
                if canonical_sha256(read_json_object(args.verify, MAX_BYTES)) != canonical_sha256(report):
                    raise ValueError("saved study differs from the retained inputs and plan")
        if args.command == "review":
            _write_study_outputs(report, json_path=args.json, html=args.html, junit=args.junit)
        else:
            _write_study_outputs(report, json_path=args.out)
    except _StudyOptionError as exc:
        print(f"[scan study] {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError) as exc:
        print(f"[scan study] invalid input or output ({type(exc).__name__}); no successful review", file=sys.stderr)
        return 2
    if has_clean_controls(report["plan"]):
        print(f"[scan study] {describe_controls(report['plan'], report.get('summary'))}")
    if args.command == "record":
        print("[scan study] new manifest revision recorded; original retained. No model was executed; "
              "status declarations do not prove execution authenticity.")
        return 0
    if args.command == "init":
        print(f"[scan study] unexecuted plan {plan['plan_sha256']}; retain independently before collecting trials")
        if "scan_plan_sha256" in plan:
            print(f"[scan study] required scan preflight digest for each trial: {plan['scan_plan_sha256']}")
        return 0
    summary = report["summary"]
    print(f"[scan study] {summary['complete_trials']}/{summary['planned_trials']} complete; "
          f"missing={summary['missing_trials']}; execution_errors={summary['execution_error_trials']}; "
          f"requirements_met={summary['study_requirements_met']}")
    print("[scan study] descriptive complete-trial outcomes only; no execution authenticity or independence established")
    return 1 if args.fail_on_shortfalls and not summary["study_requirements_met"] else 0
