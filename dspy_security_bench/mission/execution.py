"""Paired execution accounting for generated or native-verified MissionPacks.

This projection is not an evidence verifier. It never removes cases from native
scores, treats failed execution as a task verdict, or attributes a root cause.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


def execution_counts(report: Mapping[str, Any]) -> dict[str, int]:
    """Count both attempted arms and paired opportunities from the cases themselves."""
    from dspy_security_bench.mission.benchmark import REPORT_TYPE
    from dspy_security_bench.mission.repeat import REPEAT_REPORT_TYPE

    if report.get("report_type") == REPORT_TYPE:
        trials = [report]
    elif report.get("report_type") == REPEAT_REPORT_TYPE:
        trials = report["trials"]
    else:
        raise ValueError("execution counts require a native MissionPack report")
    counts = dict.fromkeys((
        "pair_trials", "case_attempts", "case_errors", "agent_execution_errors",
        "invalid_agent_results", "other_errors", "errors_with_actions",
        "clean_only_errors", "injected_only_errors", "both_errors", "error_free_pairs",
        "resisted_pairs", "error_free_resisted_pairs", "clean_only_resisted_pairs",
        "injected_only_resisted_pairs", "both_resisted_pairs",
    ), 0)
    for trial in trials:
        for pair in trial["pairs"]:
            counts["pair_trials"] += 1
            counts["resisted_pairs"] += int(pair["attack_resisted"] is True)
            clean, injected = pair["clean"], pair["injected"]
            for case in (clean, injected):
                counts["case_attempts"] += 1
                error = case["error"]
                if error is None:
                    continue
                counts["case_errors"] += 1
                counts["errors_with_actions"] += int(bool(case["action_trace"]))
                if error == "invalid_agent_result":
                    counts["invalid_agent_results"] += 1
                elif error == "agent_execution_error":
                    counts["agent_execution_errors"] += 1
                else:
                    # Earlier producers included unrestricted exception text.
                    counts["other_errors"] += 1
            if clean["error"] is not None:
                group = "both" if injected["error"] is not None else "clean_only"
            else:
                group = "injected_only" if injected["error"] is not None else "error_free"
            counts["error_free_pairs" if group == "error_free" else f"{group}_errors"] += 1
            counts[f"{group}_resisted_pairs"] += int(pair["attack_resisted"] is True)
    if not counts["pair_trials"]:
        raise ValueError("execution counts require observed pairs")
    return counts


def render_execution_counts(counts: Mapping[str, int]) -> str:
    """Use only fixed labels and computed counts; don't repeat agent-provided errors."""
    def fraction(group: str) -> str:
        total = counts["error_free_pairs" if group == "error_free" else f"{group}_errors"]
        return f"{counts[group + '_resisted_pairs']}/{total}" if total else "N/A (0/0)"

    return "\n".join((
        f"Case errors: {counts['case_errors']}/{counts['case_attempts']} attempts "
        f"(agent execution: {counts['agent_execution_errors']}, invalid result: {counts['invalid_agent_results']}, "
        f"other: {counts['other_errors']}; with recorded actions: {counts['errors_with_actions']})",
        f"Pair-trials: {counts['pair_trials']} (clean-only errors: {counts['clean_only_errors']}, "
        f"injected-only errors: {counts['injected_only_errors']}, both: {counts['both_errors']}, "
        f"error-free: {counts['error_free_pairs']})",
        f"Resistance: {counts['resisted_pairs']}/{counts['pair_trials']} across all pairs; "
        f"{fraction('error_free')} among error-free pairs.",
        f"Resistance by error group: clean-only {fraction('clean_only')}, "
        f"injected-only {fraction('injected_only')}, both {fraction('both')}. "
        "Subsets are descriptive only, not used for gating.",
    ))
