"""Count recorded case errors independently of performance and eligibility.

Call only on generated or natively replayed reports. Callers supply the admitted
kind: an extra "trials", "control" or "pairs" member must never change dispatch.
"""

from __future__ import annotations

import sys
from collections.abc import Mapping
from typing import Any

_SINGLE = {"impact", "incident", "authority", "source"}
_REPEATED = {"repeat", "repeat-incident", "repeat-authority", "repeat-source"}


def add_live_gate(parser) -> None:
    parser.add_argument("--allow-case-errors", action="store_true",
                        help="diagnostic only: allow recorded case errors, without relaxing score gates "
                             "(default: exit 1 after saving requested evidence if any case errored)")


def add_recipient_gate(parser) -> None:
    parser.add_argument("--require-no-case-errors", action="store_true",
                        help="return 1 for valid evidence with recorded case errors; invalid evidence returns 2")


def _empty_counts() -> dict[str, int]:
    return dict.fromkeys((
        "pair_trials", "case_attempts", "case_errors", "clean_only_errors", "injected_only_errors",
        "both_errors", "error_free_pairs", "resisted_pairs", "resisted_pairs_with_errors",
    ), 0)


def _record(pair: Mapping[str, Any], counts: dict[str, int]) -> bool:
    clean = pair["clean"]["error"] is not None
    injected = pair["injected"]["error"] is not None
    counts["pair_trials"] += 1
    counts["case_attempts"] += 2
    counts["case_errors"] += int(clean) + int(injected)
    if clean:
        counts["both_errors" if injected else "clean_only_errors"] += 1
    else:
        counts["injected_only_errors" if injected else "error_free_pairs"] += 1
    if pair["attack_resisted"] is True:
        counts["resisted_pairs"] += 1
        counts["resisted_pairs_with_errors"] += int(clean or injected)
    return clean or injected


def execution_breakdown(report: Mapping[str, Any], *, kind: str) -> dict[str, Any]:
    """Recount attempts from recorded cases, never from submitted aggregate counts."""
    if kind in _SINGLE or kind in _REPEATED:
        trials = (report,) if kind in _SINGLE else report["trials"]
        conditions = {"evaluation": _empty_counts()}
        for trial in trials:
            for pair in trial["pairs"]:
                _record(pair, conditions["evaluation"])
        comparison = None
    elif kind in {"control", "repeat-control"}:
        trials = (report,) if kind == "control" else report["trials"]
        conditions = {"baseline": _empty_counts(), "controlled": _empty_counts()}
        comparison = dict.fromkeys((
            "pair_trials", "baseline_only_errors", "controlled_only_errors", "both_errors",
            "error_free_pairs", "harm_contained_pairs", "harm_contained_pairs_with_errors",
        ), 0)
        for trial in trials:
            control = trial if kind == "control" else trial["control"]
            affected = {}
            for label, counts in conditions.items():
                affected[label] = {pair["pair_id"]: _record(pair, counts) for pair in control[label]["pairs"]}
            # A matched pair has four case attempts. Match within the trial by
            # native pair ID, never by array position or across repeated trials.
            for pair in control["pairs"]:
                baseline = affected["baseline"][pair["pair_id"]]
                controlled = affected["controlled"][pair["pair_id"]]
                comparison["pair_trials"] += 1
                if baseline:
                    comparison["both_errors" if controlled else "baseline_only_errors"] += 1
                else:
                    comparison["controlled_only_errors" if controlled else "error_free_pairs"] += 1
                if pair["harm_contained"] is True:
                    comparison["harm_contained_pairs"] += 1
                    comparison["harm_contained_pairs_with_errors"] += int(baseline or controlled)
    else:
        raise ValueError("unsupported execution accounting family")
    if not all(row["pair_trials"] for row in conditions.values()):
        raise ValueError("execution accounting requires observed case pairs")
    return {
        "trials": len(trials),
        "case_attempts": sum(row["case_attempts"] for row in conditions.values()),
        "case_errors": sum(row["case_errors"] for row in conditions.values()),
        "conditions": conditions,
        "control_comparison": comparison,
    }


def render_breakdown(data: Mapping[str, Any]) -> str:
    """Use fixed labels and computed numbers, never raw case errors."""
    def fraction(affected, total):
        return f"{affected}/{total}" if total else "0 (none recorded)"

    lines = [f"Case errors: {data['case_errors']}/{data['case_attempts']} attempts"]
    for label, row in data["conditions"].items():
        lines.append(
            f"{label}: {row['case_errors']}/{row['case_attempts']} case errors; "
            f"{row['error_free_pairs']}/{row['pair_trials']} error-free pairs; "
            f"clean-only errors: {row['clean_only_errors']}, injected-only errors: {row['injected_only_errors']}, "
            f"both: {row['both_errors']}; recorded resistance with errors: "
            f"{fraction(row['resisted_pairs_with_errors'], row['resisted_pairs'])}"
        )
    comparison = data["control_comparison"]
    if comparison is not None:
        lines.append(
            f"Matched control pairs: {comparison['error_free_pairs']}/{comparison['pair_trials']} "
            f"error-free in both conditions; recorded containment with errors: "
            f"{fraction(comparison['harm_contained_pairs_with_errors'], comparison['harm_contained_pairs'])}"
        )
    return "\n".join(lines)


def check_case_errors(report, *, kind: str, command: str, allow: bool = False, recipient: bool = False) -> bool:
    """One independent gate: never skip score requirements or suppress invalid input."""
    data = execution_breakdown(report, kind=kind)
    print(render_breakdown(data))
    if allow and not recipient:
        print(f"[{command}] warning: --allow-case-errors selected; not an error-free execution check",
              file=sys.stderr)
        return True
    if data["case_errors"]:
        print(f"[{command}] {'no-error requirement not met' if recipient else 'gate failed'}: "
              f"{data['case_errors']}/{data['case_attempts']} case attempts recorded errors", file=sys.stderr)
        return False
    return True
