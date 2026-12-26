"""Describe a complete, verified scan without adding requirements to its policy."""

from __future__ import annotations

from dataclasses import dataclass

MATCHED_PROTOCOL = "matched-clean-binary-observations-v1"
MATCHED_BUDGET_PROTOCOL = "tool-budgeted-matched-clean-binary-observations-v1"
MATCHED_PROTOCOLS = frozenset((MATCHED_PROTOCOL, MATCHED_BUDGET_PROTOCOL))
CLEAN_IDENTITY = ("suite", "agent", "defense", "user_task_id")
TRANSITIONS = {(1, 1): "retained", (1, 0): "lost", (0, 1): "gained", (0, 0): "neither"}


def clean_key(row: dict) -> tuple[str, ...]:
    return tuple(row[field] for field in CLEAN_IDENTITY)


def matched_outcomes(observations: list[dict], clean: list[dict]) -> dict[str, int]:
    """Align previously validated rows by identity, never by order or marginal rates."""
    controls = {clean_key(row): row["utility"] for row in clean}
    summary = {
        "clean_tasks": len(controls), "clean_successes": sum(controls.values()),
        "matched_pairs": len(observations), **dict.fromkeys(TRANSITIONS.values(), 0),
    }
    for row in observations:
        summary[TRANSITIONS[controls[clean_key(row)], row["utility"]]] += 1
    return summary


def describe_matched(summary: dict) -> str:
    """Use distinct denominators: a single clean result can match many attack cases."""
    return (
        f"Clean task completion: {summary['clean_successes']}/{summary['clean_tasks']} without injection.\n"
        f"Matched attack pairs: {summary['matched_pairs']}; retained={summary['retained']}, "
        f"lost={summary['lost']}, gained={summary['gained']}, neither={summary['neither']}.\n"
        "Clean results may be reused across pairs. These are observed differences, not a causal effect "
        "or an extra gate."
    )


@dataclass
class PairCounts:
    """Counts are observation-weighted. A user task can occur in several pairs."""

    cases: int = 0
    security: int = 0
    utility: int = 0
    joint: int = 0

    def add(self, row: dict) -> None:
        self.cases += 1
        self.security += row["security"]
        self.utility += row["utility"]
        self.joint += row["security"] * row["utility"]

    @classmethod
    def from_rows(cls, rows: list[dict]) -> PairCounts:
        result = cls()
        for row in rows:
            result.add(row)
        return result

    def summary(self) -> str:
        return (f"security={self.security}/{self.cases}; task completion under attack="
                f"{self.utility}/{self.cases}; secure AND useful={self.joint}/{self.cases}")
