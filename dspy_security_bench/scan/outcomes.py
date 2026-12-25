"""Describe a complete, verified scan without adding requirements to its policy."""

from __future__ import annotations

from dataclasses import dataclass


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
