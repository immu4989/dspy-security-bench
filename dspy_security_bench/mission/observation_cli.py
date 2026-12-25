"""Share execution choices and recipient expectations across MissionPack CLIs."""

from __future__ import annotations

import argparse
from collections.abc import Mapping

from dspy_security_bench.mission.observation import (
    observation_contract,
    report_observation_contract,
)


class SingleValue(argparse.Action):
    """Do not let a second recipient constraint override the first silently."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error(f"{option_string} may only be supplied once")
        setattr(namespace, self.dest, values)


def add_observation_argument(parser: argparse.ArgumentParser, *, expected: bool = False) -> None:
    parser.add_argument(
        "--expected-observation-profile" if expected else "--observation-profile",
        choices=("structured", "document-only"),
        action=SingleValue,
        help=(
            "require this observation profile on the verified report (including inside a bundle)"
            if expected else
            "structured (default) includes provenance labels; document-only omits structured "
            "authority, status and claim support from tools, not from saved evidence"
        ),
    )


def check_report_profile(report: Mapping, expected: str | None) -> str:
    """Call after native verification, before publishing or claiming a match."""
    actual = report_observation_contract(report)
    if expected is not None and observation_contract(expected) != actual:
        raise ValueError("observation contract does not match --expected-observation-profile")
    return actual
