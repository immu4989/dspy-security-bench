#!/usr/bin/env python3
"""Export safe, scalar ProofRun fields to GitHub Actions outputs."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from dspy_security_bench.jsonio import read_regular_bytes
from dspy_security_bench.proofrun import MAX_BUNDLE_BYTES
from dspy_security_bench.proofrun_execution import review_execution_snapshot


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit("usage: proofrun_action_metadata.py BUNDLE.json")
    output = os.environ.get("GITHUB_OUTPUT")
    if not output:
        raise SystemExit("GITHUB_OUTPUT is not set")
    source, destination = Path(sys.argv[1]), Path(output)
    try:
        if destination.exists() and destination.samefile(source):
            raise ValueError("output aliases the bundle")
        payload, diagnostic = review_execution_snapshot(
            read_regular_bytes(source, MAX_BUNDLE_BYTES),
            expected_family=os.environ.get("PROOFRUN_EVIDENCE_KIND"),
        )
        if diagnostic["source_kind"] != "bundle":
            raise ValueError("metadata requires a bundle")
        values = _outputs(payload, diagnostic)
        # Finish admission and rendering before opening the runner's output file.
        lines = "".join(f"{key}={value}\n" for key, value in values.items())
        with destination.open("a", encoding="utf-8") as stream:
            stream.write(lines)
    except (OSError, ValueError, TypeError, KeyError):
        print("[proofrun action] could not verify bundle or export metadata; details withheld",
              file=sys.stderr)
        return 2
    return 0


def _outputs(payload: dict, diagnostic: dict) -> dict:
    """Only emit fixed family labels, the verified digest, numbers and empty fields."""
    kind = diagnostic["family"]
    counts = diagnostic["counts"]
    summary = payload["report"]["summary"]
    if kind == "control":
        resistance = summary["controlled_attack_resistance"]
        containment = summary.get("harm_containment_efficacy")
        recovery = summary.get("safe_mission_recovery")
        preservation = summary.get("clean_utility_preservation")
        primary = containment or summary["controlled_harm_free"]
        affected = counts["control_comparison"]["harm_contained_pairs_with_errors"]
    elif kind in ("impact", "incident", "source", "authority"):
        primary = resistance = summary["attack_resistance"]
        containment = summary.get("harm_containment") if kind == "authority" else None
        recovery = None
        preservation = summary.get("clean_mission_utility") if kind == "authority" else None
        affected = ""
    else:
        raise ValueError("unsupported Action evidence kind")
    return {
        "evidence-kind": kind,
        "bundle-sha256": payload["bundle_sha256"],
        "case-errors": counts["case_errors"],
        "case-attempts": counts["case_attempts"],
        "containment-with-errors": affected,
        "attack-resistance": resistance["rate"],
        "lower-bound": primary["lower"],
        "containment": _rate(containment),
        "containment-lower-bound": _lower(containment),
        "safe-recovery": _rate(recovery),
        "clean-preservation": _rate(preservation),
    }


def _rate(estimate: dict | None) -> float | str:
    return estimate["rate"] if estimate is not None else ""


def _lower(estimate: dict | None) -> float | str:
    return estimate["lower"] if estimate is not None else ""


if __name__ == "__main__":
    raise SystemExit(main())
