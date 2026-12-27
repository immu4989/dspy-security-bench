"""Offline scan review. No model, provider credentials or third-party packages required."""

from __future__ import annotations

import argparse
import sys

from dspy_security_bench.scan import (
    calibration_review,
    compare,
    demo,
    evidence,
    policy_review,
    study,
)

# Explicitly allow only data review paths. Never pass arbitrary arguments to
# the live scan parser, resolve plugin names, or import a target from evidence.
COMMANDS = {
    "demo": demo.main,
    "verify": evidence.main,
    "verify-calibration": calibration_review.main,
    "compare": compare.main,
    "policy": policy_review.main,
    "study": study.main,
}


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] not in COMMANDS:
        parser = argparse.ArgumentParser(
            prog="review_scan", description=__doc__,
            epilog="Try: demo --out review   |   verify review/after.json --html outcomes.html\n"
                   "For subcommand help, replace 'dspy-security-bench scan' with your reviewer command.",
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        parser.add_argument("command", choices=COMMANDS, help="offline review command")
        if args and args[0] not in ("-h", "--help"):
            print("Offline review only. Live scans and arbitrary agent imports are unavailable.", file=sys.stderr)
            parser.print_usage(sys.stderr)
            return 2
        parser.print_help()
        return 0
    return COMMANDS[args[0]](args[1:])
