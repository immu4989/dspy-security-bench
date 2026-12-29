"""Build a reproducible, Python-only review archive from a trusted checkout."""

from __future__ import annotations

import sys

# This is a build input list, never a glob over the checkout. It excludes
# agent execution, project loading, provider clients, fixtures and user files.
SCAN_MODULES = (
    "__init__", "calibration_review", "compare", "compare_html", "config", "demo", "evidence", "evidence_html",
    "gate", "junit", "outcomes", "plan_reference", "policy_html", "policy_review", "preflight",
    "retention", "retention_demo", "reviewer", "study", "study_bundle", "study_compare",
    "study_compare_demo", "study_compare_html",
    "study_demo", "study_html", "study_reliability", "study_reliability_demo", "study_reliability_html",
)
INPUTS = (
    "LICENSE", "NOTICE", "scripts/review_scan.py",
    "dspy_security_bench/intervals.py", "dspy_security_bench/jsonio.py",
    "dspy_security_bench/outputio.py", "dspy_security_bench/tool_limits.py",
    *(f"dspy_security_bench/scan/{name}.py" for name in SCAN_MODULES),
)


def build(root) -> bytes:
    from scripts.reviewer_archive import build_archive

    return build_archive(root, INPUTS, "scripts/review_scan.py")


def main() -> int:
    if not (sys.flags.isolated and sys.flags.no_site):
        print("Use: python -I -S scripts/build_scan_reviewer.py --out reviewer.pyz", file=sys.stderr)
        return 2
    from pathlib import Path

    sys.dont_write_bytecode = True
    sys.path.append(str(Path(__file__).resolve().parents[1]))
    from scripts.reviewer_archive import build_cli

    return build_cli(build, __doc__)


if __name__ == "__main__":
    raise SystemExit(main())
