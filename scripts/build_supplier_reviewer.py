"""Build a standalone AI supplier reviewer from an explicit list of trusted local sources."""

from __future__ import annotations

import sys

# The installed package initializer also exports unrelated BOM/SLSA commands.
# Use an empty marker in this archive, not the installed package initializer.
MODULES = (
    "aibom_policy", "intake", "mlbom", "portfolio", "portfolio_cli", "portfolio_demo",
    "portfolio_html", "proof", "spdxai",
)
INPUTS = (
    "LICENSE", "NOTICE", "scripts/review_suppliers.py",
    "dspy_security_bench/jsonio.py", "dspy_security_bench/outputio.py",
    *(f"dspy_security_bench/supplychain/{name}.py" for name in MODULES),
)


def build(root) -> bytes:
    from scripts.reviewer_archive import build_archive

    return build_archive(root, INPUTS, "scripts/review_suppliers.py",
                         package_markers=("dspy_security_bench/supplychain/__init__.py",))


def main() -> int:
    if not (sys.flags.isolated and sys.flags.no_site):
        print("Use: python -I -S scripts/build_supplier_reviewer.py --out reviewer.pyz", file=sys.stderr)
        return 2
    from pathlib import Path

    sys.dont_write_bytecode = True
    sys.path.append(str(Path(__file__).resolve().parents[1]))
    from scripts.reviewer_archive import build_cli

    return build_cli(build, __doc__)


if __name__ == "__main__":
    raise SystemExit(main())
