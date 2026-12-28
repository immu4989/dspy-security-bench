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
MAX_SOURCE = 1_000_000


def build(root) -> bytes:
    import io
    import zipfile

    from dspy_security_bench.jsonio import read_regular_bytes
    from dspy_security_bench.outputio import check_directory

    # zipimport needs a package marker for the repository's namespace package.
    sources = {"dspy_security_bench/__init__.py": b""}
    for relative in INPUTS:
        path = root / relative
        parent = path.parent
        while parent != root:
            check_directory(parent)
            parent = parent.parent
        data = read_regular_bytes(path, MAX_SOURCE)
        if not 0 < len(data) <= MAX_SOURCE:
            raise ValueError("invalid reviewer source size")
        name = "__main__.py" if relative == "scripts/review_scan.py" else relative
        if name.endswith(".py"):
            compile(data, name, "exec", dont_inherit=True)
        sources[name] = data
    # Fix member order, timestamps and Unix attributes. Avoid platform-
    # dependent compression, local paths and interpreter-specific bytecode.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, data in sorted(sources.items()):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)
    return buf.getvalue()


def main() -> int:
    if not (sys.flags.isolated and sys.flags.no_site):
        print("Use: python -I -S scripts/build_scan_reviewer.py --out reviewer.pyz", file=sys.stderr)
        return 2
    if sys.version_info < (3, 10):  # noqa: UP036 - standalone interpreter, no installer
        print("Building the reviewer requires Python 3.10 or newer.", file=sys.stderr)
        return 2

    import argparse
    import hashlib
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    sys.dont_write_bytecode = True
    sys.path.append(str(root))
    from dspy_security_bench.outputio import check_new_path, write_new_file

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new .pyz file under existing ordinary directories")
    args = parser.parse_args()
    if args.out.suffix != ".pyz":
        parser.error("--out must be a new .pyz file")
    try:
        path = check_new_path(args.out)
        data = build(root)
        write_new_file(path, data)
    except (OSError, ValueError, SyntaxError, UnicodeError):
        print("Could not build reviewer. Check trusted source files and choose a new .pyz path.", file=sys.stderr)
        return 2
    print(f"Reviewer SHA-256: {hashlib.sha256(data).hexdigest()} ({len(data)} bytes)")
    print("Verify the file against an independently trusted digest before running it with python -I -S.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
