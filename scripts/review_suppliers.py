"""Review AI supplier disclosures from a trusted checkout or review archive with isolated Python."""

import sys


def main() -> int:
    if not (sys.flags.isolated and sys.flags.no_site):
        print("Run the reviewer with python -I -S followed by its path and --help.", file=sys.stderr)
        return 2
    if sys.version_info < (3, 10):  # noqa: UP036 - no installer checks standalone interpreters
        print("Offline review requires Python 3.10 or newer.", file=sys.stderr)
        return 2

    from pathlib import Path

    # Redirected output may use a legacy code page. Keep reports UTF-8 and
    # escape unsupported console characters instead of losing the exit code.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")

    # Append only the trusted checkout, after the standard library. Neither
    # the current directory nor a supplier's evidence directory is a plugin path.
    sys.dont_write_bytecode = True
    if __spec__ is None:  # A zip application already has its own archive on sys.path.
        sys.path.append(str(Path(__file__).resolve().parents[1]))
    from dspy_security_bench.supplychain.portfolio_cli import main as review

    return review()


if __name__ == "__main__":
    raise SystemExit(main())
