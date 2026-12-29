"""Common exact-byte builder for explicitly reviewed, isolated offline applications."""

from __future__ import annotations

import sys
from pathlib import Path

MAX_SOURCE = 1_000_000


def build_archive(root: Path, inputs: tuple[str, ...], launcher: str, *,
                  package_markers: tuple[str, ...] = ()) -> bytes:
    import io
    import zipfile

    from dspy_security_bench.jsonio import read_regular_bytes
    from dspy_security_bench.outputio import check_directory

    # zipimport needs a package marker for the repository's namespace package.
    sources = {name: b"" for name in ("dspy_security_bench/__init__.py", *package_markers)}
    for relative in inputs:
        path = root / relative
        parent = path.parent
        while parent != root:
            check_directory(parent)
            parent = parent.parent
        data = read_regular_bytes(path, MAX_SOURCE)
        if not 0 < len(data) <= MAX_SOURCE:
            raise ValueError("invalid reviewer source size")
        name = "__main__.py" if relative == launcher else relative
        if name in sources:
            raise ValueError("duplicate reviewer archive path")
        if name.endswith(".py"):
            compile(data, name, "exec", dont_inherit=True)
        sources[name] = data
    if "__main__.py" not in sources:
        raise ValueError("missing reviewer entry point")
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


def build_cli(builder, description: str) -> int:
    if sys.version_info < (3, 10):  # noqa: UP036 - standalone interpreter, no installer
        print("Building the reviewer requires Python 3.10 or newer.", file=sys.stderr)
        return 2

    import argparse
    import hashlib

    from dspy_security_bench.outputio import check_new_path, write_new_file

    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=description, allow_abbrev=False)
    parser.add_argument("--out", type=Path, required=True, help="new .pyz file under existing ordinary directories")
    args = parser.parse_args()
    if args.out.suffix != ".pyz":
        parser.error("--out must be a new .pyz file")
    try:
        path = check_new_path(args.out)
        data = builder(root)
        write_new_file(path, data)
    except (OSError, ValueError, SyntaxError, UnicodeError):
        print("Could not build reviewer. Check trusted source files and choose a new .pyz path.", file=sys.stderr)
        return 2
    print(f"Reviewer SHA-256: {hashlib.sha256(data).hexdigest()} ({len(data)} bytes)")
    print("Verify the file against an independently trusted digest before running it with python -I -S.")
    return 0
