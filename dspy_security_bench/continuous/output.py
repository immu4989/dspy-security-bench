"""Bounded staged output for monitoring commands with explicit input protection.

Known aliases are rejected, including aliases of missing or invalid referenced
evidence. Parent directories must remain stable and owner-controlled. Same-path
timeline updates detect observed source changes, but are not concurrent-writer
safe, crash-durable transactions, or filesystem confinement.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from dspy_security_bench.jsonio import read_regular_bytes
from dspy_security_bench.runtimeio import (
    RuntimeArtifactExportError,
    runtime_destinations,
    write_runtime_artifacts,
)

MAX_OUTPUT_BYTES = 50_000_000
_OUTPUT_ERROR = "watch output conflicts with an input or is not a safe ordinary destination; filesystem details withheld"
_WRITE_ERROR = "watch output could not be safely written; source and filesystem details withheld"
_CHANGED_ERROR = "previous timeline changed before publication; retry with stable single-writer inputs"


def check_output(path, *, protected=(), inplace_source=None) -> Path:
    """Check a destination without creating files or requiring valid sources.

    ``protected`` is never exempted. ``inplace_source`` is also protected unless
    it is exactly the normalized ordinary existing output path; this exception
    is only for an explicitly selected prior timeline, not its aliases.
    """
    try:
        destination = runtime_destinations((path,))[0]
        if any(_aliases(destination, source) for source in protected):
            raise ValueError(_OUTPUT_ERROR)
        if inplace_source is not None:
            source = Path(inplace_source)
            if str(destination) == str(_normalize(source)):
                if not _ordinary(source):
                    raise ValueError(_OUTPUT_ERROR)
            elif _aliases(destination, source):
                raise ValueError(_OUTPUT_ERROR)
        return destination
    except (OSError, TypeError, ValueError, RuntimeError):
        raise ValueError(_OUTPUT_ERROR) from None


def write_output(path, payload, *, protected=(), inplace_source=None, expected_inplace_bytes=None) -> None:
    """Serialize before touching destinations, then stage an ordinary replacement.

    The captured prior bytes are checked for an in-place timeline update. This
    detects observed changes; callers still need stable files and one writer.
    RuntimeArtifactExportError preserves owner-local recovery paths on partial
    publication/cleanup. No other diagnostics include source text or file names.
    """
    protected = tuple(protected)
    destination = check_output(path, protected=protected, inplace_source=inplace_source)
    try:
        raw = (json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
        if len(raw) > MAX_OUTPUT_BYTES:
            raise ValueError("output exceeds supported bound")
        # Recheck known alias relationships after derivation and serialization.
        destination = check_output(path, protected=protected, inplace_source=inplace_source)
        if inplace_source is not None and str(destination) == str(_normalize(Path(inplace_source))):
            if type(expected_inplace_bytes) is not bytes:
                raise ValueError("in-place output requires captured prior bytes")
            if read_regular_bytes(Path(inplace_source), MAX_OUTPUT_BYTES) != expected_inplace_bytes:
                raise ValueError(_CHANGED_ERROR)
        write_runtime_artifacts([(destination, raw)])
    except RuntimeArtifactExportError as exc:
        raise RuntimeArtifactExportError(
            "watch output publication or cleanup is incomplete; inspect recovery before retrying",
            changed_paths=exc.changed_paths, recovery_paths=exc.recovery_paths,
        ) from None
    except (OSError, TypeError, ValueError, RuntimeError) as exc:
        message = _CHANGED_ERROR if str(exc) == _CHANGED_ERROR else _WRITE_ERROR
        raise ValueError(message) from None


def _normalize(path: Path) -> Path:
    # Keep a final symlink visible to the destination/ordinary-file checks.
    return path.parent.resolve() / path.name


def _ordinary(path: Path) -> bool:
    info = path.lstat()
    return (stat.S_ISREG(info.st_mode)
            and not getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def _source_names(source: Path) -> set[str]:
    # JSON validity/regularity is not needed here, but inaccessible metadata or
    # failed resolution cannot be treated as proof that paths are distinct.
    candidates = {Path(os.path.abspath(source)), _normalize(source), source.resolve()}
    return {str(candidate).casefold() for candidate in candidates}


def _aliases(destination: Path, source) -> bool:
    source = Path(source)
    destination_name = str(destination).casefold()
    destination_parents = {str(parent).casefold() for parent in destination.parents}
    source_names = _source_names(source)
    # An output below a missing source would create that source as a directory;
    # an output above a source would replace its namespace. Preserve both even
    # when the evidence itself cannot currently be loaded.
    if any(name == destination_name or name in destination_parents
           or destination_name in {str(parent).casefold() for parent in Path(name).parents}
           for name in source_names):
        return True
    left, right = _metadata(destination), _metadata(source)
    return bool(left and right and left.st_ino and right.st_ino
                and (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino))


def _metadata(path: Path):
    try:
        return path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return None
