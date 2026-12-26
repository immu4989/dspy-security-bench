"""Explicit project imports for installed CLI users, never ambient cwd lookup.

Read the adapter, declared local runner and their package initializers once.
Only after preflight may trusted code execute. This is not a sandbox or a
dependency lock; use a separate CLI process and a stable, reviewed directory.
"""

from __future__ import annotations

import hashlib
import sys
from contextlib import contextmanager
from dataclasses import dataclass
from importlib.abc import MetaPathFinder, SourceLoader
from importlib.util import spec_from_file_location
from pathlib import Path

from dspy_security_bench.integrations.preflight import (
    MAX_CONTROL_BYTES,
    local_control_file,
    read_manifest_snapshot,
    valid_target,
)
from dspy_security_bench.integrations.scaffold import MANIFEST_PATH, WORKFLOW_PATH
from dspy_security_bench.jsonio import read_regular_bytes
from dspy_security_bench.mission.loader import canonical_sha256

MAX_SOURCE_BYTES = 4_000_000


@dataclass(frozen=True, repr=False)
class _Source(SourceLoader):
    path: Path
    content: bytes | None  # absent __init__.py for a local namespace package
    package: bool

    def get_filename(self, fullname: str) -> str:
        return str(self.path)

    def get_data(self, path: str) -> bytes:
        # SourceLoader's default path_stats disables bytecode caching. Never
        # fall back to a stale .pyc or reopen a source path after pin checks.
        if path != str(self.path):
            raise OSError("not a reviewed source")
        return self.content or b""

    def digest(self) -> str | None:
        return hashlib.sha256(self.content).hexdigest() if self.content is not None else None


class _ProjectFinder(MetaPathFinder):
    """Only resolve the named modules, not arbitrary top-level project files."""

    def __init__(self, sources: dict[str, _Source]):
        self.sources = sources

    def find_spec(self, fullname, path=None, target=None):
        source = self.sources.get(fullname)
        if source is None:
            return None
        return spec_from_file_location(
            fullname, source.path, loader=source,
            submodule_search_locations=[str(source.path.parent)] if source.package else None,
        )


@dataclass(frozen=True, repr=False)
class ReviewedProject:
    root: Path
    agent: str
    pins: dict
    sources: dict[str, _Source]

    @property
    def inputs(self) -> tuple[Path, ...]:
        return (self.root / MANIFEST_PATH, self.root / WORKFLOW_PATH,
                *(source.path for source in self.sources.values()))

    @contextmanager
    def imports(self):
        """Scope trusted imports through factory construction and all agent calls.

        Refuse preloaded name collisions rather than evicting a caller's modules.
        As with other Python import hooks, use in a dedicated process, not
        concurrently with unrelated imports.
        """
        roots = {name.partition(".")[0] for name in self.sources}
        if any(name.partition(".")[0] in roots for name in sys.modules.copy()):
            raise ValueError("project module already loaded; use a fresh process or a distinct module name")
        finder = _ProjectFinder(self.sources)
        sys.meta_path.insert(0, finder)
        try:
            yield
        finally:
            if finder in sys.meta_path:
                sys.meta_path.remove(finder)
            for name in sys.modules.copy():
                if name.partition(".")[0] in roots:
                    sys.modules.pop(name, None)


def review_project(root: Path, *, manifest_snapshot: tuple[bytes, dict] | None = None,
                   agent: str | None = None) -> ReviewedProject:
    """No imports, import hooks, compilation, constructors, or credential lookups."""
    root = root.resolve(strict=True)
    raw, manifest = manifest_snapshot or read_manifest_snapshot(root, MANIFEST_PATH)
    target = manifest["agent"] if agent is None else agent
    if not valid_target(target):
        raise ValueError("invalid integration target")
    sources: dict[str, _Source] = {}
    remaining = MAX_SOURCE_BYTES

    def snapshot(relative: Path) -> bytes | None:
        nonlocal remaining
        try:
            path = local_control_file(root, relative)
        except FileNotFoundError:
            return None
        limit = min(remaining, MAX_CONTROL_BYTES)
        data = read_regular_bytes(path, limit)
        if len(data) > limit:
            raise ValueError("project source exceeds review budget")
        remaining -= len(data)
        return data

    def select(name: str, *, required: bool) -> _Source | None:
        if name in sources:
            # A package initializer can also export the declared callback.
            if sources[name].package and sources[name].content is not None:
                return sources[name]
            raise ValueError("overlapping integration module names")
        parts = name.split(".")
        relative = Path(*parts).with_suffix(".py")
        data = snapshot(relative)
        package = False
        if data is None:
            if required:
                raise ValueError("missing generated local target")
            relative = Path(*parts) / "__init__.py"
            data = snapshot(relative)
            if data is None:
                return None  # an installed runner, not bound by the project plan
            package = True
        for end in range(1, len(parts)):
            parent = ".".join(parts[:end])
            if parent not in sources:
                init = Path(*parts[:end]) / "__init__.py"
                sources[parent] = _Source(root / init, snapshot(init), True)
            elif not sources[parent].package:
                raise ValueError("incompatible integration module names")
        sources[name] = _Source(root / relative, data, package)
        return sources[name]

    adapter = select(target.split(":")[0], required=True)
    assert adapter is not None
    runner = manifest["runner"] if manifest["framework"] == "mcp" else None
    callback = select(runner.split(":")[0], required=False) if runner else None
    pins = {
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "target_sha256": adapter.digest(),
        "runner_resolution": "project" if callback else "installed" if runner else "not_applicable",
        "package_sources_sha256": canonical_sha256({
            name: source.digest() for name, source in sources.items() if source.package
        }),
    }
    if callback:
        pins["runner_sha256"] = callback.digest()
    return ReviewedProject(root, target, pins, sources)
