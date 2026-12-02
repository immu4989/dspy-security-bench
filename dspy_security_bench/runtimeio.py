"""Staged replacement for up to three owner-controlled evidence artifacts.

Individual replacements are atomic, not a multi-file transaction or a durability
guarantee. Parent directories must remain stable and owned by the caller.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path

from dspy_security_bench.jsonio import read_regular_bytes
from dspy_security_bench.outputio import write_new_file

MAX_RUNTIME_ARTIFACT_BYTES = 50 * 1024 * 1024
MAX_RUNTIME_ARTIFACTS = 3


class RuntimeArtifactExportError(OSError):
    """Publication/cleanup was incomplete; inspect paths before retrying."""

    def __init__(self, message, *, changed_paths=(), recovery_paths=()):
        self.changed_paths = tuple(changed_paths)
        self.recovery_paths = tuple(recovery_paths)
        detail = "; recovery directories: " + ", ".join(map(str, self.recovery_paths)) if self.recovery_paths else ""
        super().__init__(message + detail)


def _state(path: Path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)):
        raise ValueError("runtime output must be absent or an ordinary non-symlink file")
    return info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns


def runtime_destinations(paths) -> tuple[Path, ...]:
    """Resolve parents, reject known aliases/links, and do not create anything."""
    paths = tuple(Path(path) for path in paths)
    if not 1 <= len(paths) <= MAX_RUNTIME_ARTIFACTS:
        raise ValueError("runtime export requires one through three destinations")
    resolved = tuple(path.parent.resolve() / path.name for path in paths)
    # Conservative on case-sensitive filesystems so a pair also works on Windows
    # and common macOS filesystems. Do not follow a final-component link.
    identities = [str(path).casefold() for path in resolved]
    if len(set(identities)) != len(resolved):
        raise ValueError("runtime artifact destinations must be distinct, including case")
    if any(left in right.parents for left in resolved for right in resolved if left != right):
        raise ValueError("one runtime artifact cannot be another artifact's parent")
    states = [_state(path) for path in resolved]
    for index, left in enumerate(states):
        for right in states[index + 1:]:
            if left and right and left[1] and left[:2] == right[:2]:
                raise ValueError("runtime artifact destinations must not be hard-link aliases")
    return resolved


@dataclass
class _Stage:
    path: Path
    before: tuple | None
    directory: Path
    candidate_state: tuple | None = None
    installed: bool = False

    @property
    def candidate(self):
        return self.directory / "candidate"

    @property
    def previous(self):
        return self.directory / "previous"


def _cleanup(stage: _Stage) -> bool:
    try:
        # Only names created by this call are removed. Never recursively remove
        # a directory that may contain recovery material or unexpected files.
        stage.candidate.unlink(missing_ok=True)
        stage.previous.unlink(missing_ok=True)
        (stage.directory / "recovery.json").unlink(missing_ok=True)
        # Keep the ignore rule if unexpected owner files remain. Never remove
        # somebody else's material just to make this directory disappear.
        if any(path.name != ".gitignore" for path in stage.directory.iterdir()):
            return False
        (stage.directory / ".gitignore").unlink(missing_ok=True)
        stage.directory.rmdir()
    except OSError:
        return False
    return True


def _is_published(stage: _Stage) -> bool:
    current = _state(stage.path)
    candidate = stage.candidate_state
    # Some platforms synthesize executable mode bits from the final extension.
    # Compare file identity, size and modification time, not rename-dependent mode.
    return current is not None and candidate is not None and current[:2] + current[3:] == candidate[:2] + candidate[3:]


def write_runtime_artifacts(artifacts) -> tuple[Path, ...]:
    """Stage bounded bytes; roll back published members after ordinary failures.

    Prior files are copied as bounded recovery bytes before replacement.
    Rollback restores bytes, not original ownership/ACLs or full file metadata.
    Concurrent mutation, hostile directories, process death and power loss are
    outside this cooperative guarantee. Missing parent directories may remain.
    """
    artifacts = tuple(artifacts)
    paths = runtime_destinations(path for path, _ in artifacts)
    for _, raw in artifacts:
        if type(raw) is not bytes or len(raw) > MAX_RUNTIME_ARTIFACT_BYTES:
            raise ValueError("runtime artifact must be bytes within the 50 MiB limit")
    before = [_state(path) for path in paths]
    if any(state and state[3] > MAX_RUNTIME_ARTIFACT_BYTES for state in before):
        raise ValueError("prior runtime artifact exceeds the 50 MiB recovery limit")
    stages: list[_Stage] = []
    try:
        for path, state, (_, raw) in zip(paths, before, artifacts, strict=True):
            path.parent.mkdir(parents=True, exist_ok=True)
            stage = _Stage(path, state, Path(tempfile.mkdtemp(prefix=".dsb-runtime-", dir=path.parent)))
            stages.append(stage)
            # The guard must be fully written before any candidate, prior bytes,
            # or private destination metadata. It protects consumer repositories
            # too; do not rely on this project's root ignore file.
            write_new_file(stage.directory / ".gitignore", b"*\n")
            write_new_file(stage.candidate, raw)
            stage.candidate_state = _state(stage.candidate)
            prior_digest = None
            if state is not None:
                prior = read_regular_bytes(path, MAX_RUNTIME_ARTIFACT_BYTES)
                if len(prior) > MAX_RUNTIME_ARTIFACT_BYTES:
                    raise ValueError("prior runtime artifact exceeds the 50 MiB recovery limit")
                write_new_file(stage.previous, prior)
                prior_digest = hashlib.sha256(prior).hexdigest()
            # Owner-local recovery metadata, not shareable evidence or provenance.
            # Write before publication so retained directories identify their target.
            recovery = {
                "destination": str(path), "candidate_file": "candidate",
                "candidate_sha256": hashlib.sha256(raw).hexdigest(),
                "previous_file": "previous" if state is not None else None,
                "previous_sha256": prior_digest,
            }
            write_new_file(stage.directory / "recovery.json",
                           (json.dumps(recovery, sort_keys=True, indent=2) + "\n").encode("utf-8"))
        # Stage the complete set before touching any destination. This detects
        # observed drift, not all possible concurrent in-place mutation.
        if any(_state(stage.path) != stage.before for stage in stages):
            raise ValueError("runtime output changed while staging; retry with stable destinations")
        for stage in stages:
            os.replace(stage.candidate, stage.path)
            stage.installed = True
    except BaseException as failure:
        retained = []
        for stage in reversed(stages):
            if not stage.installed and stage.candidate_state is not None:
                # A signal may arrive after replace() changes the directory but
                # before the Python bookkeeping assignment. Recognize our bytes.
                try:
                    stage.installed = not stage.candidate.exists() and _is_published(stage)
                except (OSError, ValueError):
                    pass
            if stage.installed:
                try:
                    if not _is_published(stage):
                        raise OSError("published destination changed; do not overwrite it during rollback")
                    if stage.before is not None:
                        os.replace(stage.previous, stage.path)
                    else:
                        stage.path.unlink()
                    stage.installed = False
                except (OSError, ValueError):
                    retained.append(stage.directory)
            if stage.directory not in retained and not _cleanup(stage):
                retained.append(stage.directory)
        if retained:
            changed = tuple(stage.path for stage in stages if stage.installed)
            if not isinstance(failure, Exception):
                # Preserve cancellation/interrupt identity, including on Python
                # 3.10 where add_note is unavailable. Recovery attributes remain.
                failure.runtime_export_changed_paths = changed
                failure.runtime_export_recovery_paths = tuple(retained)
                if hasattr(failure, "add_note"):
                    failure.add_note("Runtime export recovery directories: " + ", ".join(map(str, retained)))
                raise
            raise RuntimeArtifactExportError(
                "runtime export failed and recovery/cleanup is incomplete; do not assume a coherent artifact set",
                changed_paths=changed, recovery_paths=retained,
            ) from failure
        raise
    retained = [stage.directory for stage in stages if not _cleanup(stage)]
    if retained:
        raise RuntimeArtifactExportError("runtime artifacts installed, but staging cleanup is incomplete",
                                         changed_paths=paths, recovery_paths=retained)
    return paths
