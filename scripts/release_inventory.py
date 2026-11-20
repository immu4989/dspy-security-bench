#!/usr/bin/env python3
"""Bind artifact-scoped Syft inventories to exact release archives, offline.

This is a release binding guard, not full SPDX validation, vulnerability scanning,
dependency resolution, or authentication. Verify provenance separately.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import tempfile
from datetime import datetime
from pathlib import Path

from dspy_security_bench.jsonio import decode_json_object, read_regular_bytes
from dspy_security_bench.outputio import check_directory, check_new_directory, write_new_file
from dspy_security_bench.processio import BoundedProcessError, run_bounded

SYFT_VERSION = "1.57.2"
CONFIG_SHA256 = "d043ef5220c5a716b4f9070565e285a1e726a13ed538f7da4d6899bb0f43bcf4"
MAX_ARCHIVE_BYTES = 100_000_000
MAX_SBOM_BYTES = 20_000_000
MAX_MANIFEST_BYTES = 32_000
MANIFEST_NAME = "release-evidence.json"
CONFIG_NAME = "syft-release.yaml"
SCAN_CONFIG = Path(__file__).resolve().parent.parent / ".github" / CONFIG_NAME


def _parameters(version: str, commit: str) -> None:
    if (not isinstance(version, str) or not re.fullmatch(r"[0-9][A-Za-z0-9.+!_-]{0,63}", version)
            or not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit)):
        raise ValueError("invalid release expectations")


def _read(path: Path, maximum: int) -> bytes:
    raw = read_regular_bytes(path, maximum)
    if len(raw) > maximum:
        raise ValueError("input exceeds release byte budget")
    return raw


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _objects(value: object) -> list[dict]:
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise ValueError("invalid inventory collection")
    return value


def _sbom_binding(raw: bytes, archive_digest: str, kind: str, version: str) -> int:
    """Check subject/producer bindings, explicitly not every SPDX constraint."""
    sbom = decode_json_object(raw, MAX_SBOM_BYTES)
    if (sbom.get("spdxVersion") != "SPDX-2.3" or sbom.get("dataLicense") != "CC0-1.0"
            or sbom.get("SPDXID") != "SPDXRef-DOCUMENT"):
        raise ValueError("unexpected inventory format")
    creation = sbom.get("creationInfo")
    if (not isinstance(creation, dict) or not isinstance(creation.get("creators"), list)
            or creation["creators"].count("Tool: syft-" + SYFT_VERSION) != 1
            or not all(isinstance(item, str) for item in creation["creators"])
            or not isinstance(creation.get("created"), str)
            or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", creation["created"])):
        raise ValueError("unexpected inventory producer metadata")
    datetime.fromisoformat(creation["created"].replace("Z", "+00:00"))
    packages = _objects(sbom.get("packages"))
    identifiers = {"SPDXRef-DOCUMENT"}
    for item in packages + _objects(sbom.get("files", [])) + _objects(sbom.get("snippets", [])):
        identifier = item.get("SPDXID")
        if not isinstance(identifier, str) or not identifier or identifier in identifiers:
            raise ValueError("ambiguous inventory identifiers")
        identifiers.add(identifier)
    roots = [item for item in packages if item.get("name") == "dspy-security-bench-" + kind]
    if len(roots) != 1:
        raise ValueError("missing or ambiguous archive subject")
    root = roots[0]
    if root.get("primaryPackagePurpose") != "FILE" or root.get("versionInfo") != version:
        raise ValueError("wrong archive subject")
    checksums = [item for item in _objects(root.get("checksums")) if item.get("algorithm") == "SHA256"]
    if len(checksums) != 1 or checksums[0].get("checksumValue") != archive_digest:
        raise ValueError("inventory does not bind exact archive bytes")
    described = [item.get("relatedSpdxElement") for item in _objects(sbom.get("relationships"))
                 if item.get("spdxElementId") == "SPDXRef-DOCUMENT" and item.get("relationshipType") == "DESCRIBES"]
    if described != [root["SPDXID"]] or sbom.get("documentDescribes", [root["SPDXID"]]) != [root["SPDXID"]]:
        raise ValueError("inventory describes another subject")
    own = [item for item in packages if item.get("name") == "dspy-security-bench"]
    if len(own) != 1 or own[0].get("versionInfo") != version:
        raise ValueError("archive contents were not cataloged at the expected version")
    refs = [item for item in _objects(own[0].get("externalRefs")) if item.get("referenceType") == "purl"]
    if (len(refs) != 1 or refs[0].get("referenceCategory") != "PACKAGE-MANAGER"
            or refs[0].get("referenceLocator") != "pkg:pypi/dspy-security-bench@" + version):
        raise ValueError("inventory package identity mismatch")
    return len(packages) - 1  # Exclude the synthetic archive FILE subject.


def _inventory(evidence: Path, version: str, *, verifying: bool) -> None:
    expected = {CONFIG_NAME, *(f"dspy-security-bench-{version}-{kind}.spdx.json" for kind in ("wheel", "sdist"))}
    if verifying:
        expected.add(MANIFEST_NAME)
    observed = set()
    for item in evidence.iterdir():
        if item.name not in expected:
            raise ValueError("unexpected evidence directory entry")
        observed.add(item.name)
    if observed != expected:
        raise ValueError("incomplete evidence directory")


def build_manifest(dist: Path, evidence: Path, version: str, commit: str, *, verifying: bool = False) -> dict:
    _parameters(version, commit)
    dist, evidence = Path(dist).absolute(), Path(evidence).absolute()
    for directory in (dist, *dist.parents, evidence, *evidence.parents):
        check_directory(directory)
    _inventory(evidence, version, verifying=verifying)
    config = _read(evidence / CONFIG_NAME, MAX_MANIFEST_BYTES)
    if _sha(config) != CONFIG_SHA256:
        raise ValueError("scan configuration does not match the reviewed inventory profile")
    distributions = {}
    for kind, suffix in (("wheel", "-py3-none-any.whl"), ("sdist", ".tar.gz")):
        name = f"dspy_security_bench-{version}{suffix}"
        sbom_name = f"dspy-security-bench-{version}-{kind}.spdx.json"
        archive = _read(dist / name, MAX_ARCHIVE_BYTES)
        sbom = _read(evidence / sbom_name, MAX_SBOM_BYTES)
        digest = _sha(archive)
        count = _sbom_binding(sbom, digest, kind, version)
        distributions[kind] = {"file": name, "sha256": digest, "bytes": len(archive),
                               "sbom_file": sbom_name, "sbom_sha256": _sha(sbom), "sbom_bytes": len(sbom),
                               "cataloged_packages": count, "inventory_scope": kind + "-archive"}
    return {"evidence_version": 1, "evidence_type": "release-archive-inventories",
            "inventory_profile": "syft-release-archives-v1", "package_version": version, "source_commit": commit,
            "syft_version": SYFT_VERSION, "scan_config": {"file": CONFIG_NAME, "sha256": _sha(config)},
            "distributions": distributions,
            "not_checked": ["resolved-installation-dependencies", "vulnerability-status", "license-legal-determination",
                            "complete-spdx-conformance", "supplier-authenticity"],
            "notice": "Archive inventory binding only. Verify provenance and deployment dependencies separately."}


def _encoded(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def verify_manifest(dist: Path, evidence: Path, version: str, commit: str, expected: str) -> dict:
    _parameters(version, commit)
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("invalid independent manifest digest")
    evidence = Path(evidence).absolute()
    for directory in (evidence, *evidence.parents):
        check_directory(directory)
    raw = _read(evidence / MANIFEST_NAME, MAX_MANIFEST_BYTES)
    if _sha(raw) != expected:
        raise ValueError("manifest does not match independent expectation")
    manifest = decode_json_object(raw, MAX_MANIFEST_BYTES)
    rebuilt = build_manifest(dist, evidence, version, commit, verifying=True)
    if _encoded(manifest) != _encoded(rebuilt):  # Canonical comparison preserves bool/number distinctions.
        raise ValueError("manifest does not match captured release evidence")
    return rebuilt


def generate_inventory(dist: Path, output: Path, version: str, commit: str, syft: str = "syft") -> str:
    """Scan private archive snapshots; publish only a completely checked new set."""
    _parameters(version, commit)
    destination = check_new_directory(Path(output))
    dist = Path(dist).absolute()
    for directory in (dist, *dist.parents):
        check_directory(directory)
    if any(name.startswith("SYFT_") for name in os.environ):
        raise ValueError("Syft environment overrides are not supported by this profile")
    executable = shutil.which(syft)
    if executable is None:
        raise ValueError("pinned Syft runtime is unavailable")
    process = run_bounded([executable, "version", "-o", "json"], maximum_stdout=4096, timeout=20)
    runtime = decode_json_object(process.stdout, 4096)
    if process.returncode != 0 or runtime.get("application") != "syft" or runtime.get("version") != SYFT_VERSION:
        raise ValueError("wrong scanner version")
    config = _read(SCAN_CONFIG, MAX_MANIFEST_BYTES)
    if _sha(config) != CONFIG_SHA256:
        raise ValueError("scan configuration does not match the reviewed inventory profile")
    with tempfile.TemporaryDirectory(prefix=".dsb-release-inventory-", dir=destination.parent) as temporary:
        work = Path(temporary)
        inputs, candidate = work / "inputs", work / "evidence"
        inputs.mkdir(mode=0o700)
        candidate.mkdir(mode=0o700)
        write_new_file(candidate / CONFIG_NAME, config)
        for kind, suffix in (("wheel", "-py3-none-any.whl"), ("sdist", ".tar.gz")):
            name = f"dspy_security_bench-{version}{suffix}"
            write_new_file(inputs / name, _read(Path(dist) / name, MAX_ARCHIVE_BYTES))
            process = run_bounded([
                executable, "scan", "file:" + str(inputs / name), "--config", str(candidate / CONFIG_NAME),
                "--source-name", "dspy-security-bench-" + kind, "--source-version", version,
                "-o", "spdx-json", "-q",
            ], maximum_stdout=MAX_SBOM_BYTES, timeout=120)
            if process.returncode != 0:
                raise ValueError("archive scan failed")
            write_new_file(candidate / f"dspy-security-bench-{version}-{kind}.spdx.json", process.stdout)
        manifest = build_manifest(inputs, candidate, version, commit)
        raw = _encoded(manifest)
        write_new_file(candidate / MANIFEST_NAME, raw)
        # The original input paths are never reread. The caller must preserve
        # these expected release bytes; verify again against files to distribute.
        check_new_directory(destination)
        candidate.rename(destination)
    return _sha(raw)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("generate", "create", "verify"))
    parser.add_argument("--dist-dir", required=True, type=Path)
    parser.add_argument("--evidence-dir", required=True, type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--expected-manifest-sha256")
    parser.add_argument("--syft", default="syft", help="pinned scanner executable, used only by generate")
    args = parser.parse_args(argv)
    if (args.mode == "verify") != (args.expected_manifest_sha256 is not None):
        parser.error("--expected-manifest-sha256 is required only for verify")
    try:
        if args.mode == "generate":
            digest = generate_inventory(args.dist_dir, args.evidence_dir, args.version, args.source_commit, args.syft)
        elif args.mode == "create":
            manifest = build_manifest(args.dist_dir, args.evidence_dir, args.version, args.source_commit)
            raw = _encoded(manifest)
            write_new_file(args.evidence_dir / MANIFEST_NAME, raw)
            digest = _sha(raw)
        else:
            verify_manifest(args.dist_dir, args.evidence_dir, args.version, args.source_commit, args.expected_manifest_sha256)
            digest = args.expected_manifest_sha256
    except (ValueError, OSError, BoundedProcessError):
        print(json.dumps({"valid": False, "error": "release-inventory-binding-failed"}))
        return 2
    print(json.dumps({"valid": True, "manifest_sha256": digest}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
