"""Bounded offline intake of multiple AI suppliers under one owner policy."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Any

from dspy_security_bench.jsonio import (
    canonical_sha256,
    read_json_object,
    read_json_snapshot,
    read_regular_bytes,
)
from dspy_security_bench.outputio import check_directory, write_new_file
from dspy_security_bench.supplychain.aibom_policy import compare_ai_disclosure_policies
from dspy_security_bench.supplychain.intake import MAX_FILE_BYTES, build_intake_artifacts
from dspy_security_bench.supplychain.portfolio_html import render_portfolio_html
from dspy_security_bench.supplychain.proof import MAX_INVENTORY_BYTES

MANIFEST_TYPE = "dspy-security-bench-ai-supplier-portfolio"
MAX_SUPPLIERS = 25
MAX_SOURCE_BYTES = 2_000_000
MAX_OUTPUT_BYTES = 100_000_000
_ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
# IDs become directories in review packs exchanged across operating systems.
_RESERVED_IDS = {"con", "prn", "aux", "nul"} | {
    f"{prefix}{number}" for prefix in ("com", "lpt") for number in range(1, 10)
}
CLAIM_BOUNDARY = (
    "This portfolio evaluates structural disclosures under one supplied owner policy. "
    "Supplier IDs are owner-assigned labels, not authenticated identities. A requirements_met "
    "result is not a security score, ranking, legal finding, procurement approval, or authorization "
    "to operate. Missing or malformed submissions are input_invalid, never zero-finding passes. "
    "The input manifest, policy, and sources must be retained independently for reproduction."
)


def build_portfolio_artifacts(
    manifest: Mapping[str, Any], policy: Mapping[str, Any], source_root: Path
) -> dict[str, bytes]:
    """Evaluate up to 25 explicitly labeled submissions; never fetch remote data."""
    entries = _parse_manifest(manifest)
    # Reject a bad common policy before handling per-submission failures.
    compare_ai_disclosure_policies(policy, policy)
    root = source_root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("portfolio source root must be a directory")
    artifacts: dict[str, bytes] = {}
    rows = []
    total_bytes = 0
    for entry in entries:
        row: dict[str, Any] = {
            "supplier_id": entry["supplier_id"],
            "status": "input_invalid",
            "finding_count": None,
            "intake_manifest_sha256": None,
            "error_code": None,
        }
        try:
            cdx = _read_source(root, entry["cyclonedx_source"])
            spdx = _read_source(root, entry["spdx_source"])
        except (OSError, ValueError, RuntimeError):
            # Do not publish private paths, source fields, or exception details.
            row["error_code"] = "source_unreadable_or_invalid_json"
        else:
            try:
                pack = build_intake_artifacts(policy, cdx, spdx)
            except (TypeError, ValueError):
                row["error_code"] = "unsupported_or_invalid_disclosure"
            else:
                total_bytes += sum(len(data) for data in pack.values())
                if total_bytes > MAX_OUTPUT_BYTES:
                    raise ValueError("portfolio output exceeds the total byte budget")
                intake = json.loads(pack["manifest.json"])
                row.update(
                    status=intake["status"],
                    finding_count=intake["finding_count"],
                    intake_manifest_sha256=intake["manifest_sha256"],
                )
                for name, data in pack.items():
                    artifacts[f"suppliers/{entry['supplier_id']}/{name}"] = data
        rows.append(row)
    invalid = sum(row["status"] == "input_invalid" for row in rows)
    review = sum(row["status"] == "owner_review_required" for row in rows)
    report = {
        "schema_version": 1,
        "report_type": "AgentBOM AI supplier portfolio",
        "protocol_version": "agentbom-ai-portfolio-v1",
        "submission_manifest_sha256": canonical_sha256(manifest),
        "policy_sha256": canonical_sha256(policy),
        "suppliers": rows,
        "summary": {
            "suppliers": len(rows),
            "evaluated": len(rows) - invalid,
            "input_invalid": invalid,
            "owner_review_required": review,
            "requirements_met": len(rows) - invalid - review,
            "finding_count": sum(row["finding_count"] or 0 for row in rows),
            "complete": invalid == 0,
            "automatic_approvals": 0,
        },
        "files": {
            name: hashlib.sha256(data).hexdigest() for name, data in sorted(artifacts.items())
        },
        "claim_boundary": CLAIM_BOUNDARY,
    }
    report["report_sha256"] = canonical_sha256(report)
    artifacts["portfolio.json"] = _json_bytes(report)
    artifacts["review.md"] = _review(report).encode("utf-8")
    evaluations = {
        row["supplier_id"]: json.loads(
            artifacts[f"suppliers/{row['supplier_id']}/policy.report.json"]
        )
        for row in rows
        if row["status"] != "input_invalid"
    }
    artifacts["review.html"] = render_portfolio_html(report, evaluations).encode("utf-8")
    if sum(map(len, artifacts.values())) > MAX_OUTPUT_BYTES or any(
        len(data) > MAX_FILE_BYTES for data in artifacts.values()
    ):
        raise ValueError("portfolio artifacts exceed the supported byte budgets")
    return artifacts


def write_portfolio_pack(
    destination: Path, manifest: Mapping[str, Any], policy: Mapping[str, Any], source_root: Path
) -> dict[str, Any]:
    """Write computed evidence to a fresh directory without overwriting anything."""
    artifacts = build_portfolio_artifacts(manifest, policy, source_root)
    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    # Each pack may contain private supplier identifiers. Set restrictive
    # modes on every *new* pack directory, independent of the caller's umask.
    parents = {parent for name in artifacts for parent in PurePosixPath(name).parents if parent.parts}
    for parent in sorted(parents, key=lambda p: (len(p.parts), p.parts)):
        (destination / parent).mkdir(mode=0o700)
    for name, data in artifacts.items():
        write_new_file(destination / name, data)
    return json.loads(artifacts["portfolio.json"])


def verify_portfolio_pack(
    destination: Path, manifest: Mapping[str, Any], policy: Mapping[str, Any], source_root: Path
) -> tuple[str, ...]:
    """Recompute every file and directory, including partial-intake status."""
    expected = build_portfolio_artifacts(manifest, policy, source_root)
    return _compare_pack(destination, expected)


def review_portfolio_pack(
    destination: Path, manifest_path: Path, policy_path: Path, source_root: Path, *,
    expected_manifest_file_sha256: str | None = None,
    expected_policy_file_sha256: str | None = None,
    require_complete: bool = False,
    fail_on_findings: bool = False,
) -> dict[str, Any]:
    """Return a source-redacted recipient decision from one exact replay.

    Pins identify the owner's original file bytes, not the canonical object
    digests inside the pack. The recipient never trusts a supplied summary.
    """
    pins = {"manifest": expected_manifest_file_sha256, "policy": expected_policy_file_sha256}
    result: dict[str, Any] = {
        "schema_version": 1,
        "review_type": "AgentBOM AI supplier portfolio verification",
        "verified": False,
        "decision": "not_evaluated",
        "summary": None,
        "pins": {key: "not_requested" if pin is None else "not_checked" for key, pin in pins.items()},
        "enforcement": "fail_on_findings" if fail_on_findings else "require_complete" if require_complete else "replay_only",
        "supplier_authenticated": False,
        "approval_granted": False,
        "exit_code": 2,
        "reason": "invalid_options",
    }
    if type(require_complete) is not bool or type(fail_on_findings) is not bool:
        return result
    for key, pin in pins.items():
        if pin is not None and (not isinstance(pin, str) or not re.fullmatch(r"[0-9a-f]{64}", pin)):
            result["pins"][key] = "invalid"
            result["reason"] = "invalid_pin"
            return result
    try:
        inputs = {}
        for key, path in (("manifest", manifest_path), ("policy", policy_path)):
            result["reason"] = f"invalid_{key}_file"
            raw, inputs[key] = read_json_snapshot(path, MAX_INVENTORY_BYTES)
            if pins[key] is not None:
                if hashlib.sha256(raw).hexdigest() != pins[key]:
                    result["pins"][key] = "mismatch"
                    result["reason"] = "pin_mismatch"
                    return result
                result["pins"][key] = "matched"
        result["reason"] = "invalid_inputs"
        expected = build_portfolio_artifacts(inputs["manifest"], inputs["policy"], source_root)
        result["reason"] = "pack_mismatch"
        if _compare_pack(destination, expected):
            return result
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, OverflowError):
        # Do not include supplier IDs, paths, policy labels or source parser details.
        return result
    summary = json.loads(expected["portfolio.json"])["summary"]
    if not summary["complete"]:
        decision = "input_invalid"
        code = 2 if require_complete or fail_on_findings else 0
    elif summary["owner_review_required"]:
        decision = "owner_review_required"
        code = int(fail_on_findings)
    else:
        decision, code = "requirements_met", 0
    result.update(verified=True, reason="recomputed", decision=decision, summary=summary, exit_code=code)
    return result


def _compare_pack(destination: Path, expected: dict[str, bytes]) -> tuple[str, ...]:
    """Compare only known members; do not parse or execute a received report."""
    expected_dirs = {
        str(parent)
        for name in expected
        for parent in PurePosixPath(name).parents
        if str(parent) != "."
    }
    seen_files, seen_dirs = set(), set()
    try:
        # Traverse only expected directories and stop at the first extra entry.
        pending = [destination]
        while pending:
            directory = pending.pop()
            check_directory(directory)
            with os.scandir(directory) as entries:
                for entry in entries:
                    path = directory / entry.name
                    name = path.relative_to(destination).as_posix()
                    if name in expected_dirs:
                        seen_dirs.add(name)
                        pending.append(path)
                    elif name in expected:
                        seen_files.add(name)
                        if read_regular_bytes(path, len(expected[name])) != expected[name]:
                            return ("portfolio file does not exactly recompute",)
                    else:
                        return ("portfolio contains an unexpected entry",)
        if seen_files != set(expected) or seen_dirs != expected_dirs:
            return ("portfolio is missing required files or directories",)
    except (OSError, ValueError):
        return ("portfolio must contain only readable ordinary directories and files",)
    return ()


def _parse_manifest(manifest: Mapping[str, Any]) -> list[dict[str, str]]:
    if not isinstance(manifest, Mapping) or set(manifest) != {
        "schema_version",
        "manifest_type",
        "suppliers",
    }:
        raise ValueError(
            "portfolio manifest must contain only schema_version, manifest_type, suppliers"
        )
    if (
        type(manifest["schema_version"]) is not int
        or manifest["schema_version"] != 1
        or manifest["manifest_type"] != MANIFEST_TYPE
    ):
        raise ValueError("unsupported portfolio manifest")
    suppliers = manifest["suppliers"]
    if not isinstance(suppliers, list) or not 1 <= len(suppliers) <= MAX_SUPPLIERS:
        raise ValueError(f"portfolio must contain 1 to {MAX_SUPPLIERS} suppliers")
    seen = set()
    result = []
    for entry in suppliers:
        if not isinstance(entry, Mapping) or set(entry) != {
            "supplier_id",
            "cyclonedx_source",
            "spdx_source",
        }:
            raise ValueError("supplier entry has missing or unknown fields")
        label = entry["supplier_id"]
        if (
            not isinstance(label, str)
            or len(label) > 64
            or not _ID.fullmatch(label)
            or label in _RESERVED_IDS
            or label in seen
        ):
            raise ValueError(
                "supplier IDs must be unique lowercase slugs of at most 64 characters, "
                "excluding reserved device names"
            )
        seen.add(label)
        for field in ("cyclonedx_source", "spdx_source"):
            value = entry[field]
            if (
                not isinstance(value, str)
                or not value
                or len(value) > 1024
                or "\\" in value
                or "\x00" in value
            ):
                raise ValueError("source paths must be bounded relative POSIX paths")
            if PurePosixPath(value).is_absolute() or any(
                part in {"", ".", ".."} for part in value.split("/")
            ):
                raise ValueError("source paths must be relative without dot segments")
        result.append(dict(entry))
    return sorted(result, key=lambda entry: entry["supplier_id"])


def _read_source(root: Path, relative: str) -> dict[str, Any]:
    path = root.joinpath(*PurePosixPath(relative).parts).resolve(strict=True)
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError("source must resolve to a regular file inside the source root")
    return read_json_object(path, MAX_SOURCE_BYTES)


def _json_bytes(payload: Mapping[str, Any]) -> bytes:
    return (
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"
    ).encode("utf-8")


def _review(report: Mapping[str, Any]) -> str:
    lines = [
        "# AI supplier portfolio review",
        "",
        CLAIM_BOUNDARY,
        "",
        "| Owner supplier ID | Structural result | Findings | Evidence |",
        "| --- | --- | --- | --- |",
    ]
    for row in report["suppliers"]:
        label = row["supplier_id"]
        count = row["finding_count"] if row["finding_count"] is not None else "not evaluated"
        evidence = (
            f"[review](suppliers/{label}/review.md)"
            if row["intake_manifest_sha256"]
            else row["error_code"]
        )
        lines.append(f"| `{label}` | `{row['status']}` | {count} | {evidence} |")
    lines.extend(
        [
            "",
            "All evaluated suppliers use the same policy digest:",
            f"`{report['policy_sha256']}`",
            "",
            "A count of zero does not imply adequacy or safety. Invalid submissions have no finding count.",
            "",
        ]
    )
    return "\n".join(lines)
