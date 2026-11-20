#!/usr/bin/env python3
"""Bounded offline validation against unmodified, pinned OSCAL 1.2.2 schemas.

Requires the development-only Node validator: npm ci --ignore-scripts in
scripts/oscal-validator. This checks schema assertions, not linked-document
constraints, evaluation truth, FedRAMP requirements, or authorization.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import tempfile
from pathlib import Path

from dspy_security_bench.jsonio import decode_json_object, read_regular_bytes
from dspy_security_bench.outputio import write_new_file
from dspy_security_bench.processio import BoundedProcessError, run_bounded

SCHEMA_SHA256 = {
    "assessment-results": "d4e1e7e17c6662814882810ad64075266964ee1a575759ce3955302fd74edcd9",
    "assessment-plan": "ba265f05982969142cbc3c6ed6bb99e0880081ceb366c152e44fe7e2b08aa125",
    "system-security-plan": "d7f9bf67101829083472a8f058a5b5ef078e09b3f699ac0c4dbe33a5b0671b6a",
    "poam": "c8f2ce52b3c71299bb0c9e1cd950d48dc79d9f52920c543ac30b3c3f08c2e152",
}
MAX_SCHEMA_BYTES = 2_000_000
MAX_DOCUMENT_BYTES = 10_000_000
MAX_ENGINE_OUTPUT_BYTES = 4096
ENGINE_TIMEOUT_SECONDS = 20
MAX_PORTABLE_NUMBER = 2**53 - 1
ENGINE = Path(__file__).resolve().parent / "oscal-validator" / "validator.mjs"


def _snapshot(document_path: Path, schema_path: Path, kind: str) -> tuple[bytes, bytes]:
    schema_raw = read_regular_bytes(schema_path, MAX_SCHEMA_BYTES)
    if len(schema_raw) > MAX_SCHEMA_BYTES or hashlib.sha256(schema_raw).hexdigest() != SCHEMA_SHA256[kind]:
        raise ValueError("schema bytes do not match the pinned OSCAL 1.2.2 model")
    decode_json_object(schema_raw, MAX_SCHEMA_BYTES)
    document_raw = read_regular_bytes(document_path, MAX_DOCUMENT_BYTES)
    document = decode_json_object(document_raw, MAX_DOCUMENT_BYTES)
    pending = [document]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
        elif type(value) in (int, float) and abs(value) > MAX_PORTABLE_NUMBER:
            raise ValueError("document number exceeds the portable JavaScript numeric range")
    # Re-encode the strictly parsed value, never giving JSON.parse ambiguous
    # original keys, invalid scalars, or an unchecked numeric representation.
    normalized = (json.dumps(document, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    if len(normalized) > MAX_DOCUMENT_BYTES:
        raise ValueError("normalized document exceeds the byte limit")
    return schema_raw, normalized


def _engine_result(raw: bytes, returncode: int) -> dict:
    result = decode_json_object(raw, MAX_ENGINE_OUTPUT_BYTES)
    if set(result) != {"valid", "keyword", "schema_path"}:
        raise ValueError("unexpected validator response")
    if returncode == 0 and result["valid"] is True and result == {"valid": True, "keyword": None, "schema_path": None}:
        return result
    if (returncode == 1 and result["valid"] is False
            and isinstance(result["keyword"], str)
            and re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,63}", result["keyword"])
            and isinstance(result["schema_path"], str)
            and 1 <= len(result["schema_path"]) <= 2048
            and result["schema_path"].startswith("#/")
            and result["schema_path"].isascii() and result["schema_path"].isprintable()):
        return result
    raise ValueError("schema validator unavailable or returned an inconsistent result")


def validate_document(document_path: Path, schema_path: Path, kind: str) -> dict:
    """Validate a single captured document, without contacting remote resources."""
    if not isinstance(kind, str) or kind not in SCHEMA_SHA256:
        raise ValueError("unsupported OSCAL model")
    schema_raw, document_raw = _snapshot(document_path, schema_path, kind)
    node = shutil.which("node")
    if node is None:
        raise ValueError("Node.js is required for OSCAL schema checks")
    with tempfile.TemporaryDirectory(prefix="dsb-oscal-check-") as temporary:
        root = Path(temporary)
        schema_copy, document_copy = root / "schema.json", root / "document.json"
        write_new_file(schema_copy, schema_raw)
        write_new_file(document_copy, document_raw)
        process = run_bounded(
            [node, "--max-old-space-size=256", str(ENGINE), str(schema_copy), str(document_copy)],
            maximum_stdout=MAX_ENGINE_OUTPUT_BYTES, timeout=ENGINE_TIMEOUT_SECONDS,
        )
        return _engine_result(process.stdout, process.returncode)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assessment-results", required=True, type=Path)
    parser.add_argument("--assessment-schema", required=True, type=Path)
    parser.add_argument("--poam", type=Path)
    parser.add_argument("--poam-schema", type=Path)
    args = parser.parse_args(argv)
    targets = [(args.assessment_results, args.assessment_schema, "assessment-results")]
    if bool(args.poam) != bool(args.poam_schema):
        parser.error("--poam and --poam-schema must be provided together")
    if args.poam and args.poam_schema:
        targets.append((args.poam, args.poam_schema, "poam"))
    exit_code = 0
    for document, schema, kind in targets:
        try:
            result = validate_document(document, schema, kind)
        except (ValueError, OSError, BoundedProcessError):
            print(f"[UNAVAILABLE] {kind}: check input bounds, pinned schema bytes, and local Node/npm setup")
            exit_code = 2
            continue
        if not result["valid"]:
            exit_code = max(exit_code, 1)
            print(f"[INVALID] {kind}: {result['keyword']} at schema {result['schema_path']}")
        else:
            print(f"[VALID] {kind}: OSCAL 1.2.2 schema assertions passed")
    print("[NOTE] Schema checks do not validate linked documents or authorize deployment.")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
