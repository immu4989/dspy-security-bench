"""Offline, counts-only diagnostics over the five repeated ProofRun families.

This check is separate from registry eligibility, authenticated provenance and
performance. It never imports an adapter or follows an evidence-supplied URL.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import re
import sys
from pathlib import Path

from dspy_security_bench.continuous.repeated import (
    REPEATED_TYPES,
    validate_projection_fields,
    verify_repeated,
)
from dspy_security_bench.execution_gate import (
    add_recipient_gate,
    execution_breakdown,
    render_breakdown,
)
from dspy_security_bench.jsonio import decode_json_object, read_regular_bytes
from dspy_security_bench.mission.observation import report_observation_contract
from dspy_security_bench.mission.observation_cli import SingleValue
from dspy_security_bench.proofrun import MAX_BUNDLE_BYTES
from dspy_security_bench.proofrun_review import FAMILIES

# recorded report identity -> public CLI label, native layout, allowed wrapper
_TYPES = {
    "repeat-twin": ("impact", "repeat", "dspy-security-bench-community-submission"),
    "repeat-control-twin": ("control", "repeat-control", "dspy-security-bench-control-evidence-submission"),
    "repeat-incident-twin": ("incident", "repeat-incident", "dspy-security-bench-incident-evidence-submission"),
    "repeat-mission-pack-twin": ("source", "repeat-source", "dspy-security-bench-source-evidence-submission"),
    "repeat-authority-twin": ("authority", "repeat-authority", "dspy-security-bench-authority-evidence-submission"),
}
_INVALID = "invalid or unsupported repeated evidence, family or file pin; source details withheld"
_WRAPPER_FIELDS = frozenset({"bundle_type", "bundle_schema_version", "bundle_sha256", "report",
                             "submission", "producer", "provenance"})
_BOUNDARY = (
    "Recorded errors only. Counts do not establish task success, policy effectiveness, "
    "registry eligibility, provenance or deployment readiness. Digests and counts may be linkable."
)


def add_execution_parser(commands) -> None:
    parser = commands.add_parser(
        "execution", help="check a repeated report or bundle for recorded case failures offline",
        allow_abbrev=False,
    )
    parser.add_argument("path", help="repeated native JSON report or ProofRun bundle")
    parser.add_argument("--expected-family", choices=sorted(row[0] for row in _TYPES.values()), action=SingleValue)
    parser.add_argument("--expected-file-sha256", action=SingleValue, help="independently retained exact-file SHA-256")
    parser.add_argument("--json", action="store_true", help="print only counts, scope and file identity")
    add_recipient_gate(parser)


def _validate_pin(pin: str | None) -> None:
    if pin is not None and (type(pin) is not str or re.fullmatch("[a-f0-9]{64}", pin) is None):
        raise ValueError(_INVALID)


def review_execution_bytes(
    raw: bytes, *, expected_family: str | None = None, expected_file_sha256: str | None = None,
) -> dict:
    """Verify one exact local snapshot before projecting any execution counts."""
    return review_execution_snapshot(
        raw, expected_family=expected_family, expected_file_sha256=expected_file_sha256,
    )[1]


def review_execution_snapshot(
    raw: bytes, *, expected_family: str | None = None, expected_file_sha256: str | None = None,
) -> tuple[dict, dict]:
    """Return the admitted private payload and its counts from one decode and replay.

    The first value includes untrusted source text. Never print it to logs or
    treat its metadata, URLs or self-declared provenance as authenticated.
    """
    _validate_pin(expected_file_sha256)
    if type(raw) is not bytes or len(raw) > MAX_BUNDLE_BYTES:
        raise ValueError(_INVALID)
    digest = hashlib.sha256(raw).hexdigest()
    if expected_file_sha256 is not None and digest != expected_file_sha256:
        raise ValueError(_INVALID)
    try:
        source = decode_json_object(raw, MAX_BUNDLE_BYTES)
        # A malformed wrapper may not fall back to a valid-looking report on
        # the outer object. Conversely, a wrapper must have exactly one scope.
        wrapped = not _WRAPPER_FIELDS.isdisjoint(source)
        if wrapped and ("report_type" in source or type(source.get("bundle_schema_version")) is not int):
            raise ValueError(_INVALID)
        report = source["report"] if wrapped else source
        if not _WRAPPER_FIELDS.isdisjoint(report) or type(report["schema_version"]) is not int:
            raise ValueError(_INVALID)
        kind = REPEATED_TYPES[report["report_type"]]
        family, layout, wrapper = _TYPES[kind]
        if expected_family is not None and expected_family != family:
            raise ValueError(_INVALID)
        if wrapped:
            if source["bundle_type"] != wrapper:
                raise ValueError(_INVALID)
            # The verifier is fixed by the admitted type, never named by the input.
            module, function, _, _ = FAMILIES[wrapper]
            verify = getattr(importlib.import_module(module), function)
            if not verify(source, minimum_trials=2).valid:
                raise ValueError(_INVALID)
            # Native bundle verification already replayed the child. Apply the
            # same post-replay measurements check as for a standalone report.
            validate_projection_fields(report, kind)
        else:
            _, errors = verify_repeated(report)
            if errors:
                raise ValueError(_INVALID)
        return source, {
            "schema_version": 1, "report_type": "ProofRun execution diagnostics",
            "family": family, "source_kind": "bundle" if wrapped else "repeated",
            "input_file_sha256": digest,
            "observation_contract": report_observation_contract(report) if family == "source" else None,
            "counts": execution_breakdown(report, kind=layout), "claim_boundary": _BOUNDARY,
        }
    except (ValueError, TypeError, AttributeError, LookupError, OverflowError, RecursionError, OSError):
        raise ValueError(_INVALID) from None


def run_execution_review(args) -> int:
    try:
        _validate_pin(args.expected_file_sha256)
        result = review_execution_bytes(
            read_regular_bytes(Path(args.path), MAX_BUNDLE_BYTES), expected_family=args.expected_family,
            expected_file_sha256=args.expected_file_sha256,
        )
    except (ValueError, TypeError, OSError):
        print(f"[proofrun execution] {_INVALID}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
    else:
        print(f"ProofRun execution · {result['family']} · {result['source_kind']} · {result['counts']['trials']} trials")
        print(f"File SHA-256: {result['input_file_sha256']}")
        if result["observation_contract"] is not None:
            print(f"Observation contract: {result['observation_contract']}")
        print(render_breakdown(result["counts"]))
        print(_BOUNDARY)
    if args.require_no_case_errors and result["counts"]["case_errors"]:
        print("[proofrun execution] recorded case errors; no-error requirement not met", file=sys.stderr)
        return 1
    return 0
