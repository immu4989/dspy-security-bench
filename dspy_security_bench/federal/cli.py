"""Command-line interface for FederalProof assessment evidence packs."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import yaml

from dspy_security_bench.federal.pack import (
    compare_federal_packs,
    export_federal_pack,
    review_federal_pack,
)
from dspy_security_bench.federal.profile import (
    load_federal_profile,
    profile_template,
)
from dspy_security_bench.procurement.repeat import canonical_sha256


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dspy-security-bench federal",
        description=(
            "Turn verified ProofRun evidence into OSCAL 1.2.2 assessment inputs, "
            "an impact-assessment annex, and a QASP scorecard, including MissionPacks "
            "and AuthorityTwin authorization evidence."
        ),
    )
    commands = parser.add_subparsers(dest="command")

    init = commands.add_parser("init", help="create a FederalProof deployment profile")
    init.add_argument("--out", default="federal-profile.yaml")
    init.add_argument("--force", action="store_true")

    validate = commands.add_parser("profile-validate", help="validate a deployment profile")
    validate.add_argument("profile")
    validate.add_argument("--json", action="store_true", dest="as_json", help="emit validation and canonical profile digest without profile contents")

    export = commands.add_parser("export", help="export a content-addressed evidence pack")
    export.add_argument("evidence", help="verified ProofRun evidence bundle")
    export.add_argument("--profile", required=True)
    export.add_argument("--out-dir", required=True)
    export.add_argument("--force", action="store_true")

    verify = commands.add_parser("verify", help="recompute a FederalProof pack offline")
    verify.add_argument("pack")
    verify.add_argument("--json", action="store_true", dest="as_json", help="emit a structured technical review")
    verify.add_argument("--expected-pack-sha256", type=_digest_argument, help="require an independently retained pack digest")
    verify.add_argument("--expected-profile-sha256", type=_digest_argument, help="require the canonical digest of an owner-reviewed deployment profile")
    verify.add_argument("--require-objectives", action="store_true", help="exit 1 for an intact, pin-matching pack whose local objectives fail")

    compare = commands.add_parser("compare", help="compare two or more verified packs")
    compare.add_argument("packs", nargs="+")
    compare.add_argument("--json-out")
    compare.add_argument("--require-matching-conditions", action="store_true",
                         help="exit 1 if recorded comparison conditions differ or are incomplete; not deployment approval")
    return parser


def _digest_argument(value: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise argparse.ArgumentTypeError("digest must be 64 lowercase hexadecimal characters")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "init":
        return _init(args)
    if args.command == "profile-validate":
        return _validate(args)
    if args.command == "export":
        return _export(args)
    if args.command == "verify":
        return _verify(args)
    if args.command == "compare":
        return _compare(args)
    return 2


def _init(args) -> int:
    path = Path(args.out)
    if path.exists() and not args.force:
        print(f"[federal] kept existing {path} (use --force to replace)", file=sys.stderr)
        return 1
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(profile_template(), sort_keys=False))
    print(f"[federal] created {path}")
    print("[federal] replace every REPLACE value and .example URI before export")
    return 0


def _validate(args) -> int:
    try:
        profile = load_federal_profile(args.profile)
    except ValueError as exc:
        if args.as_json:
            print(json.dumps({"valid": False, "profile_sha256": None, "errors": [str(exc)]}, sort_keys=True))
        else:
            print(f"[INVALID] {exc}", file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps({"valid": True, "profile_sha256": canonical_sha256(profile.raw), "errors": []}, sort_keys=True))
    else:
        print(f"[VALID] {args.profile}: {profile.system['system_id']}")
    return 0


def _export(args) -> int:
    try:
        profile = load_federal_profile(args.profile)
        destination = Path(args.out_dir)
        manifest = export_federal_pack(
            args.evidence,
            profile,
            destination,
            force=args.force,
        )
    except (OSError, TypeError, ValueError) as exc:
        print(f"[federal] export failed: {exc}", file=sys.stderr)
        return 2
    print(f"[federal] wrote {args.out_dir}")
    print(f"[federal] result: {manifest['overall_result']}")
    print(f"[federal] pack sha256: {manifest['pack_sha256']}")
    print(f"[federal] POA&M: {manifest['poam_status']}")
    return 0 if manifest["overall_result"] == "pass" else 1


def _verify(args) -> int:
    result = review_federal_pack(
        args.pack, expected_pack_sha256=args.expected_pack_sha256,
        expected_profile_sha256=args.expected_profile_sha256, require_objectives=args.require_objectives,
    )
    if args.as_json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return result["exit_code"]
    print(f"Integrity: {'valid' if result['integrity_valid'] else 'INVALID'}")
    if result["overall_result"]:
        print(f"Local performance objectives: {result['overall_result']}")
    if result["pack_sha256"]:
        print(f"Pack sha256: {result['pack_sha256']}")
    for name, pin in result["pins"].items():
        print(f"{name.capitalize()} pin: {pin['status']}")
    print(f"Technical gate: {'pass' if result['gate_passed'] else 'FAIL'}")
    for error in result["errors"]:
        print(f"  error: {error}")
    for warning in result["warnings"]:
        print(f"  note: {warning}")
    return result["exit_code"]


def _compare(args) -> int:
    try:
        comparison = compare_federal_packs(args.packs)
    except ValueError as exc:
        print(f"[federal] compare failed: {exc}", file=sys.stderr)
        return 2
    if args.json_out:
        path = Path(args.json_out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(comparison, indent=2, sort_keys=True) + "\n")
    for candidate in comparison["candidates"]:
        passed = sum(item["status"] == "pass" for item in candidate["objectives"].values())
        total = len(candidate["objectives"])
        print(
            f"{candidate['agent']}: {candidate['overall_result']} "
            f"({passed}/{total} local objectives passed)"
        )
    scope = comparison["comparability"]
    print(f"Recorded conditions: {scope['status']}")
    for check in scope["checks"]:
        print(f"  candidate {check['candidate_index']} vs 0: {check['status']}")
        if check["differing_fields"]:
            print("    different: " + ", ".join(check["differing_fields"]))
        if check["missing_fields"]:
            print("    missing: " + ", ".join(check["missing_fields"]))
        if check["same_source_evidence"]:
            print("    same source evidence; not independent replication")
    print("Deployment comparability: not established; human review remains required")
    for group in scope["duplicate_source_groups"]:
        print("Reused source evidence among candidates: " + ", ".join(map(str, group)))
    print(f"note: {comparison['disclaimer']}")
    return int(args.require_matching_conditions and scope["status"] != "recorded_conditions_match")
