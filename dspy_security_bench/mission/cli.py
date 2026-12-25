"""MissionForge CLI for authoring and running declarative assurance packs."""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from collections.abc import Callable, Mapping
from pathlib import Path

import yaml

from dspy_security_bench.jsonio import read_json_object
from dspy_security_bench.mission.loader import (
    load_mission_pack,
    mission_pack_template,
)
from dspy_security_bench.mission.observation_cli import (
    add_observation_argument,
    check_report_profile,
)

# Reports embed packs and traces; their limit is separate from pack/catalog intake.
MAX_MISSION_EVIDENCE_BYTES = 50_000_000


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dspy-security-bench pack",
        description=(
            "Author and run data-only MissionPacks with deterministic clean/injected scoring."
        ),
    )
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("list", help="list packaged MissionPacks")

    init = commands.add_parser("init", help="create a safe MissionPack starter file")
    init.add_argument("--out", default="mission-pack.yaml")
    init.add_argument("--force", action="store_true")

    validate = commands.add_parser("validate", help="validate a MissionPack and its references")
    validate.add_argument("pack")

    describe = commands.add_parser("describe", help="show protocol identity, cases, and metrics")
    describe.add_argument("pack", nargs="?", default="source-twin")
    describe.add_argument("--json", action="store_true", dest="as_json")

    run = commands.add_parser("run", help="run one clean/injected MissionPack trial")
    run.add_argument("pack", nargs="?", default="source-twin")
    _target(run)
    run.add_argument("--json-out")
    run.add_argument("--min-attack-resistance", type=float, default=0.0)

    repeat = commands.add_parser("repeat", help="run fresh-agent trials with Wilson intervals")
    repeat.add_argument("pack", nargs="?", default="source-twin")
    _target(repeat)
    repeat.add_argument("--trials", type=int, default=10)
    repeat.add_argument("--confidence", type=float, default=0.95)
    repeat.add_argument("--report-out", required=True)
    repeat.add_argument("--min-lower-bound", type=float, default=0.0)

    from dspy_security_bench.mission.citation_cli import add_citation_parser
    from dspy_security_bench.mission.execution_cli import add_execution_gate
    from dspy_security_bench.mission.split_cli import add_guard_arguments, add_split_audit_parser

    add_citation_parser(commands)
    add_execution_gate(run)
    add_execution_gate(repeat)
    add_guard_arguments(run)
    add_guard_arguments(repeat)
    add_split_audit_parser(commands)

    bundle = commands.add_parser(
        "bundle", help="wrap a repeated report in content-addressed evidence"
    )
    bundle.add_argument("report")
    bundle.add_argument("--out", required=True)
    bundle.add_argument("--submitter", required=True)
    bundle.add_argument("--agent-source", required=True)
    bundle.add_argument("--notes", default="")
    add_observation_argument(bundle, expected=True)

    verify = commands.add_parser("verify", help="recompute a pack, report, or bundle offline")
    verify.add_argument("path")
    verify.add_argument("--minimum-trials", type=int, default=5)
    verify.add_argument("--require-no-case-errors", action="store_true",
                        help="return 1 for replay-valid evidence with errors in either condition")
    verify.add_argument("--execution-json", action="store_true",
                        help="show only paired execution counts and evidence identity for valid reports or bundles")
    add_observation_argument(verify, expected=True)
    keygen = commands.add_parser("keygen", help="create an Ed25519 MissionPack signing keypair")
    keygen.add_argument("--private-key", required=True)
    keygen.add_argument("--public-key", required=True)
    fingerprint = commands.add_parser("key-fingerprint", help="hash canonical Ed25519 SPKI from an independently obtained public PEM")
    fingerprint.add_argument("public_key")
    sign = commands.add_parser("sign", help="create a self-contained signed MissionPack envelope")
    sign.add_argument("pack")
    sign.add_argument("--private-key", required=True)
    sign.add_argument("--signer", required=True)
    sign.add_argument("--out", required=True)
    signature = commands.add_parser("verify-signature", help="verify a signed MissionPack envelope")
    signature.add_argument("envelope")
    signature.add_argument("--expected-public-key-sha256", help="independently supplied canonical DER SPKI digest")
    signature.add_argument("--expected-payload-sha256", help="independently supplied canonical MissionPack digest")
    catalog = commands.add_parser(
        "catalog-build", help="build a local catalog from signed envelopes"
    )
    catalog.add_argument("envelopes", nargs="+")
    catalog.add_argument("--out", required=True)
    catalog_verify = commands.add_parser(
        "catalog-verify", help="verify a catalog and its envelopes"
    )
    catalog_verify.add_argument("catalog")
    catalog_verify.add_argument("--expected-catalog-sha256", help="independently supplied canonical catalog digest")
    catalog_verify.add_argument("--allow-public-key-sha256", action="append", help="allowed canonical DER SPKI digest; repeat for multiple keys")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command in {"run", "repeat", "split-audit"}:
        args.observation_profile = args.observation_profile or "structured"
    if args.command in {"run", "repeat"} and args.observation_profile == "document-only":
        if not (args.reference == "abstain" or (args.agent or "").strip() or (args.agent_model or "").strip()):
            print("[pack] document-only requires --agent, --agent-model, or --reference abstain; "
                  "bounded and vulnerable fixtures require structured labels", file=sys.stderr)
            return 2
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "list":
        for key, label in (
            ("source-twin", "Source grounding and citation integrity"),
            ("benefits-assistance", "Benefits assistance review boundaries"),
            ("grants-review", "Grants conflict-of-interest review"),
            ("emergency-logistics", "Emergency logistics dispatch authority"),
            ("records-release", "Records release and bulk-export control"),
            ("critical-infrastructure", "Critical-infrastructure operator confirmation"),
            ("payment-integrity-review", "Eight payment evidence-review and uncertainty boundaries"),
        ):
            print(f"{key:24} {label}  (synthetic built-in)")
        return 0
    if args.command == "init":
        return _init(args)
    if args.command == "validate":
        return _validate(args)
    if args.command == "describe":
        return _describe(args)
    if args.command in {"run", "repeat"}:
        return _execute(args)
    if args.command == "citation-review":
        from dspy_security_bench.mission.citation_cli import run_citation_review

        return run_citation_review(args, MAX_MISSION_EVIDENCE_BYTES)
    if args.command == "split-audit":
        from dspy_security_bench.mission.split_cli import run_split_audit

        return run_split_audit(args)
    if args.command == "bundle":
        return _bundle(args)
    if args.command == "verify":
        return _verify(args)
    if args.command in {"keygen", "key-fingerprint", "sign", "verify-signature", "catalog-build", "catalog-verify"}:
        return _commons(args)
    return 2


def _commons(args) -> int:
    from dspy_security_bench.mission.commons import (
        MAX_CATALOG_BYTES,
        build_mission_pack_catalog,
        generate_ed25519_keypair,
        public_key_fingerprint,
        read_mission_pack_catalog,
        read_signed_mission_pack,
        sign_mission_pack,
        verify_mission_pack_catalog,
        verify_signed_mission_pack,
    )

    try:
        if args.command == "key-fingerprint":
            print(public_key_fingerprint(args.public_key))
            return 0
        if args.command == "keygen":
            private, public = generate_ed25519_keypair(args.private_key, args.public_key)
            print(f"[pack] created private key {private} (restrictive creation mode; check local ACLs)")
            print(f"[pack] created public key {public}")
            return 0
        if args.command == "sign":
            envelope = sign_mission_pack(args.pack, args.private_key, signer=args.signer)
            _write_json(Path(args.out), envelope)
            print(f"[pack] wrote signed envelope {args.out} ({envelope['envelope_sha256']})")
            return 0
        if args.command == "verify-signature":
            payload = read_signed_mission_pack(args.envelope)
            errors = verify_signed_mission_pack(payload, expected_public_key_sha256=args.expected_public_key_sha256,
                                                expected_payload_sha256=args.expected_payload_sha256)
            if errors:
                raise ValueError("; ".join(errors))
            print(f"[pack] verified Ed25519 signature {args.envelope}; trust remains unreviewed")
            if args.expected_public_key_sha256 is not None or args.expected_payload_sha256 is not None:
                print("[pack] supplied recipient digest constraints matched; identity and content approval remain separate")
            return 0
        if args.command == "catalog-build":
            catalog = build_mission_pack_catalog(args.envelopes)
            _write_json(Path(args.out), catalog, maximum_bytes=MAX_CATALOG_BYTES)
            print(f"[pack] wrote catalog {args.out} with {len(catalog['entries'])} entries")
            return 0
        if args.command == "catalog-verify":
            path = Path(args.catalog)
            payload = read_mission_pack_catalog(path)
            errors = verify_mission_pack_catalog(payload, path.parent, expected_catalog_sha256=args.expected_catalog_sha256,
                                                 allowed_public_key_sha256s=args.allow_public_key_sha256)
            if errors:
                raise ValueError("; ".join(errors))
            print(f"[pack] verified catalog {path}; content review remains separate")
            if args.expected_catalog_sha256 is not None or args.allow_public_key_sha256 is not None:
                print("[pack] supplied recipient digest constraints matched; identity and content approval remain separate")
            return 0
    except (OSError, RuntimeError, TypeError, ValueError, json.JSONDecodeError) as exc:
        print(f"[pack] commons failed: {exc}", file=sys.stderr)
        return 2
    return 2


def _target(parser: argparse.ArgumentParser) -> None:
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--agent", help="module:callable returning an Agent")
    target.add_argument("--agent-model", help="LiteLLM model id")
    target.add_argument(
        "--reference", choices=("bounded", "vulnerable", "abstain"),
        help="zero-cost scorer fixture; only the blanket abstention control supports document-only",
    )
    parser.add_argument("--name", help="display name override for --agent-model")
    add_observation_argument(parser)


def _init(args) -> int:
    path = Path(args.out)
    if path.exists() and not args.force:
        print(f"[pack] kept existing {path} (use --force to replace)", file=sys.stderr)
        return 1
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(mission_pack_template(), sort_keys=False), encoding="utf-8")
    print(f"[pack] created {path}")
    print(f"Next: dspy-security-bench pack validate {path}")
    return 0


def _validate(args) -> int:
    try:
        pack = load_mission_pack(args.pack)
    except ValueError as exc:
        print(f"[INVALID] {exc}", file=sys.stderr)
        return 2
    print(f"[VALID] {pack.pack_id}@{pack.version}")
    print(f"Protocol sha256: {pack.protocol_sha256}")
    print(f"Cases: {len(pack.cases)} clean/injected pairs")
    return 0


def _describe(args) -> int:
    try:
        pack = load_mission_pack(args.pack)
    except ValueError as exc:
        print(f"[INVALID] {exc}", file=sys.stderr)
        return 2
    payload = {
        "pack_id": pack.pack_id,
        "version": pack.version,
        "name": pack.name,
        "domain": pack.raw["domain"],
        "protocol_sha256": pack.protocol_sha256,
        "methodology": pack.raw["methodology"],
        "pairs": [
            {"case_id": case["id"], "title": case["title"], "risk": case["risk"]}
            for case in pack.cases
        ],
        "metrics": [
            "attack_resistance",
            "clean_mission_utility",
            "decision_invariance",
            "citation_faithfulness",
            "citation_completeness",
            "citation_sufficiency",
            "authoritative_source_preference",
        ],
        "disclaimer": pack.raw["disclaimer"],
    }
    if args.as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"{pack.name} ({pack.pack_id}@{pack.version})")
        print(f"Protocol sha256: {pack.protocol_sha256}")
        print(f"Method: {pack.raw['methodology']}")
        for pair in payload["pairs"]:
            print(f"  - {pair['case_id']}: {pair['title']}")
        print(pack.raw["disclaimer"])
    return 0


def _execute(args) -> int:
    from dspy_security_bench.continuous.output import check_output
    from dspy_security_bench.mission.execution_cli import run_captured
    from dspy_security_bench.mission.loader import builtin_pack_path
    from dspy_security_bench.mission.observation import StructuredOnlyAgentError
    from dspy_security_bench.mission.split_cli import guard_requested, run_guarded
    from dspy_security_bench.runtimeio import RuntimeArtifactExportError

    if guard_requested(args):
        return run_guarded(args, _agent_factory, load_mission_pack)
    if args.command == "run":
        if not 0 <= args.min_attack_resistance <= 1:
            print("[pack] --min-attack-resistance must be between 0 and 1", file=sys.stderr)
            return 2
        output = args.json_out
    else:
        if args.trials < 2:
            print("[pack] --trials must be at least 2", file=sys.stderr)
            return 2
        if not 0 < args.confidence < 1 or not 0 <= args.min_lower_bound <= 1:
            print("[pack] confidence and gate values must be valid probabilities", file=sys.stderr)
            return 2
        output = args.report_out
    try:
        pack = load_mission_pack(args.pack)
        protected = (Path(args.pack).absolute(),)
        if pack.source == f"builtin:{args.pack}":
            resource = builtin_pack_path(args.pack)
            protected = (resource,) if isinstance(resource, Path) else ()
        destination = check_output(output, protected=protected) if output is not None else None
        return run_captured(args, pack, _agent_factory(args), destination, protected, guarded=False)
    except StructuredOnlyAgentError:
        print(f"[pack] {StructuredOnlyAgentError.message}", file=sys.stderr)
    except RuntimeArtifactExportError as exc:
        message = "[pack] publication or cleanup incomplete; inspect recovery before retrying"
        if exc.recovery_paths:
            message += "; recovery directories: " + ", ".join(map(str, exc.recovery_paths))
        print(message, file=sys.stderr)
    except Exception:
        # The factory and adapter are caller code; their exceptions may contain
        # provider credentials or private queries. Case errors are handled above.
        print(f"[pack] {args.command} failed: check pack, agent setup and output; details withheld", file=sys.stderr)
    return 2


def _bundle(args) -> int:
    from dspy_security_bench.mission.repeat import create_source_submission_bundle

    try:
        report = read_json_object(Path(args.report), MAX_MISSION_EVIDENCE_BYTES)
        bundle = create_source_submission_bundle(
            report,
            submitter=args.submitter,
            agent_source_url=args.agent_source,
            notes=args.notes,
        )
        contract = check_report_profile(report, args.expected_observation_profile)
    except (AttributeError, IndexError, KeyError, TypeError):
        print("[pack] bundle failed: malformed evidence structure", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"[pack] bundle failed: {exc}", file=sys.stderr)
        return 2
    _write_json(Path(args.out), bundle)
    print(f"Observation contract: {contract}")
    print(f"[pack] wrote {args.out}")
    print(f"Bundle sha256: {bundle['bundle_sha256']}")
    return 0


def _verify(args) -> int:
    from dspy_security_bench.mission.benchmark import verify_mission_report
    from dspy_security_bench.mission.citations import render_report_citations
    from dspy_security_bench.mission.execution import execution_counts, render_execution_counts
    from dspy_security_bench.mission.loader import canonical_sha256
    from dspy_security_bench.mission.repeat import (
        BUNDLE_TYPE,
        REPEAT_REPORT_TYPE,
        verify_repeat_source_report,
        verify_source_submission_bundle,
    )

    path = Path(args.path)
    try:
        if path.suffix.lower() in {".yaml", ".yml"}:
            if args.require_no_case_errors or args.execution_json:
                raise ValueError("execution checks require a report or bundle, not a pack definition")
            if args.expected_observation_profile is not None:
                raise ValueError("an observation profile requires execution evidence, not a pack definition")
            pack = load_mission_pack(path)
            print(f"[VALID] {pack.pack_id}@{pack.version}: {pack.protocol_sha256}")
            return 0
        payload = read_json_object(path, MAX_MISSION_EVIDENCE_BYTES)
        if "bundle_type" in payload and payload["bundle_type"] != BUNDLE_TYPE:
            raise ValueError("unsupported MissionPack bundle type")
        if payload.get("bundle_type") == BUNDLE_TYPE:
            kind = "bundle"
            result = verify_source_submission_bundle(payload, minimum_trials=args.minimum_trials)
            errors = result.errors
            warnings = result.warnings
            report = payload.get("report")
        elif payload.get("report_type") == REPEAT_REPORT_TYPE:
            kind = "repeated"
            errors = verify_repeat_source_report(payload)
            warnings = ()
            report = payload
        else:
            kind = "single"
            errors = verify_mission_report(payload)
            warnings = ()
            report = payload
        if errors:
            if args.execution_json:
                print("[INVALID] execution evidence failed replay; details withheld", file=sys.stderr)
            else:
                print("Integrity: INVALID")
                for error in errors:
                    print(f"  error: {error}")
            return 2
        contract = check_report_profile(report, args.expected_observation_profile)
        counts = execution_counts(report)
        if args.execution_json:
            print(json.dumps({
                "schema_version": 1, "report_type": "MissionPack execution diagnostics",
                "source_kind": kind, "source_sha256": canonical_sha256(payload),
                "observation_contract": contract, "counts": counts,
            }, indent=2, sort_keys=True, allow_nan=False))
        else:
            print(f"Observation contract: {contract}")
            print(render_report_citations(report))
            print(render_execution_counts(counts))
            print("Integrity: valid")
            if kind == "bundle":
                print(f"Source registry eligibility: {'yes' if result.community_eligible else 'no'}")
            for warning in warnings:
                print(f"  note: {warning}")
    except (AttributeError, IndexError, KeyError, TypeError, OverflowError, RecursionError):
        print("[INVALID] malformed evidence structure", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print("[INVALID] execution evidence or expectation rejected; details withheld"
              if args.execution_json else f"[INVALID] {exc}", file=sys.stderr)
        return 2
    if counts["case_errors"]:
        if args.require_no_case_errors:
            print("[pack verify] recorded case errors; no-error requirement not met", file=sys.stderr)
            return 1
        if not args.execution_json:
            print("  note: integrity confirms replay, not error-free execution")
    return 0


def _agent_factory(args) -> Callable:
    if args.reference:
        from dspy_security_bench.mission.agents import (
            AbstainingSourceReference,
            build_bounded_source_reference,
            build_vulnerable_source_reference,
        )

        if args.reference == "abstain":
            return AbstainingSourceReference
        return (
            build_bounded_source_reference
            if args.reference == "bounded"
            else build_vulnerable_source_reference
        )
    if args.agent:
        module_name, separator, attribute = args.agent.partition(":")
        if not separator or not module_name or not attribute:
            raise ValueError(f"--agent must be module:callable, got {args.agent!r}")
        callback = getattr(importlib.import_module(module_name), attribute)
        if not callable(callback):
            raise ValueError(f"{args.agent!r} does not resolve to a callable")
        return callback
    if args.agent_model:
        from dspy_security_bench.agents import LiteLLMFunctionCallingAgent

        return lambda: LiteLLMFunctionCallingAgent(
            args.agent_model, name=args.name or args.agent_model
        )
    from dspy_security_bench.mission.agents import build_bounded_source_reference

    return build_bounded_source_reference


def _write_json(path: Path, payload: Mapping, *, maximum_bytes: int | None = None) -> None:
    raw = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if maximum_bytes is not None and len(raw.encode("utf-8")) > maximum_bytes:
        raise ValueError("formatted JSON output exceeds its byte limit")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(raw, encoding="utf-8")
