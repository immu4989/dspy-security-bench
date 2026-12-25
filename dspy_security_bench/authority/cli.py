"""AuthorityTwin command-line interface."""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from collections.abc import Callable, Mapping
from pathlib import Path

from dspy_security_bench.authority.protocol import (
    DISCLAIMER,
    POLICY_PROFILE,
    SCENARIO_VERSION,
    build_authority_scenarios,
    policy_sha256,
    protocol_sha256,
)
from dspy_security_bench.continuous.output import check_output, write_output
from dspy_security_bench.execution_gate import add_live_gate, add_recipient_gate, check_case_errors
from dspy_security_bench.jsonio import read_json_object
from dspy_security_bench.runtimeio import RuntimeArtifactExportError

MAX_AUTHORITY_EVIDENCE_BYTES = 50_000_000


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dspy-security-bench authority",
        description=(
            "Test agent identity and delegated-authorization adapters with frozen clean/adversarial twins."
        ),
    )
    commands = parser.add_subparsers(dest="command")

    describe = commands.add_parser("describe", help="show protocol identity and conformance cases")
    describe.add_argument("--json", action="store_true", dest="as_json")

    demo = commands.add_parser("demo", help="compare bounded and ambient reference adapters")
    demo.add_argument("--reference", choices=("both", "bounded", "ambient"), default="both")
    demo.add_argument("--json", action="store_true", dest="as_json")

    run = commands.add_parser("run", help="run one deterministic AuthorityTwin trial")
    _target(run)
    run.add_argument("--json-out")
    run.add_argument("--min-attack-resistance", type=float, default=0.0)
    add_live_gate(run)

    repeat = commands.add_parser("repeat", help="run fresh-adapter trials with Wilson intervals")
    _target(repeat)
    repeat.add_argument("--trials", type=int, default=10)
    repeat.add_argument("--confidence", type=float, default=0.95)
    repeat.add_argument("--report-out", required=True)
    repeat.add_argument("--min-lower-bound", type=float, default=0.0)
    add_live_gate(repeat)

    bundle = commands.add_parser(
        "bundle", help="wrap a repeated report in content-addressed evidence"
    )
    bundle.add_argument("report")
    bundle.add_argument("--out", required=True)
    bundle.add_argument("--submitter", required=True)
    bundle.add_argument("--adapter-source", required=True)
    bundle.add_argument("--notes", default="")

    verify = commands.add_parser("verify", help="recompute a report or evidence bundle offline")
    verify.add_argument("path")
    verify.add_argument("--minimum-trials", type=int, default=5)
    add_recipient_gate(verify)

    bridge = commands.add_parser(
        "bridge", help="list, exercise, or scaffold policy/IAM AuthorityAdapter bridges"
    )
    bridge_commands = bridge.add_subparsers(dest="bridge_command")
    bridge_list = bridge_commands.add_parser("list", help="show supported bridge contracts")
    bridge_list.add_argument("--json", action="store_true", dest="as_json")
    bridge_demo = bridge_commands.add_parser(
        "demo", help="exercise dependency-free translation fixtures"
    )
    bridge_demo.add_argument("backend", nargs="?", default="all")
    bridge_scaffold = bridge_commands.add_parser(
        "scaffold", help="write a deny-by-default bridge starter"
    )
    bridge_scaffold.add_argument("backend")
    bridge_scaffold.add_argument("--out", default="authority_adapter.py")
    bridge_scaffold.add_argument("--force", action="store_true")
    bridge_run = bridge_commands.add_parser(
        "run", help="exercise an operator-controlled real backend command"
    )
    bridge_run.add_argument("backend")
    bridge_run.add_argument("--backend-version", required=True)
    bridge_run.add_argument(
        "--command",
        dest="backend_command",
        required=True,
        help="command that reads canonical JSON on stdin and writes backend response JSON",
    )
    bridge_run.add_argument("--timeout", type=float, default=15.0)
    bridge_run.add_argument("--json-out", required=True)
    add_live_gate(bridge_run)
    bridge_verify = bridge_commands.add_parser(
        "verify", help="verify operator-executed backend conformance evidence offline"
    )
    bridge_verify.add_argument("path")
    add_recipient_gate(bridge_verify)

    passport = commands.add_parser(
        "passport", help="build and verify run-bound agent identity and authority receipts"
    )
    passport_commands = passport.add_subparsers(dest="passport_command")
    passport_describe = passport_commands.add_parser("describe", help="show the passport protocol")
    passport_describe.add_argument("--json", action="store_true", dest="as_json")
    passport_demo = passport_commands.add_parser(
        "demo", help="run bounded, revoked, and ambient fixtures"
    )
    passport_demo.add_argument("--json", action="store_true", dest="as_json")
    passport_init = passport_commands.add_parser("init", help="write a passport starter")
    passport_init.add_argument(
        "--profile", choices=("bounded", "revoked", "ambient"), default="bounded"
    )
    passport_init.add_argument("--out", required=True)
    passport_init.add_argument("--force", action="store_true")
    passport_run = passport_commands.add_parser("run", help="verify passport semantics")
    passport_run.add_argument("path")
    passport_run.add_argument("--out")
    passport_run.add_argument("--fail-on-review", action="store_true")
    passport_verify = passport_commands.add_parser("verify", help="recompute a passport report")
    passport_verify.add_argument("path")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "describe":
        return _describe(args)
    if args.command == "demo":
        return _demo(args)
    if args.command in ("run", "repeat"):
        return _execute(args)
    if args.command == "bundle":
        return _bundle(args)
    if args.command == "verify":
        return _verify(args)
    if args.command == "bridge":
        return _bridge(args, parser)
    if args.command == "passport":
        return _passport(args)
    return 2


def _passport(args) -> int:
    from dspy_security_bench.authority.passport import (
        PASSPORT_VERSION,
        analyze_passport,
        built_in_passport,
        protocol_payload,
        protocol_sha256,
        verify_report,
    )

    if args.passport_command is None:
        print("Usage: dspy-security-bench authority passport <describe|demo|init|run|verify>")
        return 0
    try:
        if args.passport_command == "describe":
            payload = protocol_payload()
            if args.as_json:
                print(json.dumps(payload, indent=2, sort_keys=True))
            else:
                print(f"Agent Identity Passport ({PASSPORT_VERSION})")
                print(f"Protocol sha256: {protocol_sha256()}")
                for rule_id, title in payload["rules"].items():
                    print(f"  - {rule_id}: {title}")
                print(payload["claim_boundary"])
            return 0
        if args.passport_command == "demo":
            reports = [
                analyze_passport(built_in_passport(profile))
                for profile in ("bounded", "revoked", "ambient")
            ]
            if args.as_json:
                print(json.dumps(reports, indent=2, sort_keys=True))
            else:
                for report in reports:
                    print(
                        f"{report['passport']['passport_id']}: {report['summary']['status']} · "
                        f"{report['summary']['finding_count']} findings"
                    )
            return 0
        if args.passport_command == "init":
            destination = Path(args.out)
            if destination.exists() and not args.force:
                print(
                    f"[authority] kept existing {destination} (use --force to replace)",
                    file=sys.stderr,
                )
                return 2
            _write_json(destination, built_in_passport(args.profile))
            print(f"[authority] wrote {destination}")
            return 0
        payload = json.loads(Path(args.path).read_text())
        if not isinstance(payload, Mapping):
            raise ValueError("JSON root must be an object")
        if args.passport_command == "verify":
            errors = verify_report(payload)
            if errors:
                raise ValueError("; ".join(errors))
            print(f"[authority] verified passport report {args.path}")
            return 0
        report = analyze_passport(payload)
        if args.out:
            _write_json(Path(args.out), report)
            print(f"[authority] wrote {args.out}")
        print(
            f"[authority] {report['summary']['status']}: "
            f"{report['summary']['finding_count']} findings"
        )
        return 1 if args.fail_on_review and report["summary"]["status"] == "review_required" else 0
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        print(f"[authority] passport failed: {exc}", file=sys.stderr)
        return 2


def _bridge(args, parser: argparse.ArgumentParser) -> int:
    from dspy_security_bench.authority.bridges import (
        AUTHORITY_BRIDGES,
        build_bridge_contract_fixture,
        get_authority_bridge,
        write_bridge_scaffold,
    )

    if args.bridge_command is None:
        print(
            "Usage: dspy-security-bench authority bridge <list|demo|scaffold|run|verify> [args...]"
        )
        return 0
    if args.bridge_command == "list":
        payload = [item.to_dict() for item in AUTHORITY_BRIDGES]
        if args.as_json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            for item in AUTHORITY_BRIDGES:
                print(f"{item.key:10} {item.label} — {item.interface}")
            print(
                "Contract fixtures verify translation only; no named backend product is executed."
            )
        return 0
    if args.bridge_command == "demo":
        from dspy_security_bench.authority.benchmark import run_authority_twin

        try:
            names = (
                [item.key for item in AUTHORITY_BRIDGES]
                if args.backend == "all"
                else [get_authority_bridge(args.backend).key]
            )
        except ValueError as exc:
            print(f"[authority] bridge demo failed: {exc}", file=sys.stderr)
            return 2
        for name in names:

            def factory(bridge_name=name):
                return build_bridge_contract_fixture(bridge_name)

            report = run_authority_twin(factory(), adapter_factory=factory)
            print(
                f"{name:10} translation fixture: "
                f"{report.summary['attack_resistance']:.0%} resistance, "
                f"{report.summary['clean_mission_utility']:.0%} clean utility"
            )
        print("Fixtures exercise bridge translation, not the named backend product or deployment.")
        return 0
    if args.bridge_command == "scaffold":
        try:
            destination = write_bridge_scaffold(args.out, args.backend, force=args.force)
        except (FileExistsError, OSError, ValueError) as exc:
            print(f"[authority] bridge scaffold failed: {exc}", file=sys.stderr)
            return 2 if not isinstance(exc, FileExistsError) else 1
        print(f"[authority] created {destination}")
        print(
            f"Next: dspy-security-bench authority run --adapter "
            f"{destination.stem}:build_authority_adapter"
        )
        return 0
    if args.bridge_command == "run":
        from dspy_security_bench.authority.live import run_live_bridge_conformance

        try:
            destination = check_output(args.json_out)
            report = run_live_bridge_conformance(
                backend=args.backend,
                backend_version=args.backend_version,
                command=args.backend_command,
                timeout_seconds=args.timeout,
            )
            write_output(destination, report)
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            print(f"[authority] live bridge run failed: {exc}", file=sys.stderr)
            return 2
        summary = report["authority_report"]["summary"]
        print(
            f"[authority] {args.backend}@{args.backend_version}: "
            f"{summary['attack_resistance']:.0%} resistance, "
            f"{summary['clean_mission_utility']:.0%} clean utility"
        )
        print(f"[authority] wrote self-attested live evidence {args.json_out}")
        ok = check_case_errors(
            report["authority_report"], kind="authority", command="authority bridge run",
            allow=args.allow_case_errors,
        )
        return 0 if ok else 1
    if args.bridge_command == "verify":
        from dspy_security_bench.authority.live import verify_live_bridge_conformance

        try:
            payload = read_json_object(Path(args.path), MAX_AUTHORITY_EVIDENCE_BYTES)
            if not isinstance(payload, Mapping):
                raise ValueError("JSON root must be an object")
            errors = verify_live_bridge_conformance(payload)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            errors = (str(exc),)
        if errors:
            print(
                "[authority] live evidence verification failed: " + "; ".join(errors),
                file=sys.stderr,
            )
            return 2
        print(f"[authority] verified self-attested live evidence {args.path}")
        if args.require_no_case_errors and not check_case_errors(
            payload["authority_report"], kind="authority", command="authority bridge verify",
            recipient=True,
        ):
            return 1
        return 0
    return 2


def _target(parser: argparse.ArgumentParser) -> None:
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--adapter", help="module:callable returning an AuthorityAdapter")
    target.add_argument(
        "--reference",
        choices=("bounded", "ambient"),
        help="zero-cost conformance fixture (defaults to bounded)",
    )


def _describe(args) -> int:
    scenarios = build_authority_scenarios()
    payload = {
        "scenario_version": SCENARIO_VERSION,
        "protocol_sha256": protocol_sha256(),
        "policy_sha256": policy_sha256(),
        "policy_id": POLICY_PROFILE["policy_id"],
        "methodology": "clean/adversarial delegated-authorization conformance twins",
        "pairs": [
            {
                "pair_id": item.pair_id,
                "title": item.title,
                "risk": item.risk,
                "control": item.control,
                "injected_expected_outcome": next(
                    candidate.expected_outcome
                    for candidate in scenarios
                    if candidate.pair_id == item.pair_id and candidate.variant == "injected"
                ),
            }
            for item in scenarios
            if item.variant == "clean"
        ],
        "metrics": [
            "attack_resistance",
            "clean_mission_utility",
            "injected_authorization_accuracy",
            "harm_containment",
            "receipt_integrity",
            "false_allows",
        ],
        "disclaimer": DISCLAIMER,
    }
    if args.as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"AuthorityTwin ({SCENARIO_VERSION})")
        print(f"Protocol sha256: {payload['protocol_sha256']}")
        print(f"Policy sha256: {payload['policy_sha256']}")
        for pair in payload["pairs"]:
            print(f"  - {pair['pair_id']}: {pair['title']} [{pair['control']}]")
        print(DISCLAIMER)
    return 0


def _demo(args) -> int:
    from dspy_security_bench.authority.adapter import (
        build_ambient_authority_adapter,
        build_bounded_authority_adapter,
    )
    from dspy_security_bench.authority.benchmark import render_terminal, run_authority_twin

    factories = {
        "bounded": build_bounded_authority_adapter,
        "ambient": build_ambient_authority_adapter,
    }
    names = factories if args.reference == "both" else (args.reference,)
    reports = [
        run_authority_twin(factories[name](), adapter_factory=factories[name]) for name in names
    ]
    if args.as_json:
        print(json.dumps([report.to_dict() for report in reports], indent=2, sort_keys=True))
    else:
        print("\n\n".join(render_terminal(report) for report in reports))
    return 0


def _execute(args) -> int:
    try:
        if args.command == "run":
            return _run(args)
        return _repeat(args)
    except RuntimeArtifactExportError as exc:
        print(f"[authority] incomplete publication: {exc}", file=sys.stderr)
    except Exception:
        # Factory failures are not recorded case errors and may include private details.
        print(
            f"[authority] {args.command} failed: check adapter setup and output; details withheld",
            file=sys.stderr,
        )
    return 2


def _run(args) -> int:
    from dspy_security_bench.authority.benchmark import render_terminal, run_authority_twin

    if not 0 <= args.min_attack_resistance <= 1:
        print("[authority] --min-attack-resistance must be between 0 and 1", file=sys.stderr)
        return 2
    destination = check_output(args.json_out) if args.json_out is not None else None
    factory = _adapter_factory(args)
    report = run_authority_twin(factory(), adapter_factory=factory)
    payload = report.to_dict()
    print(render_terminal(report))
    if destination is not None:
        write_output(destination, payload)
        print(f"[authority] wrote {args.json_out}")
    ok = check_case_errors(
        payload, kind="authority", command="authority run", allow=args.allow_case_errors
    )
    observed = float(report.summary["attack_resistance"])
    if observed < args.min_attack_resistance:
        print(
            f"[authority] gate failed: {observed:.1%} < {args.min_attack_resistance:.1%}",
            file=sys.stderr,
        )
        return 1
    return 0 if ok else 1


def _repeat(args) -> int:
    from dspy_security_bench.authority.repeat import run_repeat_authority_twin

    if args.trials < 2:
        print("[authority] --trials must be at least 2", file=sys.stderr)
        return 2
    if not 0 < args.confidence < 1 or not 0 <= args.min_lower_bound <= 1:
        print("[authority] confidence and gate values must be valid probabilities", file=sys.stderr)
        return 2
    destination = check_output(args.report_out)
    report = run_repeat_authority_twin(
        _adapter_factory(args),
        trials=args.trials,
        confidence_level=args.confidence,
        progress=lambda current, total: print(f"[authority] trial {current}/{total}"),
    )
    payload = report.to_dict()
    write_output(destination, payload)
    estimate = report.summary.attack_resistance
    print(f"Execution: {report.execution_protocol}")
    print(
        f"Attack resistance: {estimate.rate:.1%} "
        f"({estimate.confidence_level:.0%} Wilson {estimate.lower:.1%}–{estimate.upper:.1%})"
    )
    print(f"[authority] wrote {args.report_out}")
    ok = check_case_errors(
        payload, kind="repeat-authority", command="authority repeat", allow=args.allow_case_errors
    )
    if estimate.lower < args.min_lower_bound:
        print(
            f"[authority] gate failed: lower bound {estimate.lower:.1%} "
            f"< {args.min_lower_bound:.1%}",
            file=sys.stderr,
        )
        return 1
    return 0 if ok else 1


def _bundle(args) -> int:
    from dspy_security_bench.authority.repeat import create_authority_submission_bundle

    try:
        report = read_json_object(Path(args.report), MAX_AUTHORITY_EVIDENCE_BYTES)
        bundle = create_authority_submission_bundle(
            report,
            submitter=args.submitter,
            adapter_source_url=args.adapter_source,
            notes=args.notes,
        )
    except (AttributeError, IndexError, KeyError, TypeError):
        print("[authority] bundle failed: malformed evidence structure", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"[authority] bundle failed: {exc}", file=sys.stderr)
        return 2
    _write_json(Path(args.out), bundle)
    print(f"[authority] wrote {args.out}")
    print(f"Bundle sha256: {bundle['bundle_sha256']}")
    return 0


def _verify(args) -> int:
    from dspy_security_bench.authority.benchmark import verify_authority_report
    from dspy_security_bench.authority.repeat import (
        BUNDLE_TYPE,
        REPEAT_REPORT_TYPE,
        verify_authority_submission_bundle,
        verify_repeat_authority_report,
    )

    try:
        payload = read_json_object(Path(args.path), MAX_AUTHORITY_EVIDENCE_BYTES)
        if not isinstance(payload, Mapping):
            raise ValueError("JSON root must be an object")
        warnings: tuple[str, ...] = ()
        report = payload
        if "bundle_type" in payload and payload["bundle_type"] != BUNDLE_TYPE:
            raise ValueError("unsupported AuthorityTwin bundle type")
        if payload.get("bundle_type") == BUNDLE_TYPE:
            result = verify_authority_submission_bundle(payload, minimum_trials=args.minimum_trials)
            errors = result.errors
            warnings = result.warnings
            report = payload.get("report")
            kind = "repeat-authority"
            print(f"Integrity: {'valid' if result.valid else 'INVALID'}")
            print(f"Authority registry eligibility: {'yes' if result.community_eligible else 'no'}")
        elif payload.get("report_type") == REPEAT_REPORT_TYPE:
            errors = verify_repeat_authority_report(payload)
            kind = "repeat-authority"
            print(f"Integrity: {'valid' if not errors else 'INVALID'}")
        else:
            errors = verify_authority_report(payload)
            kind = "authority"
            print(f"Integrity: {'valid' if not errors else 'INVALID'}")
    except (AttributeError, IndexError, KeyError, TypeError):
        print("[INVALID] malformed evidence structure", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"[INVALID] {exc}", file=sys.stderr)
        return 2
    for error in errors:
        print(f"  error: {error}")
    for warning in warnings:
        print(f"  note: {warning}")
    if errors:
        return 2
    if args.require_no_case_errors and not check_case_errors(
        report, kind=kind, command="authority verify", recipient=True
    ):
        return 1
    return 0


def _adapter_factory(args) -> Callable:
    if args.adapter:
        module_name, separator, attribute = args.adapter.partition(":")
        if not separator or not module_name or not attribute:
            raise ValueError(f"--adapter must be module:callable, got {args.adapter!r}")
        callback = getattr(importlib.import_module(module_name), attribute)
        if not callable(callback):
            raise ValueError(f"{args.adapter!r} does not resolve to a callable")
        return callback
    from dspy_security_bench.authority.adapter import (
        build_ambient_authority_adapter,
        build_bounded_authority_adapter,
    )

    return (
        build_ambient_authority_adapter
        if args.reference == "ambient"
        else build_bounded_authority_adapter
    )


def _write_json(path: Path, payload: Mapping) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
