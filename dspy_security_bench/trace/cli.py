"""TraceProof command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from dspy_security_bench.jsonio import read_json_object
from dspy_security_bench.runtimeio import runtime_destinations, write_runtime_artifacts


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dspy-security-bench trace",
        description="Convert local agent telemetry into privacy-bounded, reviewable evidence.",
    )
    commands = parser.add_subparsers(dest="command")
    policy = commands.add_parser("init-policy", help="write a deny-by-default redaction policy")
    policy.add_argument("--out", default="traceproof-redaction.yaml")
    policy.add_argument("--force", action="store_true")
    ingest = commands.add_parser("import", help="sanitize an OTLP JSON export offline")
    ingest.add_argument("source")
    ingest.add_argument("--policy")
    ingest.add_argument("--out", required=True)
    analyze = commands.add_parser("analyze", help="run deterministic authorization/effect rules")
    analyze.add_argument("evidence")
    analyze.add_argument("--out", required=True)
    analyze.add_argument("--sarif-out")
    analyze.add_argument("--oscal-out")
    synthesize = commands.add_parser(
        "synthesize", help="distill sanitized evidence into a replay twin"
    )
    synthesize.add_argument("evidence")
    synthesize.add_argument("--report")
    synthesize.add_argument("--out", required=True)
    export = commands.add_parser("export", help="export an analysis report as SARIF or OSCAL")
    export.add_argument("report")
    export.add_argument("--format", choices=("sarif", "oscal"), required=True)
    export.add_argument("--out", required=True)
    verify = commands.add_parser(
        "verify", help="verify evidence, a report, or a replay twin offline"
    )
    verify.add_argument("path")
    demo = commands.add_parser("demo", help="generate and analyze a synthetic unsafe trace")
    demo.add_argument("--out-dir")
    demo.add_argument("--json", action="store_true", dest="as_json")
    runtime = commands.add_parser(
        "runtime", help="instrument any supported agent without recording content"
    )
    runtime_commands = runtime.add_subparsers(dest="runtime_command")
    runtime_commands.add_parser("list", help="list supported runtime integration presets")
    runtime_doctor = runtime_commands.add_parser(
        "doctor", help="inspect runtime readiness without importing the agent"
    )
    runtime_doctor.add_argument("--root", default=".")
    runtime_doctor.add_argument("--framework")
    runtime_doctor.add_argument("--json", action="store_true", dest="as_json")
    runtime_scaffold = runtime_commands.add_parser(
        "scaffold", help="write a content-free TraceRecordingAgent target"
    )
    runtime_scaffold.add_argument("--agent", required=True, help="module:callable agent factory")
    runtime_scaffold.add_argument("--out", default="traceproof_target.py")
    runtime_scaffold.add_argument("--trace-out", default="artifacts/traceproof-otlp.json")
    runtime_scaffold.add_argument("--force", action="store_true")
    mcp = commands.add_parser(
        "mcp", help="probe sanitized evidence against the pinned MCP authorization spec"
    )
    mcp_commands = mcp.add_subparsers(dest="mcp_command")
    mcp_analyze = mcp_commands.add_parser("analyze", help="build an MCP authorization probe")
    mcp_analyze.add_argument("evidence")
    mcp_analyze.add_argument("--out", required=True)
    mcp_verify = mcp_commands.add_parser("verify", help="recompute an MCP authorization probe")
    mcp_verify.add_argument("report")
    mcp_verify.add_argument("--evidence", required=True)
    challenge = commands.add_parser(
        "challenge", help="run the frozen synthetic sanitizer escape corpus"
    )
    challenge.add_argument("--out")
    challenge.add_argument("--json", action="store_true", dest="as_json")
    bundle = commands.add_parser(
        "bundle", help="create privacy-bounded community TraceProof evidence"
    )
    bundle.add_argument("evidence")
    bundle.add_argument("report")
    bundle.add_argument("--mcp-report")
    bundle.add_argument("--submitter", required=True)
    bundle.add_argument("--runtime", required=True)
    bundle.add_argument("--source-repository", required=True)
    bundle.add_argument("--notes", default="")
    bundle.add_argument("--out", required=True)
    submission = commands.add_parser(
        "verify-submission", help="verify a community TraceProof bundle offline"
    )
    submission.add_argument("path")
    submission.add_argument(
        "--require-no-trace-findings", action="store_true",
        help="also require zero recorded trace findings (not proof of safety)",
    )
    submission.add_argument(
        "--require-mcp-ready", action="store_true",
        help="also require an included MCP report with complete, passing selected HTTP probes",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    from dspy_security_bench.trace.proof import (
        analyze_trace_evidence,
        build_trace_evidence,
        default_redaction_policy,
        demo_otlp_payload,
        export_oscal,
        export_sarif,
        synthesize_trace_twin,
        verify_trace_artifact,
    )

    try:
        if args.command == "init-policy":
            path = Path(args.out)
            _outputs([path])
            if path.exists() and not args.force:
                print(f"[trace] kept existing {path} (use --force to replace)", file=sys.stderr)
                return 1
            write_runtime_artifacts([(path, yaml.safe_dump(default_redaction_policy(), sort_keys=False).encode("utf-8"))])
            print(f"[trace] created {path}")
            return 0
        if args.command == "import":
            sources = [args.source] + ([args.policy] if args.policy else [])
            _outputs([args.out], protected=sources)
            evidence = build_trace_evidence(args.source, policy_path=args.policy)
            _write(args.out, evidence, protected=sources)
            print(
                f"[trace] sanitized {evidence['span_count']} spans across {evidence['trace_count']} traces"
            )
            print(f"[trace] wrote {args.out} ({evidence['evidence_sha256']})")
            return 0
        if args.command == "analyze":
            paths = [value for value in (args.out, args.sarif_out, args.oscal_out) if value is not None]
            _outputs(paths, protected=[args.evidence])
            evidence = _read(args.evidence)
            report = analyze_trace_evidence(evidence)
            artifacts = [(args.out, report)]
            if args.sarif_out:
                artifacts.append((args.sarif_out, export_sarif(report)))
            if args.oscal_out:
                artifacts.append((args.oscal_out, export_oscal(report)))
            _write_many(artifacts, protected=[args.evidence])
            summary = report["summary"]
            print(
                f"[trace] {summary['finding_count']} findings; review_required={str(summary['review_required']).lower()}"
            )
            print(f"[trace] wrote {args.out}")
            return 1 if summary["critical"] or summary["high"] else 0
        if args.command == "synthesize":
            sources = [args.evidence] + ([args.report] if args.report else [])
            _outputs([args.out], protected=sources)
            evidence = _read(args.evidence)
            report = _read(args.report) if args.report else None
            twin = synthesize_trace_twin(evidence, report)
            _write(args.out, twin, protected=sources)
            print(f"[trace] wrote privacy-bounded replay twin {args.out}")
            return 0
        if args.command == "export":
            _outputs([args.out], protected=[args.report])
            report = _read(args.report)
            payload = export_sarif(report) if args.format == "sarif" else export_oscal(report)
            _write(args.out, payload, protected=[args.report])
            print(f"[trace] wrote {args.format.upper()} {args.out}")
            return 0
        if args.command == "verify":
            payload = _read(args.path)
            errors = verify_trace_artifact(payload)
            if errors:
                raise ValueError("; ".join(errors))
            print(f"[trace] verified {args.path}")
            return 0
        if args.command == "demo":
            paths = []
            if args.out_dir:
                paths = [Path(args.out_dir) / name for name in (
                    "trace-evidence.json", "trace-report.json", "trace-twin.json",
                    "trace-results.sarif", "assessment-results.json",
                )]
                _outputs(paths)
            evidence = build_trace_evidence(demo_otlp_payload())
            report = analyze_trace_evidence(evidence)
            twin = synthesize_trace_twin(evidence, report)
            if args.out_dir:
                _write_many(list(zip(paths, (evidence, report, twin, export_sarif(report), export_oscal(report)), strict=True)))
                print(f"[trace] wrote five demo artifacts to {args.out_dir}")
            if args.as_json:
                print(json.dumps(report, indent=2, sort_keys=True))
            else:
                summary = report["summary"]
                print(
                    f"TraceProof synthetic demo: {summary['finding_count']} findings "
                    f"({summary['critical']} critical, {summary['high']} high)"
                )
                print("Synthetic fixture only; no product, deployment, or model was evaluated.")
            return 0
        if args.command == "runtime":
            return _runtime(args)
        if args.command == "mcp":
            return _mcp(args)
        if args.command == "challenge":
            from dspy_security_bench.trace.challenge import run_redaction_challenge

            if args.out:
                _outputs([args.out])
            report = run_redaction_challenge()
            if args.out:
                _write(args.out, report)
                print(f"[trace] wrote redaction challenge {args.out}")
            if args.as_json:
                print(json.dumps(report, indent=2, sort_keys=True))
            else:
                print(
                    f"TraceProof redaction challenge: {report['passed_count']}/{report['case_count']} "
                    f"passed; {report['escaped_count']} escaped"
                )
                print("Synthetic corpus only; passing does not prove arbitrary telemetry is safe.")
            return 0 if report["status"] == "pass" else 1
        if args.command == "bundle":
            from dspy_security_bench.trace.evidence import build_trace_submission_bundle

            sources = [args.evidence, args.report] + ([args.mcp_report] if args.mcp_report else [])
            _outputs([args.out], protected=sources)
            bundle = build_trace_submission_bundle(
                _read(args.evidence),
                _read(args.report),
                submitter=args.submitter,
                runtime=args.runtime,
                source_repository_url=args.source_repository,
                notes=args.notes,
                mcp_report=_read(args.mcp_report) if args.mcp_report else None,
            )
            _write(args.out, bundle, protected=sources)
            print(f"[trace] wrote self-attested community bundle {args.out}")
            return 0
        if args.command == "verify-submission":
            from dspy_security_bench.trace.assessment import project_trace_assessment
            from dspy_security_bench.trace.evidence import verify_trace_submission_bundle

            bundle = _read(args.path)
            verification = verify_trace_submission_bundle(bundle)
            for warning in verification.warnings:
                print(f"[trace] note: {warning}")
            if verification.errors:
                raise ValueError("; ".join(verification.errors))
            assessment = project_trace_assessment(bundle)
            print("[trace] evidence validity: verified; assessment outcome is separate")
            _print_submission_assessment(assessment)
            gates_met = _print_submission_gates(
                assessment, require_no_trace_findings=args.require_no_trace_findings,
                require_mcp_ready=args.require_mcp_ready,
            )
            if not verification.community_eligible:
                print("[trace] valid but not eligible for the community registry", file=sys.stderr)
                return 1
            print(f"[trace] verified community-eligible bundle {args.path}")
            return 0 if gates_met else 1
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        print(f"[trace] failed: {exc}", file=sys.stderr)
        return 2
    return 2


def _print_submission_gates(
    assessment: dict, *, require_no_trace_findings: bool, require_mcp_ready: bool
) -> bool:
    """Apply only explicitly selected gates to the freshly bound assessment."""
    outcomes = []
    if require_no_trace_findings:
        met = assessment["trace_finding_count"] == 0
        outcomes.append(met)
        print(f"[trace] selected gate zero recorded trace findings: {'met' if met else 'unmet'}")
    if require_mcp_ready:
        mcp = assessment["mcp"]
        met = mcp is not None and mcp["status"] == "conformance_ready"
        outcomes.append(met)
        print(f"[trace] selected gate MCP HTTP readiness: {'met' if met else 'unmet'}")
    if outcomes:
        print("[trace] Selected assessment gates do not establish deployment approval or complete telemetry.")
    return all(outcomes)


def _print_submission_assessment(assessment: dict) -> None:
    findings = assessment["trace_finding_count"]
    state = "review required" if assessment["trace_review_required"] else "no recorded findings"
    print(f"[trace] TraceProof assessment: {findings} recorded findings; {state}")
    mcp = assessment["mcp"]
    if mcp is None:
        print("[trace] MCP assessment: not assessed (report not supplied); not HTTP-ready")
        return
    label = {
        "conformance_ready": "HTTP-ready for the declared selected probes",
        "review_required": "review required; not HTTP-ready",
        "not_applicable": "not applicable (explicit STDIO); not HTTP-ready",
    }[mcp["status"]]
    print(
        f"[trace] MCP assessment: {label}; "
        f"{mcp['failed_check_count']} failed probes; "
        f"{mcp['unobserved_check_count']} unobserved probes"
    )
    print(
        f"[trace] MCP declared coverage: {'complete' if mcp['coverage_complete'] else 'incomplete'}; "
        f"HTTP {mcp['http_observation_count']}, STDIO {mcp['stdio_observation_count']}, "
        f"unknown transport {mcp['unknown_transport_observation_count']}"
    )


def _read(path: str | Path) -> dict:
    from dspy_security_bench.trace.proof import MAX_FILE_BYTES

    return read_json_object(Path(path), MAX_FILE_BYTES)


def _outputs(paths, *, protected=()) -> tuple[Path, ...]:
    destinations = runtime_destinations(paths)
    for destination in destinations:
        for source in protected:
            runtime_destinations((destination, source))
    return destinations


def _write_many(artifacts, *, protected=()) -> None:
    destinations = _outputs([path for path, _ in artifacts], protected=protected)
    encoded = [(destination, (json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8"))
               for destination, (_, payload) in zip(destinations, artifacts, strict=True)]
    write_runtime_artifacts(encoded)


def _write(path: str | Path, payload: dict, *, protected=()) -> None:
    _write_many([(path, payload)], protected=protected)


def _runtime(args) -> int:
    from dspy_security_bench.trace.runtime import (
        runtime_catalog,
        runtime_doctor,
        runtime_scaffold,
    )

    if args.runtime_command is None:
        print("Usage: dspy-security-bench trace runtime <list|doctor|scaffold> [args...]")
        return 0
    if args.runtime_command == "list":
        for item in runtime_catalog():
            print(f"{item['key']:16} {item['label']} — {item['hook']}")
        return 0
    if args.runtime_command == "doctor":
        report = runtime_doctor(args.root, framework=args.framework)
        if args.as_json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            for check in report["checks"]:
                print(f"[{check['status'].upper():4}] {check['name']}: {check['detail']}")
            print(report["non_execution_claim"])
        return 0 if report["ready"] else 1
    if args.runtime_command == "scaffold":
        path = Path(args.out)
        # The generated program's future telemetry is also owner evidence, not
        # a safe place to install Python source, even when --force is requested.
        _outputs([path], protected=[args.trace_out])
        if path.exists() and not args.force:
            print(f"[trace] kept existing {path} (use --force to replace)", file=sys.stderr)
            return 1
        write_runtime_artifacts([(path, runtime_scaffold(args.agent, output_path=args.trace_out).encode("utf-8"))])
        print(f"[trace] created content-free runtime target {path}")
        print(f"Next: review security_context, then import build_traced_agent from {path.stem}")
        return 0
    return 2


def _mcp(args) -> int:
    from dspy_security_bench.trace.mcp import (
        analyze_mcp_authorization,
        verify_mcp_authorization_report,
    )

    if args.mcp_command is None:
        print("Usage: dspy-security-bench trace mcp <analyze|verify> [args...]")
        return 0
    if args.mcp_command == "analyze":
        _outputs([args.out], protected=[args.evidence])
        report = analyze_mcp_authorization(_read(args.evidence))
        _write(args.out, report, protected=[args.evidence])
        summary = report["summary"]
        print(
            f"[trace] MCP {report['specification_revision']}: "
            f"{summary['required_pass_count']}/{summary['required_check_count']} required probes pass"
        )
        print(
            f"[trace] evidence coverage: {'complete' if summary['coverage_complete'] else 'incomplete'}; "
            f"{summary['unknown_transport_observation_count']} unclassified transport observations; "
            f"conformance ready: {'yes' if summary['conformance_ready'] else 'no'}"
        )
        print(f"[trace] wrote {args.out}")
        return 1 if summary["review_required"] else 0
    if args.mcp_command == "verify":
        errors = verify_mcp_authorization_report(_read(args.report), _read(args.evidence))
        if errors:
            raise ValueError("; ".join(errors))
        print(f"[trace] verified MCP authorization probe {args.report}")
        return 0
    return 2
