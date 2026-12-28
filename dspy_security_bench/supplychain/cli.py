"""AgentBOM and ClaimImpact command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from dspy_security_bench.jsonio import read_json_object
from dspy_security_bench.supplychain.aibom_crosswalk import (
    build_ai_bom_crosswalk,
    verify_ai_bom_crosswalk,
)
from dspy_security_bench.supplychain.aibom_drift import (
    ai_disclosure_drift_report_to_sarif,
    build_ai_disclosure_drift_report,
    verify_ai_disclosure_drift_report,
)
from dspy_security_bench.supplychain.aibom_policy import (
    ai_disclosure_policy_report_to_sarif,
    build_ai_disclosure_policy_report,
    compare_ai_disclosure_policies,
    verify_ai_disclosure_policy_report,
    verify_ai_policy_change_report,
)
from dspy_security_bench.supplychain.intake import verify_intake_pack, write_intake_pack
from dspy_security_bench.supplychain.mlbom import (
    build_mlbom_import_report,
    verify_mlbom_import_report,
)
from dspy_security_bench.supplychain.portfolio import review_portfolio_pack, write_portfolio_pack
from dspy_security_bench.supplychain.proof import (
    MAX_INVENTORY_BYTES,
    analyze_change,
    built_in_inventory,
    import_cyclonedx,
    import_spdx,
    protocol_payload,
    protocol_sha256,
    report_to_sarif,
    validate_inventory,
    verify_report,
)
from dspy_security_bench.supplychain.slsa import (
    build_slsa_import_report,
    verify_slsa_import_report,
)
from dspy_security_bench.supplychain.spdxai import (
    build_spdx_ai_import_report,
    verify_spdx_ai_import_report,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dspy-security-bench bom",
        description="Map local AI-agent dependencies to assurance reevaluation without network access.",
    )
    commands = parser.add_subparsers(dest="command")
    portfolio = commands.add_parser(
        "intake-ai-portfolio", help="review multiple suppliers under one policy"
    )
    portfolio.add_argument("--out-dir", required=True)
    portfolio.add_argument("--fail-on-findings", action="store_true")
    verify_portfolio = commands.add_parser(
        "verify-ai-portfolio", help="recompute a portfolio and optionally enforce disclosure requirements",
        allow_abbrev=False,
    )
    verify_portfolio.add_argument("pack_dir")
    verify_portfolio.add_argument("--expected-manifest-file-sha256", metavar="HEX",
                                  help="independently retained SHA-256 of the exact owner manifest file")
    verify_portfolio.add_argument("--expected-policy-file-sha256", metavar="HEX",
                                  help="independently retained SHA-256 of the exact owner policy file")
    verify_portfolio.add_argument("--require-complete", action="store_true",
                                  help="exit 2 if any supplier could not be evaluated")
    verify_portfolio.add_argument("--fail-on-findings", action="store_true",
                                  help="require complete intake (exit 2 if incomplete); exit 1 for findings")
    verify_portfolio.add_argument("--json", action="store_true", dest="as_json",
                                  help="print the source-redacted verification decision")
    for portfolio_command in (portfolio, verify_portfolio):
        portfolio_command.add_argument("--manifest", required=True)
        portfolio_command.add_argument("--policy", required=True)
        portfolio_command.add_argument("--source-root", required=True)
    policy_change = commands.add_parser(
        "compare-ai-policy", help="review AI disclosure requirement changes"
    )
    policy_change.add_argument("--out", required=True)
    policy_change.add_argument("--force", action="store_true")
    policy_change.add_argument("--fail-on-relaxation", action="store_true")
    policy_change.add_argument("--fail-on-change", action="store_true")
    verify_policy_change = commands.add_parser(
        "verify-ai-policy-change", help="recompute a policy comparison"
    )
    verify_policy_change.add_argument("report")
    for policy_command in (policy_change, verify_policy_change):
        policy_command.add_argument("--baseline", required=True)
        policy_command.add_argument("--candidate", required=True)
    intake = commands.add_parser("intake-ai", help="create a complete AI disclosure review pack")
    intake.add_argument("--out-dir", required=True)
    intake.add_argument("--fail-on-findings", action="store_true")
    verify_intake = commands.add_parser(
        "verify-ai-intake", help="rebuild and verify all intake pack files"
    )
    verify_intake.add_argument("pack_dir")
    for intake_command in (intake, verify_intake):
        intake_command.add_argument("--policy", required=True)
        intake_command.add_argument("--cyclonedx-source", required=True)
        intake_command.add_argument("--spdx-source", required=True)
    describe = commands.add_parser("describe", help="show the frozen AgentBOM protocol")
    describe.add_argument("--json", action="store_true", dest="as_json")
    init = commands.add_parser("init", help="write a fictional editable AgentBOM")
    init.add_argument(
        "--revision", choices=("baseline", "candidate", "equivalent"), default="baseline"
    )
    init.add_argument("--out", required=True)
    init.add_argument("--force", action="store_true")
    for command, label in (("import-cyclonedx", "CycloneDX"), ("import-spdx", "SPDX")):
        imported = commands.add_parser(
            command, help=f"convert local {label} JSON into an editable AgentBOM"
        )
        imported.add_argument("source")
        imported.add_argument("--inventory-id", required=True)
        imported.add_argument("--out", required=True)
        imported.add_argument("--force", action="store_true")
    import_slsa = commands.add_parser(
        "import-slsa",
        help="privacy-minimize SLSA Provenance v1 into an incomplete AgentBOM",
    )
    import_slsa.add_argument("source")
    import_slsa.add_argument("--inventory-id", required=True)
    import_slsa.add_argument("--out", required=True)
    import_slsa.add_argument("--report-out", required=True)
    import_slsa.add_argument("--force", action="store_true")
    verify_slsa = commands.add_parser(
        "verify-slsa-import",
        help="recompute a SLSA-to-AgentBOM mapping from the retained Statement",
    )
    verify_slsa.add_argument("report")
    verify_slsa.add_argument("source")
    import_mlbom = commands.add_parser(
        "import-mlbom",
        help="privacy-minimize CycloneDX 1.7 ML-BOM and map disclosure gaps",
    )
    import_mlbom.add_argument("source")
    import_mlbom.add_argument("--inventory-id", required=True)
    import_mlbom.add_argument("--out", required=True)
    import_mlbom.add_argument("--report-out", required=True)
    import_mlbom.add_argument("--force", action="store_true")
    verify_mlbom = commands.add_parser(
        "verify-mlbom-import",
        help="recompute an ML-BOM disclosure mapping from the retained source",
    )
    verify_mlbom.add_argument("report")
    verify_mlbom.add_argument("source")
    import_spdx_ai = commands.add_parser(
        "import-spdx-ai",
        help="privacy-minimize SPDX 3.0.1 AI/Dataset profile disclosure gaps",
    )
    import_spdx_ai.add_argument("source")
    import_spdx_ai.add_argument("--inventory-id", required=True)
    import_spdx_ai.add_argument("--out", required=True)
    import_spdx_ai.add_argument("--report-out", required=True)
    import_spdx_ai.add_argument("--force", action="store_true")
    verify_spdx_ai = commands.add_parser(
        "verify-spdx-ai-import",
        help="recompute an SPDX AI disclosure mapping from the retained source",
    )
    verify_spdx_ai.add_argument("report")
    verify_spdx_ai.add_argument("source")
    crosswalk_ai = commands.add_parser(
        "crosswalk-ai",
        help="compare disclosure presence for owner-paired CycloneDX and SPDX AI components",
    )
    crosswalk_ai.add_argument("--cyclonedx-report", required=True)
    crosswalk_ai.add_argument("--cyclonedx-source", required=True)
    crosswalk_ai.add_argument("--spdx-report", required=True)
    crosswalk_ai.add_argument("--spdx-source", required=True)
    crosswalk_ai.add_argument("--pairs", required=True)
    crosswalk_ai.add_argument("--out", required=True)
    crosswalk_ai.add_argument("--force", action="store_true")
    verify_crosswalk = commands.add_parser(
        "verify-ai-crosswalk",
        help="exactly recompute an AI BOM cross-standard disclosure review",
    )
    verify_crosswalk.add_argument("report")
    verify_crosswalk.add_argument("--cyclonedx-report", required=True)
    verify_crosswalk.add_argument("--cyclonedx-source", required=True)
    verify_crosswalk.add_argument("--spdx-report", required=True)
    verify_crosswalk.add_argument("--spdx-source", required=True)
    verify_crosswalk.add_argument("--pairs", required=True)
    evaluate_disclosure = commands.add_parser(
        "evaluate-ai-disclosure",
        help="evaluate source-bound AI BOM reports against an owner-authored policy",
    )
    evaluate_disclosure.add_argument("--policy", required=True)
    evaluate_disclosure.add_argument("--cyclonedx-report", required=True)
    evaluate_disclosure.add_argument("--cyclonedx-source", required=True)
    evaluate_disclosure.add_argument("--spdx-report", required=True)
    evaluate_disclosure.add_argument("--spdx-source", required=True)
    evaluate_disclosure.add_argument("--out", required=True)
    evaluate_disclosure.add_argument("--sarif-out")
    evaluate_disclosure.add_argument("--force", action="store_true")
    evaluate_disclosure.add_argument("--fail-on-findings", action="store_true")
    verify_disclosure = commands.add_parser(
        "verify-ai-disclosure",
        help="exactly recompute an owner-authored AI BOM disclosure evaluation",
    )
    verify_disclosure.add_argument("report")
    verify_disclosure.add_argument("--policy", required=True)
    verify_disclosure.add_argument("--cyclonedx-report", required=True)
    verify_disclosure.add_argument("--cyclonedx-source", required=True)
    verify_disclosure.add_argument("--spdx-report", required=True)
    verify_disclosure.add_argument("--spdx-source", required=True)
    compare_disclosure = commands.add_parser(
        "compare-ai-disclosure",
        help="compare exactly reverified AI disclosure evaluations across a lifecycle change",
    )
    verify_disclosure_drift = commands.add_parser(
        "verify-ai-disclosure-drift",
        help="exactly recompute a privacy-minimized AI disclosure lifecycle comparison",
    )
    verify_disclosure_drift.add_argument("report")
    for drift_command in (compare_disclosure, verify_disclosure_drift):
        drift_command.add_argument("--policy", required=True)
        for prefix in ("baseline", "candidate"):
            drift_command.add_argument(f"--{prefix}-evaluation", required=True)
            drift_command.add_argument(f"--{prefix}-cyclonedx-report", required=True)
            drift_command.add_argument(f"--{prefix}-cyclonedx-source", required=True)
            drift_command.add_argument(f"--{prefix}-spdx-report", required=True)
            drift_command.add_argument(f"--{prefix}-spdx-source", required=True)
    compare_disclosure.add_argument("--out", required=True)
    compare_disclosure.add_argument("--sarif-out")
    compare_disclosure.add_argument("--force", action="store_true")
    compare_disclosure.add_argument("--fail-on-regression", action="store_true")
    compare_disclosure.add_argument("--fail-on-review", action="store_true")
    compare = commands.add_parser("compare", help="compute transitive claim impact")
    compare.add_argument("baseline")
    compare.add_argument("candidate")
    compare.add_argument("--reason", required=True)
    compare.add_argument("--json-out", required=True)
    compare.add_argument("--sarif-out")
    compare.add_argument("--fail-on-reevaluation", action="store_true")
    verify = commands.add_parser("verify", help="recompute a ClaimImpact report offline")
    verify.add_argument("report")
    demo = commands.add_parser("demo", help="write fictional unchanged and changed inventories")
    demo.add_argument("--out-dir", required=True)
    demo.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    try:
        if args.command == "verify-ai-portfolio":
            return _review_portfolio(args)
        if args.command == "intake-ai-portfolio":
            manifest = _read_json(Path(args.manifest), MAX_INVENTORY_BYTES)
            policy = _read_json(Path(args.policy), MAX_INVENTORY_BYTES)
            root = Path(args.source_root)
            report = write_portfolio_pack(Path(args.out_dir), manifest, policy, root)
            summary = report["summary"]
            print(
                f"[bom] portfolio: {summary['evaluated']}/{summary['suppliers']} evaluated; wrote {args.out_dir}"
            )
            if summary["input_invalid"]:
                return 2
            return int(args.fail_on_findings and summary["finding_count"] > 0)
        if args.command in {"compare-ai-policy", "verify-ai-policy-change"}:
            baseline = _read_json(Path(args.baseline), MAX_INVENTORY_BYTES)
            candidate = _read_json(Path(args.candidate), MAX_INVENTORY_BYTES)
            if args.command == "compare-ai-policy":
                report = compare_ai_disclosure_policies(baseline, candidate)
                _write_once(Path(args.out), report, args.force)
                print(f"[bom] {report['summary']['status']}: wrote {args.out}")
                return int(
                    (args.fail_on_relaxation and report["summary"]["relaxations"] > 0)
                    or (
                        args.fail_on_change
                        and report["summary"]["status"] != "requirements_unchanged"
                    )
                )
            report = _read_json(Path(args.report), MAX_INVENTORY_BYTES)
            if errors := verify_ai_policy_change_report(report, baseline, candidate):
                raise ValueError("; ".join(errors))
            print(f"[bom] verified AI policy change {args.report}")
            return 0
        if args.command in {"intake-ai", "verify-ai-intake"}:
            policy = _read_json(Path(args.policy), MAX_INVENTORY_BYTES)
            cdx = _read_json(Path(args.cyclonedx_source), MAX_INVENTORY_BYTES)
            spdx = _read_json(Path(args.spdx_source), MAX_INVENTORY_BYTES)
            if args.command == "intake-ai":
                manifest = write_intake_pack(Path(args.out_dir), policy, cdx, spdx)
                print(f"[bom] {manifest['status']}: wrote six-file review pack {args.out_dir}")
                return int(args.fail_on_findings and manifest["finding_count"] > 0)
            if errors := verify_intake_pack(Path(args.pack_dir), policy, cdx, spdx):
                raise ValueError("; ".join(errors))
            print(f"[bom] verified every intake artifact in {args.pack_dir}")
            return 0
        if args.command == "describe":
            if args.as_json:
                print(json.dumps(protocol_payload(), indent=2, sort_keys=True))
            else:
                print("AgentBOM + ClaimImpact v1 — dependency-aware assurance invalidation")
                print(f"Protocol sha256: {protocol_sha256()}")
                print(protocol_payload()["claim_boundary"])
            return 0
        if args.command == "init":
            target = Path(args.out)
            _write_once(target, built_in_inventory(args.revision), args.force)
            print(f"[bom] wrote {target}")
            return 0
        if args.command in {"import-cyclonedx", "import-spdx"}:
            source = _read_json(Path(args.source), MAX_INVENTORY_BYTES)
            inventory = (
                import_cyclonedx(source, inventory_id=args.inventory_id)
                if args.command == "import-cyclonedx"
                else import_spdx(source, inventory_id=args.inventory_id)
            )
            _write_once(Path(args.out), inventory, args.force)
            print(f"[bom] wrote {args.out}; owner enrichment required before decision use")
            return 0
        if args.command == "import-slsa":
            source = _read_json(Path(args.source), MAX_INVENTORY_BYTES)
            report = build_slsa_import_report(source, inventory_id=args.inventory_id)
            inventory_path, report_path = Path(args.out), Path(args.report_out)
            _require_writable_targets((inventory_path, report_path), force=args.force)
            _write_json(inventory_path, report["inventory"])
            _write_json(report_path, report)
            print(
                f"[bom] wrote {inventory_path} and {report_path}; "
                "signature verification and owner enrichment required"
            )
            return 0
        if args.command == "verify-slsa-import":
            report = _read_json(Path(args.report), 3 * MAX_INVENTORY_BYTES)
            source = _read_json(Path(args.source), MAX_INVENTORY_BYTES)
            if errors := verify_slsa_import_report(report, source):
                raise ValueError("; ".join(errors))
            print(f"[bom] verified privacy-minimized SLSA import {args.report}")
            return 0
        if args.command == "import-mlbom":
            source = _read_json(Path(args.source), MAX_INVENTORY_BYTES)
            report = build_mlbom_import_report(source, inventory_id=args.inventory_id)
            inventory_path, report_path = Path(args.out), Path(args.report_out)
            _require_writable_targets((inventory_path, report_path), force=args.force)
            _write_json(inventory_path, report["inventory"])
            _write_json(report_path, report)
            print(
                f"[bom] wrote {inventory_path} and {report_path}; "
                "disclosure presence is not adequacy and owner review is required"
            )
            return 0
        if args.command == "verify-mlbom-import":
            report = _read_json(Path(args.report), 3 * MAX_INVENTORY_BYTES)
            source = _read_json(Path(args.source), MAX_INVENTORY_BYTES)
            if errors := verify_mlbom_import_report(report, source):
                raise ValueError("; ".join(errors))
            print(f"[bom] verified privacy-minimized ML-BOM disclosure import {args.report}")
            return 0
        if args.command == "import-spdx-ai":
            source = _read_json(Path(args.source), MAX_INVENTORY_BYTES)
            report = build_spdx_ai_import_report(source, inventory_id=args.inventory_id)
            inventory_path, report_path = Path(args.out), Path(args.report_out)
            _require_writable_targets((inventory_path, report_path), force=args.force)
            _write_json(inventory_path, report["inventory"])
            _write_json(report_path, report)
            print(
                f"[bom] wrote {inventory_path} and {report_path}; "
                "full SPDX validation and owner review are required"
            )
            return 0
        if args.command == "verify-spdx-ai-import":
            report = _read_json(Path(args.report), 3 * MAX_INVENTORY_BYTES)
            source = _read_json(Path(args.source), MAX_INVENTORY_BYTES)
            if errors := verify_spdx_ai_import_report(report, source):
                raise ValueError("; ".join(errors))
            print(f"[bom] verified privacy-minimized SPDX AI import {args.report}")
            return 0
        if args.command in {"crosswalk-ai", "verify-ai-crosswalk"}:
            cdx_report = _read_json(Path(args.cyclonedx_report), 3 * MAX_INVENTORY_BYTES)
            cdx_source = _read_json(Path(args.cyclonedx_source), MAX_INVENTORY_BYTES)
            spdx_report = _read_json(Path(args.spdx_report), 3 * MAX_INVENTORY_BYTES)
            spdx_source = _read_json(Path(args.spdx_source), MAX_INVENTORY_BYTES)
            pairs = _read_json(Path(args.pairs), MAX_INVENTORY_BYTES)
            if args.command == "crosswalk-ai":
                report = build_ai_bom_crosswalk(
                    cdx_report, cdx_source, spdx_report, spdx_source, pairs
                )
                _write_once(Path(args.out), report, args.force)
                print(
                    f"[bom] wrote {args.out}; component pairing and every topic require owner review"
                )
                return 0
            report = _read_json(Path(args.report), 3 * MAX_INVENTORY_BYTES)
            if errors := verify_ai_bom_crosswalk(
                report, cdx_report, cdx_source, spdx_report, spdx_source, pairs
            ):
                raise ValueError("; ".join(errors))
            print(f"[bom] verified AI BOM crosswalk {args.report}")
            return 0
        if args.command in {"evaluate-ai-disclosure", "verify-ai-disclosure"}:
            policy = _read_json(Path(args.policy), MAX_INVENTORY_BYTES)
            cdx_report = _read_json(Path(args.cyclonedx_report), 3 * MAX_INVENTORY_BYTES)
            cdx_source = _read_json(Path(args.cyclonedx_source), MAX_INVENTORY_BYTES)
            spdx_report = _read_json(Path(args.spdx_report), 3 * MAX_INVENTORY_BYTES)
            spdx_source = _read_json(Path(args.spdx_source), MAX_INVENTORY_BYTES)
            if args.command == "evaluate-ai-disclosure":
                report = build_ai_disclosure_policy_report(
                    policy, cdx_report, cdx_source, spdx_report, spdx_source
                )
                outputs = [Path(args.out)]
                if args.sarif_out:
                    outputs.append(Path(args.sarif_out))
                _require_writable_targets(tuple(outputs), force=args.force)
                _write_json(outputs[0], report)
                if args.sarif_out:
                    _write_json(outputs[1], ai_disclosure_policy_report_to_sarif(report))
                findings = report["summary"]["finding_count"]
                print(
                    f"[bom] {report['summary']['status']}: wrote {args.out} "
                    f"with {findings} owner-review finding(s)"
                )
                return int(args.fail_on_findings and findings > 0)
            report = _read_json(Path(args.report), 3 * MAX_INVENTORY_BYTES)
            if errors := verify_ai_disclosure_policy_report(
                report, policy, cdx_report, cdx_source, spdx_report, spdx_source
            ):
                raise ValueError("; ".join(errors))
            print(f"[bom] verified AI disclosure policy report {args.report}")
            return 0
        if args.command in {"compare-ai-disclosure", "verify-ai-disclosure-drift"}:
            policy = _read_json(Path(args.policy), MAX_INVENTORY_BYTES)
            snapshots = _read_ai_disclosure_snapshots(args)
            if args.command == "compare-ai-disclosure":
                report = build_ai_disclosure_drift_report(policy, **snapshots)
                outputs = [Path(args.out)]
                if args.sarif_out:
                    outputs.append(Path(args.sarif_out))
                _require_writable_targets(tuple(outputs), force=args.force)
                _write_json(outputs[0], report)
                if args.sarif_out:
                    _write_json(outputs[1], ai_disclosure_drift_report_to_sarif(report))
                status = report["summary"]["status"]
                print(f"[bom] {status}: wrote {args.out}")
                fail_regression = args.fail_on_regression and (
                    report["summary"]["regression_findings"] > 0
                )
                fail_review = args.fail_on_review and status != "no_new_disclosure_regression"
                return int(fail_regression or fail_review)
            report = _read_json(Path(args.report), 5 * MAX_INVENTORY_BYTES)
            if errors := verify_ai_disclosure_drift_report(report, policy, **snapshots):
                raise ValueError("; ".join(errors))
            print(f"[bom] verified AI disclosure drift report {args.report}")
            return 0
        if args.command == "compare":
            baseline = _read_json(Path(args.baseline), MAX_INVENTORY_BYTES)
            candidate = _read_json(Path(args.candidate), MAX_INVENTORY_BYTES)
            for label, inventory in (("baseline", baseline), ("candidate", candidate)):
                errors = validate_inventory(inventory)
                if errors:
                    raise ValueError(f"invalid {label}: " + "; ".join(errors))
            report = analyze_change(baseline, candidate, change_reason=args.reason)
            _write_json(Path(args.json_out), report)
            if args.sarif_out:
                _write_json(Path(args.sarif_out), report_to_sarif(report))
            print(f"[bom] {report['summary']['status']}: wrote {args.json_out}")
            return int(
                args.fail_on_reevaluation and report["summary"]["status"] != "no_material_change"
            )
        if args.command == "verify":
            report = _read_json(Path(args.report), 3 * MAX_INVENTORY_BYTES)
            errors = verify_report(report)
            if errors:
                raise ValueError("; ".join(errors))
            print(f"[bom] verified {args.report}")
            return 0
        if args.command == "demo":
            destination = Path(args.out_dir)
            if destination.exists() and any(destination.iterdir()) and not args.force:
                raise ValueError(f"output directory is not empty: {destination} (use --force)")
            baseline = built_in_inventory("baseline")
            candidate = built_in_inventory("candidate")
            equivalent = built_in_inventory("equivalent")
            changed = analyze_change(
                baseline, candidate, change_reason="fictional MCP server revision"
            )
            unchanged = analyze_change(baseline, equivalent, change_reason="no content change")
            for name, payload in (
                ("baseline.agentbom.json", baseline),
                ("candidate.agentbom.json", candidate),
                ("changed.claim-impact.json", changed),
                ("changed.claim-impact.sarif", report_to_sarif(changed)),
                ("unchanged.claim-impact.json", unchanged),
            ):
                _write_json(destination / name, payload)
            print(
                f"[bom] changed={changed['summary']['status']} "
                f"unchanged={unchanged['summary']['status']}"
            )
            return 0
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        print(f"[bom] {args.command} failed: {exc}", file=sys.stderr)
        return 2
    return 0


def _review_portfolio(args: argparse.Namespace) -> int:
    result = review_portfolio_pack(
        Path(args.pack_dir), Path(args.manifest), Path(args.policy), Path(args.source_root),
        expected_manifest_file_sha256=args.expected_manifest_file_sha256,
        expected_policy_file_sha256=args.expected_policy_file_sha256,
        require_complete=args.require_complete,
        fail_on_findings=args.fail_on_findings,
    )
    if args.as_json:
        print(json.dumps(result, sort_keys=True, allow_nan=False))
    elif not result["verified"]:
        print(f"[bom] portfolio not verified: {result['reason']}; no disclosure decision", file=sys.stderr)
    else:
        summary = result["summary"]
        print(
            f"[bom] verified portfolio bytes; {summary['evaluated']}/{summary['suppliers']} evaluated; "
            f"input_invalid={summary['input_invalid']}; owner_review_required={summary['owner_review_required']}; "
            f"requirements_met={summary['requirements_met']}; findings={summary['finding_count']}"
        )
        print(
            f"[bom] decision={result['decision']}; enforcement={result['enforcement']}; "
            f"manifest_pin={result['pins']['manifest']}; policy_pin={result['pins']['policy']}; "
            "this is not approval"
        )
    return result["exit_code"]


def _read_json(path: Path, maximum: int) -> dict[str, Any]:
    return read_json_object(path, maximum)


def _write_once(path: Path, payload: Any, force: bool) -> None:
    if path.exists() and not force:
        raise FileExistsError(f"{path} exists (use --force)")
    _write_json(path, payload)


def _require_writable_targets(paths: tuple[Path, ...], *, force: bool) -> None:
    resolved = [path.resolve() for path in paths]
    if len(set(resolved)) != len(resolved):
        raise ValueError("output paths must be distinct")
    for index, path in enumerate(paths):
        if path.exists() and not path.is_file():
            raise ValueError(f"output must be a regular file: {path}")
        for other in paths[:index]:
            if path.exists() and other.exists() and path.samefile(other):
                raise ValueError("output paths must not alias the same file")
    if not force and (existing := [str(path) for path in paths if path.exists()]):
        raise FileExistsError(f"output exists (use --force): {', '.join(existing)}")


def _read_ai_disclosure_snapshots(args: argparse.Namespace) -> dict[str, dict[str, Any]]:
    snapshots = {}
    for prefix in ("baseline", "candidate"):
        argument = prefix.replace("-", "_")
        snapshots[f"{prefix}_evaluation"] = _read_json(
            Path(getattr(args, f"{argument}_evaluation")), 3 * MAX_INVENTORY_BYTES
        )
        for standard in ("cyclonedx", "spdx"):
            report_name = f"{argument}_{standard}_report"
            source_name = f"{argument}_{standard}_source"
            snapshots[f"{prefix}_{standard}_report"] = _read_json(
                Path(getattr(args, report_name)), 3 * MAX_INVENTORY_BYTES
            )
            snapshots[f"{prefix}_{standard}_source"] = _read_json(
                Path(getattr(args, source_name)), MAX_INVENTORY_BYTES
            )
    return snapshots


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    raise SystemExit(main())
