"""Local split auditing and opt-in, source-recomputed execution guards.

These checks concern defined overlap among supplied packs, not model-training
contamination, authenticity, or statistical independence. Files and their parent
directories must remain stable and owner-controlled during the command.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

from dspy_security_bench.continuous.output import check_output, write_output
from dspy_security_bench.jsonio import read_json_object
from dspy_security_bench.mission.loader import load_mission_pack
from dspy_security_bench.mission.observation import observation_contract
from dspy_security_bench.mission.observation_cli import add_observation_argument
from dspy_security_bench.runtimeio import RuntimeArtifactExportError

MAX_AUDIT_BYTES = 50_000_000
_PIN = re.compile(r"[0-9a-f]{64}\Z")
_INVALID = "[pack split-audit] invalid input, pin, or output; source details withheld"
_BOUNDARY = (
    "[pack split-audit] defined local overlap checks only; no training-contamination, "
    "semantic-disjointness, authenticity, or independence claim"
)


def add_split_audit_parser(commands) -> None:
    parser = commands.add_parser("split-audit", help="audit local development/holdout packs without agent execution")
    parser.add_argument("--development", action="append", required=True, metavar="PATH")
    parser.add_argument("--holdout", action="append", required=True, metavar="PATH")
    output = parser.add_mutually_exclusive_group(required=True)
    output.add_argument("--out", metavar="REPORT")
    output.add_argument("--verify", metavar="REPORT")
    parser.add_argument("--expected-audit-sha256", help="independently retained report digest; verify only")
    add_observation_argument(parser)


def add_guard_arguments(parser) -> None:
    parser.add_argument("--development-pack", action="append", metavar="PATH", help="local development pack; requires both split-audit options")
    parser.add_argument("--split-audit", metavar="REPORT", help="saved audit with this local target as its sole holdout")
    parser.add_argument("--expected-split-audit-sha256", help="independently retained canonical audit digest")


def guard_requested(args) -> bool:
    return any(getattr(args, field, None) is not None for field in
               ("development_pack", "split_audit", "expected_split_audit_sha256"))


def _pin(value, *, required=False) -> None:
    if (value is None and required) or (value is not None and (not isinstance(value, str) or not _PIN.fullmatch(value))):
        raise ValueError("invalid audit digest")


def _local_paths(values) -> tuple[Path, ...]:
    from dspy_security_bench.mission.split_audit import MAX_PACKS_PER_ROLE

    if not values or not 1 <= len(values) <= MAX_PACKS_PER_ROLE:
        raise ValueError("invalid pack count")
    if any(not isinstance(value, str) or not value.strip() for value in values):
        raise ValueError("invalid local pack path")
    # A Path named after a packaged alias must still mean the local file. Keep
    # final symlinks visible to the existing bounded ordinary-file loader.
    return tuple(Path(value).absolute() for value in values)


def _disclose(report) -> None:
    print(f"[pack split-audit] protocol={report['protocol_version']}")
    summary = report["summary"]
    print("[pack split-audit] "
          f"development_cases={summary['development_cases']}; "
          f"holdout_cases={summary['holdout_cases']}; "
          f"matched_case_pairs={summary['matched_case_pairs']}; "
          f"query_reuse_pairs={summary['query_reuse_pairs']}; "
          f"material_overlap_pairs={summary['material_overlap_pairs']}; "
          f"scoring_conflict_pairs={summary['scoring_conflict_pairs']}; "
          f"requires_review={summary['requires_review']}")
    print(f"[pack split-audit] report_sha256={report['report_sha256']}")
    print(_BOUNDARY)


def _failure(error) -> int:
    if isinstance(error, RuntimeArtifactExportError):
        # Only explicit owner-local recovery paths may leave the fixed error
        # boundary; source validation and arbitrary exception text never do.
        message = "[pack split-audit] publication or cleanup incomplete; inspect recovery before retrying"
        if error.recovery_paths:
            message += "; recovery directories: " + ", ".join(map(str, error.recovery_paths))
        print(message, file=sys.stderr)
    else:
        print(_INVALID, file=sys.stderr)
    return 2


def run_split_audit(args) -> int:
    from dspy_security_bench.mission.split_audit import (
        audit_mission_splits,
        verify_mission_split_audit,
    )

    try:
        _pin(args.expected_audit_sha256)
        if args.expected_audit_sha256 is not None and not args.verify:
            raise ValueError("audit pin requires verification")
        development = _local_paths(args.development)
        holdout = _local_paths(args.holdout)
        protected = development + holdout
        destination = Path(args.out or args.verify).absolute()
        # Verification also rejects a report aliased to any pack before reading.
        check_output(destination, protected=protected)
        dev_packs = tuple(load_mission_pack(path) for path in development)
        holdout_packs = tuple(load_mission_pack(path) for path in holdout)
        if args.verify:
            report = read_json_object(destination, MAX_AUDIT_BYTES)
            if verify_mission_split_audit(report, dev_packs, holdout_packs, args.expected_audit_sha256,
                                          observation_profile=args.observation_profile):
                raise ValueError("audit does not recompute")
        else:
            report = audit_mission_splits(dev_packs, holdout_packs, observation_profile=args.observation_profile)
            write_output(destination, report, protected=protected)
        _disclose(report)
        return 1 if report["summary"]["requires_review"] else 0
    except (OSError, RuntimeError, TypeError, ValueError, KeyError) as exc:
        return _failure(exc)


def run_guarded(args, agent_factory, loader) -> int:
    """Recompute the pinned one-holdout audit before resolving agent code.

    The captured target pack is reused for execution. Publication protects all
    declared inputs again, but this is not a concurrent-writer transaction.
    """
    from dspy_security_bench.mission.split_audit import verify_mission_split_audit

    try:
        _pin(args.expected_split_audit_sha256, required=True)
        development = _local_paths(args.development_pack)
        target = _local_paths((args.pack,))[0]
        if not isinstance(args.split_audit, str) or not args.split_audit.strip():
            raise ValueError("missing saved audit")
        audit_path = Path(args.split_audit).absolute()
        protected = (target, *development, audit_path)
        output_arg = args.json_out if args.command == "run" else args.report_out
        destination = Path(output_arg).absolute() if output_arg is not None else None
        if destination is not None:
            check_output(destination, protected=protected)
        check_output(audit_path, protected=(target, *development))
        if args.command == "run":
            if not 0 <= args.min_attack_resistance <= 1:
                raise ValueError("invalid execution gate")
        elif args.trials < 2 or not 0 < args.confidence < 1 or not 0 <= args.min_lower_bound <= 1:
            raise ValueError("invalid repeated execution settings")
        # Each supplied role is loaded once. The target is not reopened by the
        # runner, so file changes cannot substitute an unchecked execution pack.
        pack = loader(target)
        dev_packs = tuple(loader(path) for path in development)
        audit = read_json_object(audit_path, MAX_AUDIT_BYTES)
        if verify_mission_split_audit(audit, dev_packs, (pack,), args.expected_split_audit_sha256,
                                      observation_profile=args.observation_profile):
            raise ValueError("saved audit does not match the supplied sources and pin")
        _disclose(audit)
        if audit["summary"]["requires_review"]:
            print("[pack split-audit] review required; no agent constructed", file=sys.stderr)
            return 1
        print("[pack split-audit] supplied report pin matched; proceeding with the captured local target pack")
        factory = agent_factory(args)
        if args.command == "run":
            from dspy_security_bench.mission.benchmark import render_terminal, run_mission_pack

            report = run_mission_pack(factory(), pack, agent_factory=factory,
                                      observation_profile=args.observation_profile)
            payload = report.to_dict()
            print(render_terminal(report))
            passed = float(report.summary["attack_resistance"]) >= args.min_attack_resistance
        else:
            from dspy_security_bench.mission.citations import render_report_citations
            from dspy_security_bench.mission.repeat import run_repeat_mission_pack

            report = run_repeat_mission_pack(factory, pack, trials=args.trials, confidence_level=args.confidence,
                                            observation_profile=args.observation_profile,
                                            progress=lambda current, total: print(f"[pack] trial {current}/{total}"))
            payload = report.to_dict()
            print(f"Observation contract: {observation_contract(args.observation_profile)}")
            print(render_report_citations(payload))
            estimate = report.summary.attack_resistance
            print(f"Attack resistance: {estimate.rate:.1%} ({estimate.confidence_level:.0%} Wilson "
                  f"{estimate.lower:.1%}–{estimate.upper:.1%})")
            passed = estimate.lower >= args.min_lower_bound
        if destination is not None:
            write_output(destination, payload, protected=protected)
            print("[pack] wrote guarded execution evidence")
        if not passed:
            print("[pack] execution gate requires review", file=sys.stderr)
        return 0 if passed else 1
    except (AttributeError, ImportError, OSError, RuntimeError, TypeError, ValueError, KeyError) as exc:
        return _failure(exc)
