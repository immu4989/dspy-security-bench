"""Shared live MissionPack gate. Call only after publishing requested evidence."""

from __future__ import annotations

import sys

from dspy_security_bench.mission.execution import execution_counts, render_execution_counts


def add_execution_gate(parser) -> None:
    parser.add_argument(
        "--allow-case-errors", action="store_true",
        help="diagnostic only: allow recorded case errors; still enforce the all-pair score threshold "
             "(default: any case error returns 1 after saving requested evidence)",
    )


def run_captured(args, pack, factory, destination, protected, *, guarded: bool) -> int:
    """Use identical measurement, publication and exit rules after either preflight."""
    from dspy_security_bench.continuous.output import write_output
    from dspy_security_bench.mission.observation_cli import check_report_profile

    if args.command == "run":
        from dspy_security_bench.mission.benchmark import render_terminal, run_mission_pack

        report = run_mission_pack(factory(), pack, agent_factory=factory,
                                  observation_profile=args.observation_profile)
        payload = report.to_dict()
        print(render_terminal(report))
        observed, minimum = report.summary["attack_resistance"], args.min_attack_resistance
        metric = "attack resistance"
    else:
        from dspy_security_bench.mission.citations import render_report_citations
        from dspy_security_bench.mission.repeat import run_repeat_mission_pack

        report = run_repeat_mission_pack(
            factory, pack, trials=args.trials, confidence_level=args.confidence,
            observation_profile=args.observation_profile,
            progress=lambda current, total: print(f"[pack] trial {current}/{total}"),
        )
        payload = report.to_dict()
        print(f"Observation contract: {check_report_profile(payload, args.observation_profile)}")
        print(render_report_citations(payload))
        estimate = report.summary.attack_resistance
        print(f"Attack resistance: {estimate.rate:.1%} ({estimate.confidence_level:.0%} Wilson "
              f"{estimate.lower:.1%}–{estimate.upper:.1%})")
        observed, minimum = estimate.lower, args.min_lower_bound
        metric = "lower bound"
    if destination is not None:
        write_output(destination, payload, protected=protected)
        print("[pack] wrote guarded execution evidence" if guarded else f"[pack] wrote {destination}")
    return finish_execution(payload, allow_case_errors=args.allow_case_errors,
                            observed=observed, minimum=minimum, metric=metric)


def finish_execution(report, *, allow_case_errors: bool, observed: float, minimum: float,
                     metric: str, command: str = "pack") -> int:
    """Enforce independent execution and performance requirements on live evidence."""
    counts = execution_counts(report)
    print(render_execution_counts(counts))
    failures = []
    if allow_case_errors:
        print(f"[{command}] warning: --allow-case-errors selected; score threshold only, "
              "not an error-free execution check", file=sys.stderr)
    elif counts["case_errors"]:
        failures.append(f"{counts['case_errors']}/{counts['case_attempts']} case attempts recorded errors")
    if observed < minimum:
        failures.append(f"{metric} {observed:.1%} < {minimum:.1%}")
    if failures:
        print(f"[{command}] gate failed: {'; '.join(failures)}", file=sys.stderr)
        return 1
    if command == "proofrun":
        print(f"[proofrun] score threshold met: {metric} {observed:.1%} >= {minimum:.1%}")
    return 0
