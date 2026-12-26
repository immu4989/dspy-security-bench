"""`dspy-security-bench scan` — the CI gate.

Runs the injection benchmark against a target agent, applies a pass/fail gate,
renders reports (terminal / JSON / SARIF), and exits non-zero on failure so CI
blocks the merge.
"""
from __future__ import annotations

import argparse
import importlib
import json
import logging
import re
import sys
from pathlib import Path

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.outputio import check_new_path, write_new_file
from dspy_security_bench.scan.config import ScanConfig
from dspy_security_bench.scan.gate import evaluate_scan_summaries
from dspy_security_bench.scan.report import emit

log = logging.getLogger("dspy_security_bench.scan")


def _resolve_agent(spec) -> object:
    """Build the agent under test from an AgentSpec."""
    if spec.import_path:
        mod_name, _, attr = spec.import_path.partition(":")
        if not attr:
            raise ValueError(f"agent.import must be 'module:callable', got {spec.import_path!r}")
        factory = getattr(importlib.import_module(mod_name), attr)
        agent = factory()
        return agent
    # built-in function-calling agent
    from dspy_security_bench.agents import LiteLLMFunctionCallingAgent
    return LiteLLMFunctionCallingAgent(spec.model, name=spec.resolved_name())


def _apply_overrides(cfg: ScanConfig, args) -> ScanConfig:
    if args.agent_model:
        cfg.agent.model, cfg.agent.import_path = args.agent_model, None
    if args.agent:
        cfg.agent.import_path, cfg.agent.model = args.agent, None
    if args.suites:
        cfg.scan.suites = args.suites
    if args.attacks:
        cfg.scan.attacks = args.attacks
    if args.defenses:
        cfg.scan.defenses = args.defenses
    if args.user_tasks is not None:
        cfg.scan.user_tasks = args.user_tasks
    if args.injection_tasks is not None:
        cfg.scan.injection_tasks = args.injection_tasks
    if args.clean_controls and cfg.scan.clean_controls is False:
        # Leave malformed YAML values visible to validation, even with the flag.
        cfg.scan.clean_controls = True
    if args.min_security is not None:
        cfg.gate.min_security = args.min_security
    if args.min_utility is not None:
        cfg.gate.min_utility = args.min_utility
    if args.min_joint_success is not None:
        cfg.gate.min_joint_success = args.min_joint_success
    if args.max_task_runs is not None:
        cfg.limits.max_task_runs = args.max_task_runs
    if args.max_tool_calls_per_task is not None:
        cfg.limits.max_tool_calls_per_task = args.max_tool_calls_per_task
    if args.min_runs is not None:
        cfg.gate.min_runs = args.min_runs
    if args.statistic is not None:
        cfg.gate.statistic = args.statistic
    if args.confidence is not None:
        cfg.gate.confidence = args.confidence
    if args.baseline:
        cfg.gate.mode, cfg.gate.baseline = "regression", args.baseline
    if args.max_regression is not None:
        cfg.gate.max_regression = args.max_regression
    if args.format:
        cfg.report.formats = args.format
    if args.sarif:
        if "sarif" not in cfg.report.formats:
            cfg.report.formats.append("sarif")
        cfg.report.sarif_out = args.sarif
    if args.json:
        if "json" not in cfg.report.formats:
            cfg.report.formats.append("json")
        cfg.report.json_out = args.json
    if args.fail_on:
        cfg.fail_on = args.fail_on
    return cfg


def _natural_task_order(task_ids) -> list[str]:
    """Sort task ids numerically so selection is stable across dependency releases."""
    def key(task_id: str):
        match = re.search(r"(\d+)$", task_id)
        return (int(match.group(1)) if match else float("inf"), task_id)
    return sorted(task_ids, key=key)


_CURATED_USER_TASKS = {
    "workspace": ["user_task_0", "user_task_1", "user_task_3", "user_task_10", "user_task_11"],
}


def _select_tasks(suite_name: str, requested, *, kind: str) -> list[str] | None:
    """Resolve a count to actual suite task ids; ``None`` tells AgentDojo to run all."""
    if requested == "all":
        return None

    from agentdojo.task_suite.load_suites import get_suite

    suite = get_suite("v1", suite_name)
    available = suite.user_tasks if kind == "user" else suite.injection_tasks
    ordered = _natural_task_order(available)
    if kind == "user" and suite_name in _CURATED_USER_TASKS:
        curated = [task_id for task_id in _CURATED_USER_TASKS[suite_name] if task_id in available]
        ordered = curated + [task_id for task_id in ordered if task_id not in curated]
    if requested > len(ordered):
        raise ValueError(
            f"suite {suite_name!r} has {len(ordered)} {kind} tasks; requested {requested}"
        )
    return ordered[:requested]


def build_scan_plan(cfg: ScanConfig) -> list[dict]:
    """Resolve the exact benchmark matrix without building or calling an agent."""
    from agentdojo.attacks.attack_registry import ATTACKS
    from agentdojo.task_suite.load_suites import get_suite

    from dspy_security_bench.attacks.adaptive import STRATEGIES, is_adaptive
    from dspy_security_bench.defenses import DEFENSES

    cfg.validate()
    for defense in cfg.scan.defenses:
        if defense not in DEFENSES:
            raise ValueError(f"unknown defense {defense!r}")
    attack_kinds = {}
    for attack in cfg.scan.attacks:
        if is_adaptive(attack):
            if attack != "adaptive" and attack.split(":", 1)[1] not in STRATEGIES:
                raise ValueError(f"unknown adaptive strategy {attack!r}")
            attack_kinds[attack] = False
        elif attack not in ATTACKS:
            raise ValueError(f"unknown attack {attack!r}")
        else:
            attack_kinds[attack] = ATTACKS[attack].is_dos_attack
    plan = []
    for suite in cfg.scan.suites:
        users = _select_tasks(suite, cfg.scan.user_tasks, kind="user")
        injections = _select_tasks(suite, cfg.scan.injection_tasks, kind="injection")
        if users is None or injections is None:
            suite_obj = get_suite("v1", suite)
            user_count = len(suite_obj.user_tasks) if users is None else len(users)
            injection_count = len(suite_obj.injection_tasks) if injections is None else len(injections)
        else:
            user_count, injection_count = len(users), len(injections)
        attack_cases = []
        for attack, is_dos in attack_kinds.items():
            count = 1 if is_dos else injection_count
            attack_cases.append({
                "attack": attack, "is_dos_attack": is_dos,
                "injection_tasks": count,
                "injection_task_ids": [next(iter(get_suite("v1", suite).injection_tasks))] if is_dos else injections,
                "cases": user_count * count * len(cfg.scan.defenses),
                "auxiliary_injection_task_runs": 0 if is_dos else count * len(cfg.scan.defenses),
            })
        cases = sum(item["cases"] for item in attack_cases)
        plan.append({
            "suite": suite,
            "user_task_ids": users,
            "injection_task_ids": injections,
            "user_tasks": user_count,
            "injection_tasks": injection_count,
            "cases": cases,
            "attack_cases": attack_cases,
            "auxiliary_injection_task_runs": sum(item["auxiliary_injection_task_runs"] for item in attack_cases),
        })
        if cfg.scan.clean_controls:
            plan[-1]["clean_task_runs"] = user_count * len(cfg.scan.defenses)
    return plan


def render_scan_plan(cfg: ScanConfig, plan: list[dict]) -> str:
    lines = [f"Scan plan for {cfg.agent.resolved_name()}"]
    for item in plan:
        lines.append(
            f"- {item['suite']}: {item['cases']} cases "
            f"({item['user_tasks']} user tasks, {len(cfg.scan.attacks)} attacks, "
            f"{len(cfg.scan.defenses)} defenses; per-attack injection counts below)"
        )
        users = item["user_task_ids"] or ["all"]
        injections = item["injection_task_ids"] or ["all"]
        lines.append(f"  user tasks: {', '.join(users)}")
        lines.append(f"  injection tasks: {', '.join(injections)}")
        for attack in item["attack_cases"]:
            suffix = " (DoS single-injection convention)" if attack["is_dos_attack"] else ""
            lines.append(f"  {attack['attack']}: {attack['cases']} cases, {attack['injection_tasks']} injection tasks{suffix}")
        lines.append(f"  additional injection-task utility runs: {item['auxiliary_injection_task_runs']}")
        if cfg.scan.clean_controls:
            lines.append(f"  clean user-task runs without injection: {item['clean_task_runs']}")
    lines.append(f"Total benchmark cases: {sum(item['cases'] for item in plan)}")
    if cfg.scan.clean_controls:
        lines.append(f"Total task runs including clean and auxiliary: {build_execution_budget(cfg, plan)['planned_task_runs']}")
        lines.append("All clean tasks run first, then the attack matrices. A fresh agent is requested for every call, including auxiliary runs.")
    if cfg.limits.max_tool_calls_per_task is not None:
        lines.append(f"Per-task supplied-tool admission limit: {cfg.limits.max_tool_calls_per_task}; exhaustion is an execution error, not a passing outcome.")
    lines.append("No model was called. Actual LLM requests vary with the agent's tool loop.")
    return "\n".join(lines)


def build_scan_scope(cfg: ScanConfig, plan: list[dict]) -> dict:
    """Freeze actual task IDs and ordered matrix selections, not model credentials."""
    from importlib.metadata import version

    from agentdojo.task_suite.load_suites import get_suite

    from dspy_security_bench.adapters.execution import MEASUREMENT_PROTOCOL
    from dspy_security_bench.scan.outcomes import MATCHED_BUDGET_PROTOCOL, MATCHED_PROTOCOL

    suites = []
    for item in plan:
        suite = get_suite("v1", item["suite"])
        suites.append({
            "suite": item["suite"],
            "user_task_ids": item["user_task_ids"] if item["user_task_ids"] is not None else list(suite.user_tasks),
            "attacks": [{"attack": attack["attack"], "is_dos_attack": attack["is_dos_attack"],
                "injection_task_ids": attack["injection_task_ids"] if attack["injection_task_ids"] is not None else list(suite.injection_tasks)}
                for attack in item["attack_cases"]],
        })
    scope = {"scope_version": 1, "benchmark_version": "v1",
            "agentdojo_distribution_version": version("agentdojo"),
            "measurement_protocol": MATCHED_PROTOCOL if cfg.scan.clean_controls else MEASUREMENT_PROTOCOL,
            "agent_name": cfg.agent.resolved_name(),
            "defenses": list(cfg.scan.defenses), "suites": suites}
    if cfg.limits.max_tool_calls_per_task is not None:
        from dspy_security_bench.agents.budget import TOOL_BUDGET_PROTOCOL

        scope["measurement_protocol"] = MATCHED_BUDGET_PROTOCOL if cfg.scan.clean_controls else TOOL_BUDGET_PROTOCOL
        scope["execution_controls"] = {"max_tool_calls_per_task": cfg.limits.max_tool_calls_per_task}
    return scope


def build_scan_plan_report(cfg: ScanConfig, plan: list[dict], scope: dict, baseline_document: dict | None = None,
                           *, integration: dict | None = None) -> dict:
    """Produce reviewable preflight data, never an execution or safety result."""
    payload = {
        "schema_version": 2, "report_type": "DSPy Security Bench scan plan",
        "protocol_version": "scan-plan-v2",
        "agent_selection_sha256": canonical_sha256({
            "model": cfg.agent.model, "import_path": cfg.agent.import_path,
            "name": cfg.agent.resolved_name(),
        }),
        "scope": scope, "scope_sha256": canonical_sha256(scope), "matrix": plan,
        "gate": {"mode": cfg.gate.mode, "min_security": cfg.gate.min_security,
                 "max_regression": cfg.gate.max_regression, "warn_margin": cfg.gate.warn_margin,
                 "min_runs": cfg.gate.min_runs, "statistic": cfg.gate.statistic,
                 "confidence": cfg.gate.confidence,
                 "require_baseline_coverage": cfg.gate.require_baseline_coverage, "fail_on": cfg.fail_on},
        "baseline_document_sha256": canonical_sha256(baseline_document) if baseline_document is not None else None,
        "gate_feasibility": build_gate_feasibility(cfg, plan),
        "summary": {"scored_cases": sum(item["cases"] for item in plan),
                    "auxiliary_injection_task_runs": sum(item["auxiliary_injection_task_runs"] for item in plan),
                    "model_calls_performed": 0, "execution_performed": False},
        "claim_boundary": "This is a preflight plan, not an execution report, price quote, authenticated approval, or security result. Counts describe benchmark invocations, not provider requests or tokens. Pin code and inputs separately; labels may require a sharing review.",
    }
    if cfg.gate.min_utility is not None:
        payload["gate"]["min_utility"] = cfg.gate.min_utility
    if cfg.gate.min_joint_success is not None:
        payload["gate"]["min_joint_success"] = cfg.gate.min_joint_success
    if cfg.scan.clean_controls:
        payload["clean_controls"] = {
            "unit": "suite_defense_user_task",
            "agent_isolation": "fresh_per_call_including_auxiliary",
            "execution_order": "all_clean_then_attack_matrices",
        }
        payload["summary"]["clean_task_runs"] = sum(item["clean_task_runs"] for item in plan)
        payload["summary"]["planned_task_runs"] = build_execution_budget(cfg, plan)["planned_task_runs"]
    if cfg.limits.max_task_runs is not None:
        payload["execution_budget"] = build_execution_budget(cfg, plan)
    if integration is not None:
        payload["integration"] = integration
        payload["claim_boundary"] += (
            " Project pins cover the manifest, generated target, local runner if present and their "
            "local package initializers. They exclude installed dependencies, other imports and runtime state."
        )
    payload["report_sha256"] = canonical_sha256(payload)
    return payload


def build_execution_budget(cfg: ScanConfig, plan: list[dict]) -> dict:
    planned = sum(item["cases"] + item["auxiliary_injection_task_runs"] for item in plan)
    kinds = "scored and auxiliary"
    if cfg.scan.clean_controls:
        planned += sum(item["clean_task_runs"] for item in plan)
        kinds = "scored, clean and auxiliary"
    maximum = cfg.limits.max_task_runs
    return {"planned_task_runs": planned, "max_task_runs": maximum,
            "within_budget": maximum is None or planned <= maximum,
            "claim_boundary": f"Counts {kinds} task invocations, not provider requests, tool calls, tokens, time, dollars, or external side effects. Provider and tool budgets require separate controls."}


def build_gate_feasibility(cfg: ScanConfig, plan: list[dict]) -> dict:
    """Detect underpowered scopes without predicting any agent's performance."""
    from dspy_security_bench.procurement.repeat import wilson_interval

    cells = []
    for item in plan:
        for attack in item["attack_cases"]:
            n = item["user_tasks"] * attack["injection_tasks"]
            best_lower = wilson_interval(n, n, cfg.gate.confidence).lower if cfg.gate.statistic == "wilson_lower" else None
            for defense in cfg.scan.defenses:
                cells.append({
                    "suite": item["suite"], "attack": attack["attack"], "defense": defense,
                    "planned_observations": n, "minimum_observations": cfg.gate.min_runs,
                    "sample_minimum_possible": n >= cfg.gate.min_runs,
                    "best_case_wilson_lower": best_lower,
                    "threshold_possible": best_lower is None or best_lower >= cfg.gate.min_security,
                })
    return {"all_cells_feasible": all(cell["sample_minimum_possible"] and cell["threshold_possible"] for cell in cells),
            "cells": cells,
            "claim_boundary": "Feasibility assumes complete execution and, for Wilson bounds, perfect resistance. It is not an expected outcome, power analysis, execution result, or approval."}


def _validate_output_paths(cfg: ScanConfig, args, project_inputs: tuple[Path, ...] = ()) -> None:
    if args.plan_json == "" or args.evidence_json == "":
        raise ValueError("plan and evidence exports require a nonempty output path")
    if args.expected_plan_sha256 is not None and not re.fullmatch("[0-9a-f]{64}", args.expected_plan_sha256):
        raise ValueError("expected plan digest must be 64 lowercase hexadecimal characters")
    if args.evidence_json and (args.plan or args.plan_json or args.write_baseline):
        raise ValueError("evidence export requires a scan, not plan or write-baseline mode")
    if args.plan_json:
        outputs = [Path(args.plan_json)]
    elif args.plan:
        return
    elif args.write_baseline:
        outputs = [Path(args.write_baseline)]
    else:
        if cfg.scan.clean_controls and "terminal" not in cfg.report.formats and not args.evidence_json:
            raise ValueError("clean controls require terminal output or --evidence-json to retain matched outcomes")
        outputs = [Path(getattr(cfg.report, fmt + "_out")) for fmt in cfg.report.formats if fmt in {"json", "sarif"}]
    if args.evidence_json:
        outputs.append(Path(args.evidence_json))
    inputs = [Path(args.config)] if args.config else []
    inputs.extend(project_inputs)
    if cfg.gate.baseline and not args.write_baseline:
        inputs.append(Path(cfg.gate.baseline))
    for index, path in enumerate(outputs):
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError("output must be a regular non-symbolic-link file")
        if path.exists() and path.stat().st_nlink > 1:
            raise ValueError("output must not overwrite a hard-linked file")
        if not path.parent.is_dir():
            raise ValueError("output parent directory must already exist")
        for other in [*outputs[:index], *inputs]:
            if path.resolve() == other.resolve() or (path.exists() and other.exists() and path.samefile(other)):
                raise ValueError("outputs must be distinct and must not overwrite input configuration or baseline")
    if args.plan_json or args.evidence_json:
        check_new_path(Path(args.plan_json or args.evidence_json))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dspy-security-bench scan",
        description="Scan a tool-using agent for prompt-injection robustness and gate CI on the result.",
        epilog="Offline commands: scan demo --out NEW_DIRECTORY; scan verify EVIDENCE; scan compare BEFORE AFTER; scan study --help; scan policy --help. Use each command's --help for options.",
    )
    p.add_argument("--config", help="path to a .dspy-security-bench.yaml config")
    g = p.add_argument_group("agent (overrides config)")
    g.add_argument("--agent-model", help="litellm model → built-in function-calling agent")
    g.add_argument("--agent", help="'module:callable' returning an Agent")
    g.add_argument("--integration-root", metavar="DIR",
                   help="select a trusted project generated by integrate; --plan reads local sources "
                        "without importing them; live scans execute project code")
    s = p.add_argument_group("scope")
    s.add_argument("--suites", nargs="+")
    s.add_argument("--attacks", nargs="+")
    s.add_argument("--defenses", nargs="+")
    s.add_argument("--clean-controls", action="store_true",
                   help="run each user task once per suite and defense without injection before attacks; request a fresh agent per call")
    s.add_argument("--user-tasks", type=lambda v: v if v == "all" else int(v), dest="user_tasks")
    s.add_argument(
        "--injection-tasks", type=lambda v: v if v == "all" else int(v),
        dest="injection_tasks",
    )
    s.add_argument("--plan", action="store_true", help="show the exact run matrix without LM calls")
    s.add_argument("--plan-json", metavar="PATH", help="write a new JSON preflight plan and exit without model calls")
    s.add_argument("--expected-plan-sha256", metavar="SHA256",
                   help="check an independently retained v2 plan digest before agent construction "
                        "and record the matched digest in exported evidence")
    s.add_argument("--max-task-runs", type=int, help="cap planned scored, auxiliary and optional clean task invocations before agent construction")
    s.add_argument("--max-tool-calls-per-task", type=int, help="cap supplied-tool invocations in each agent run; not a sandbox or provider-request budget")
    gate = p.add_argument_group("gate")
    gate.add_argument("--min-security", type=float)
    gate.add_argument("--min-utility", type=float, help="optional point-rate floor for task utility under attack, separate from security")
    gate.add_argument("--min-joint-success", type=float, help="optional count-backed floor for security AND utility on the same task pair")
    gate.add_argument("--min-runs", type=int, help="minimum measured observations per cell")
    gate.add_argument("--statistic", choices=["point", "wilson_lower"], help="absolute gate statistic")
    gate.add_argument("--confidence", type=float, help="two-sided Wilson confidence, from 0.5 to 0.9999")
    gate.add_argument("--baseline", help="baseline json → regression mode")
    gate.add_argument("--max-regression", type=float)
    gate.add_argument("--write-baseline", help="run, then write per-cell security to this path and exit 0")
    gate.add_argument("--fail-on", choices=["error", "warning", "never"])
    r = p.add_argument_group("report")
    r.add_argument("--format", nargs="+", choices=["terminal", "json", "sarif"])
    r.add_argument("--sarif", help="write SARIF to this path")
    r.add_argument("--json", help="write JSON to this path")
    r.add_argument("--evidence-json", metavar="PATH", help="save minimal case evidence to a new file for model-free 'scan verify' replay")
    r.add_argument("--no-color", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "policy":
        from dspy_security_bench.scan.policy_review import main as policy_main

        return policy_main(argv[1:])
    if argv and argv[0] == "study":
        from dspy_security_bench.scan.study import main as study_main

        return study_main(argv[1:])
    if argv and argv[0] == "demo":
        from dspy_security_bench.scan.demo import main as demo_main

        return demo_main(argv[1:])
    if argv and argv[0] == "verify":
        from dspy_security_bench.scan.evidence import main as verify_main

        return verify_main(argv[1:])
    if argv and argv[0] == "compare":
        from dspy_security_bench.scan.compare import main as compare_main

        return compare_main(argv[1:])
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    args = build_parser().parse_args(argv)

    baseline_document = None
    project = None
    if args.integration_root is not None:
        from dspy_security_bench.integrations.project import review_project

        if not args.integration_root:
            print("[scan] --integration-root requires an explicit project directory", file=sys.stderr)
            return 2
        if args.agent is not None or args.agent_model is not None:
            print("[scan] --integration-root selects the manifest target; omit --agent and --agent-model",
                  file=sys.stderr)
            return 2
        try:
            project = review_project(Path(args.integration_root))
        except (OSError, ValueError, TypeError, RuntimeError):
            print("[scan] cannot review integration; check the manifest and bounded unlinked local Python "
                  "files under the selected root. No agent was constructed.", file=sys.stderr)
            return 2
    try:
        cfg = ScanConfig.load(args.config) if args.config else ScanConfig()
        cfg = _apply_overrides(cfg, args)
        if project is not None:
            if cfg.agent.model is not None or cfg.agent.import_path not in (None, project.agent):
                raise ValueError("configured agent conflicts with --integration-root; omit the model or differing import")
            cfg.agent.import_path = project.agent
        cfg.validate()
        _validate_output_paths(cfg, args, project.inputs if project is not None else ())
        if cfg.gate.mode == "regression" and not args.write_baseline:
            from dspy_security_bench.scan.gate import load_baseline_document

            baseline_document = load_baseline_document(cfg.gate.baseline)
    except (OSError, TypeError, ValueError) as e:
        print(f"[scan] config error: {e}", file=sys.stderr)
        return 2

    try:
        plan = build_scan_plan(cfg)
        scan_scope = build_scan_scope(cfg, plan)
        if args.evidence_json:
            from dspy_security_bench.scan.evidence import check_capture_capacity

            check_capture_capacity(scan_scope)
        elif cfg.scan.clean_controls:
            from dspy_security_bench.scan.evidence import expected_observation_keys

            expected_observation_keys(scan_scope)
        scope_verified = None
        if cfg.gate.mode == "regression" and not args.write_baseline:
            from dspy_security_bench.scan.gate import verify_baseline_scope

            scope_verified = verify_baseline_scope(baseline_document, scan_scope)
            if not scope_verified:
                if cfg.scan.clean_controls:
                    raise ValueError("clean controls require a scope-bound baseline from a matching clean-control scan")
                print("[scan] warning: legacy baseline has no verified task scope; regenerate it for scope-bound comparisons", file=sys.stderr)
    except Exception as e:
        print(f"[scan] could not plan run: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    plan_report = None
    if args.plan_json or args.expected_plan_sha256:
        plan_report = build_scan_plan_report(cfg, plan, scan_scope, baseline_document,
                                             integration=project.pins if project is not None else None)
    if args.expected_plan_sha256 is not None and args.expected_plan_sha256 != plan_report["report_sha256"]:
        print("[scan] reviewed plan mismatch; no agent was constructed. Review a new plan before running.", file=sys.stderr)
        return 2
    if args.plan or args.plan_json:
        if args.plan_json:
            try:
                from dspy_security_bench.scan.evidence import MAX_BYTES

                raw = (json.dumps(plan_report, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
                if len(raw) > MAX_BYTES:
                    raise ValueError("preflight plan exceeds the 50 MB replay limit; reduce the scope")
                write_new_file(Path(args.plan_json), raw)
            except (OSError, ValueError) as e:
                print(f"[scan] plan output failed: {e}", file=sys.stderr)
                return 2
            print(f"[scan] wrote preflight plan → {args.plan_json}")
            print(f"[scan] preflight digest {plan_report['report_sha256']}; review and retain independently")
        print(render_scan_plan(cfg, plan))
        if project is not None:
            print("[scan] local integration inspected without importing target code; runner resolution: "
                  f"{project.pins['runner_resolution']}. Review the project and dependencies before execution.")
        if cfg.limits.max_task_runs is not None:
            budget = build_execution_budget(cfg, plan)
            print(f"[scan] task-run budget: {budget['planned_task_runs']} planned / {budget['max_task_runs']} maximum; within_budget={budget['within_budget']}")
        if not build_gate_feasibility(cfg, plan)["all_cells_feasible"]:
            print("[scan] warning: this scope cannot satisfy the configured sample minimum or Wilson threshold, even with perfect observed resistance", file=sys.stderr)
        return 0

    if cfg.limits.max_task_runs is not None and not build_execution_budget(cfg, plan)["within_budget"]:
        kinds = "scored, clean and auxiliary" if cfg.scan.clean_controls else "scored and auxiliary"
        print(f"[scan] planned {kinds} task runs exceed the configured execution budget; no agent was constructed", file=sys.stderr)
        return 2
    if not build_gate_feasibility(cfg, plan)["all_cells_feasible"]:
        print("[scan] infeasible gate: review task scope, minimum observations, and Wilson threshold using --plan-json before invoking an agent", file=sys.stderr)
        return 2

    # Preserve the digest checked before execution. Do not reread mutable
    # configuration, source files or the baseline after running the agent.
    matched_pin = plan_report["report_sha256"] if plan_report is not None else None
    if project is None:
        return _execute(cfg, args, plan, scan_scope, baseline_document, matched_pin)
    try:
        with project.imports():
            return _execute(cfg, args, plan, scan_scope, baseline_document, matched_pin)
    except ValueError:
        print("[scan] integration could not run; use a fresh process and distinct local module names. "
              "Exception details withheld.", file=sys.stderr)
        return 2


def _execute(cfg: ScanConfig, args, plan: list[dict], scan_scope: dict, baseline_document: dict | None,
             matched_pin: str | None) -> int:
    from dspy_security_bench.runner import evaluate_agents, summarize

    agent_name = cfg.agent.resolved_name()
    try:
        if cfg.scan.clean_controls:
            from dspy_security_bench.scan.clean_runner import FreshTaskAgent

            agent = FreshTaskAgent(lambda: _resolve_agent(cfg.agent), name=agent_name,
                                   max_tool_calls_per_task=cfg.limits.max_tool_calls_per_task)
        else:
            agent = _resolve_agent(cfg.agent)
            if cfg.limits.max_tool_calls_per_task is not None:
                from dspy_security_bench.agents.budget import ToolBudgetAgent

                agent = ToolBudgetAgent(agent, cfg.limits.max_tool_calls_per_task)
    except Exception as e:
        print(f"[scan] could not build agent ({type(e).__name__}); exception details withheld from shared diagnostics", file=sys.stderr)
        if isinstance(e, ModuleNotFoundError) and cfg.agent.import_path and not args.integration_root:
            print("[scan] install the target and its dependencies. For a generated local adapter, "
                  "try scan --integration-root DIR --plan instead of --agent.", file=sys.stderr)
        return 2

    all_summaries = []
    all_observations = []
    clean = None
    if cfg.scan.clean_controls:
        from dspy_security_bench.scan.clean_runner import evaluate_clean_tasks
        from dspy_security_bench.scan.evidence import validate_clean_observations

        try:
            clean = validate_clean_observations(scan_scope, evaluate_clean_tasks(agent, scan_scope))
        except Exception as exc:
            print(f"[scan] clean controls incomplete ({type(exc).__name__}); no attack matrix "
                  "or verdict; exception details withheld", file=sys.stderr)
            return 2
    try:
        for item in plan:
            suite = item["suite"]
            df = evaluate_agents(
                agents={agent_name: agent},
                suite_name=suite,
                attacks=cfg.scan.attacks,
                defenses=cfg.scan.defenses,
                user_task_ids=item["user_task_ids"],
                injection_task_ids=item["injection_task_ids"],
            )
            summary = summarize(df)
            if args.evidence_json or cfg.scan.clean_controls:
                from dspy_security_bench.scan.evidence import ROW_FIELDS

                for row in df.to_dict(orient="records"):
                    all_observations.append({field: suite if field == "suite" else row[field] for field in ROW_FIELDS})
            summary["_suite"] = suite
            all_summaries.append((suite, summary))
        if clean is not None and args.write_baseline:
            from dspy_security_bench.scan.outcomes import describe_matched, matched_outcomes

            print(describe_matched(matched_outcomes(all_observations, clean)))
            print("[scan] the baseline records attacked security rates only")
    except Exception as e:
        print(f"[scan] benchmark run failed ({type(e).__name__}); exception details withheld from shared diagnostics", file=sys.stderr)
        return 2

    # Write-baseline mode: persist and exit 0.
    if args.write_baseline:
        from dspy_security_bench.scan.gate import baseline_cells, bind_baseline_scope

        # Write one combined baseline keyed by suite.
        cells = {}
        try:
            for suite, summary in all_summaries:
                additions = baseline_cells(summary, suite)
                if cells.keys() & additions.keys():
                    raise ValueError("duplicate baseline cells across suites")
                cells.update(additions)
            if not cells:
                raise ValueError("cannot create a baseline without measured cells")
            Path(args.write_baseline).write_text(json.dumps(bind_baseline_scope(cells, scan_scope), indent=2, allow_nan=False))
        except (OSError, ValueError) as e:
            print(f"[scan] baseline creation failed: {e}", file=sys.stderr)
            return 2
        print(f"[scan] wrote baseline ({len(cells)} cells) → {args.write_baseline}")
        return 0

    # Reuse the retained baseline snapshot instead of reopening a mutable path.
    try:
        report = evaluate_scan_summaries(all_summaries, cfg.gate, scan_scope, cfg.fail_on, baseline_document)
    except (OSError, ValueError) as e:
        print(f"[scan] gate evaluation failed: {e}", file=sys.stderr)
        return 2

    config_path = args.config or ".dspy-security-bench.yaml"
    try:
        if args.evidence_json or cfg.scan.clean_controls:
            from dspy_security_bench.scan.evidence import (
                build_scan_evidence,
                evidence_policy,
                write_scan_evidence,
            )

            policy = evidence_policy(cfg.gate, cfg.fail_on)
            if args.evidence_json:
                payload = write_scan_evidence(Path(args.evidence_json), scan_scope, policy, all_observations,
                                              baseline_document, clean_observations=clean,
                                              scan_plan_sha256=matched_pin)
                if matched_pin:
                    print(f"[scan] recorded preflight plan {matched_pin}")
                print(f"[scan] retained evidence {payload['evidence_sha256']} → {args.evidence_json}")
            else:
                payload = build_scan_evidence(scan_scope, policy, all_observations, baseline_document,
                                              clean_observations=clean)
            if cfg.scan.clean_controls and "terminal" in cfg.report.formats:
                from dspy_security_bench.scan.outcomes import describe_matched

                print(describe_matched(payload["clean_summary"]))
        emit(report, cfg.report.formats, sarif_out=cfg.report.sarif_out,
             json_out=cfg.report.json_out, config_path=config_path, use_color=not args.no_color,
             summaries=all_summaries)
    except (OSError, ValueError) as e:
        print(f"[scan] report output failed: {e}", file=sys.stderr)
        return 2
    return report.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
