"""Describe resolved scan inputs for both live planning and independent offline review."""

from __future__ import annotations

from dspy_security_bench.intervals import wilson_interval
from dspy_security_bench.jsonio import canonical_sha256
from dspy_security_bench.scan.config import ScanConfig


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
