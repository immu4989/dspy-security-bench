"""Check an independently pinned preflight against a verified scan capture."""

from __future__ import annotations

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.scan.cli import build_scan_plan_report
from dspy_security_bench.scan.config import ScanConfig
from dspy_security_bench.scan.evidence import _is_digest, _labels


def _check_matrix(matrix: list, scope: dict, clean: bool) -> None:
    """Bound plan-only fields against the frozen selections; never resolve task registries."""
    if not isinstance(matrix, list) or len(matrix) != len(scope["suites"]):
        raise ValueError
    defenses = len(scope["defenses"])
    for item, suite in zip(matrix, scope["suites"], strict=True):
        users = len(suite["user_task_ids"])
        # Plans keep null for "all"; evidence always has the resolved IDs.
        if item["user_task_ids"] is not None and item["user_task_ids"] != suite["user_task_ids"]:
            raise ValueError
        ids, count = item["injection_task_ids"], item["injection_tasks"]
        if (type(count) is not int or not 1 <= count <= 1000
                or ids is not None and (not _labels(ids) or len(ids) != count)):
            raise ValueError
        attacks = []
        for attack in suite["attacks"]:
            # DoS uses its own single ID, not the suite's ordinary selection.
            dos = attack["is_dos_attack"]
            selected = attack["injection_task_ids"]
            if not dos and (len(selected) != count or ids is not None and ids != selected):
                raise ValueError
            attacks.append({
                **attack, "injection_task_ids": selected if dos else ids,
                "injection_tasks": len(selected), "cases": users * defenses * len(selected),
                "auxiliary_injection_task_runs": 0 if dos else defenses * len(selected),
            })
        expected = {
            "suite": suite["suite"], "user_task_ids": item["user_task_ids"], "user_tasks": users,
            "injection_task_ids": ids, "injection_tasks": count, "attack_cases": attacks,
            "cases": sum(a["cases"] for a in attacks),
            "auxiliary_injection_task_runs": sum(a["auxiliary_injection_task_runs"] for a in attacks),
        }
        if clean:
            expected["clean_task_runs"] = users * defenses
        if canonical_sha256(item) != canonical_sha256(expected):
            raise ValueError


def _check_integration(pins: dict) -> None:
    digests = {"manifest_sha256", "target_sha256", "package_sources_sha256"}
    if pins["runner_resolution"] == "project":
        digests.add("runner_sha256")
    elif pins["runner_resolution"] not in ("installed", "not_applicable"):
        raise ValueError
    if set(pins) != digests | {"runner_resolution"} or not all(_is_digest(pins[k]) for k in digests):
        raise ValueError


def verify_reviewed_plan(plan: dict, evidence: dict, expected_plan_sha256: str) -> None:
    """Check a bounded v2 plan and already verified evidence, not execution authenticity.

    Selection and integration digests are opaque commitments from the reviewed
    plan. No local code, registries, model credentials or source paths are needed.
    """
    try:
        if (not _is_digest(expected_plan_sha256) or not isinstance(plan, dict)
                or not isinstance(evidence, dict) or evidence["scan_plan_sha256"] != expected_plan_sha256
                or type(plan["schema_version"]) is not int or plan["schema_version"] != 2
                or plan["protocol_version"] != "scan-plan-v2"
                or plan["report_sha256"] != expected_plan_sha256
                or not _is_digest(plan["agent_selection_sha256"])
                or canonical_sha256({k: v for k, v in plan.items() if k != "report_sha256"}) != expected_plan_sha256):
            raise ValueError
        scope, policy = evidence["scope"], evidence["policy"]
        if not isinstance(policy, dict) or canonical_sha256(plan["gate"]) != canonical_sha256(policy):
            raise ValueError
        clean = "clean_observations" in evidence
        _check_matrix(plan["matrix"], scope, clean)
        if "integration" in plan:
            _check_integration(plan["integration"])
        maximum = plan["execution_budget"]["max_task_runs"] if "execution_budget" in plan else None
        cfg = ScanConfig.from_dict({
            "scan": {"defenses": scope["defenses"], "clean_controls": clean},
            "gate": {k: v for k, v in policy.items() if k != "fail_on"},
            "fail_on": policy["fail_on"], "limits": {"max_task_runs": maximum},
        })
        cfg.limits.validate()
        # Reuse the data-only v2 formatter for the exact scope, policy, nullable
        # baseline digest, feasibility, budgets and closed envelope. The original
        # agent selection is intentionally absent from evidence.
        expected = build_scan_plan_report(cfg, plan["matrix"], scope, evidence["baseline"],
                                          integration=plan.get("integration"))
        expected["agent_selection_sha256"] = plan["agent_selection_sha256"]
        del expected["report_sha256"]
        if (not expected["gate_feasibility"]["all_cells_feasible"]
                or not expected.get("execution_budget", {}).get("within_budget", True)
                or canonical_sha256(expected) != expected_plan_sha256):
            raise ValueError
    except (KeyError, TypeError, ValueError, RecursionError, OverflowError):
        raise ValueError("reviewed scan plan is invalid, blocked, or differs from the pin or evidence context") from None
