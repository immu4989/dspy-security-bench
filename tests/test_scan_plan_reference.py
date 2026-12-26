"""Offline preflight references bind reviewed context, not execution authenticity."""

import socket
from copy import deepcopy

import pytest

from dspy_security_bench.integrations.catalog import get_framework
from dspy_security_bench.integrations.project import review_project
from dspy_security_bench.integrations.scaffold import integrate_project
from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.scan import cli
from dspy_security_bench.scan.config import ScanConfig
from dspy_security_bench.scan.evidence import (
    IDENTITY_FIELDS,
    build_scan_evidence,
    declared_clean_keys,
    evidence_policy,
    expected_observation_keys,
    verify_scan_evidence,
)
from dspy_security_bench.scan.gate import bind_baseline_scope
from dspy_security_bench.scan.outcomes import CLEAN_IDENTITY
from dspy_security_bench.scan.plan_reference import verify_reviewed_plan


def _forbidden(*args, **kwargs):
    pytest.fail("plan review must not run agents, resolve a live target, or use the network")


@pytest.fixture(autouse=True)
def offline(tmp_path, monkeypatch):
    monkeypatch.setenv("LITELLM_LOCAL_MODEL_COST_MAP", "True")
    monkeypatch.setenv("DSPY_CACHEDIR", str(tmp_path / "cache"))
    monkeypatch.setattr(socket.socket, "connect", _forbidden)
    monkeypatch.setattr(cli, "_resolve_agent", _forbidden)


def _generated(*, clean=False, all_tasks=False, gate=None, budget=None, project=None, dos_only=False):
    cfg = ScanConfig.from_dict({
        "agent": {"import": project.agent if project else "fixture:make", "name": "stable"},
        "scan": {"attacks": ["dos"] if dos_only else ["direct", "dos"], "clean_controls": clean,
                 "user_tasks": "all" if all_tasks else 2, "injection_tasks": "all" if all_tasks else 3},
        "gate": gate or {},
        "limits": {"max_task_runs": budget, "max_tool_calls_per_task": 3 if budget else None},
    })
    matrix = cli.build_scan_plan(cfg)
    scope = cli.build_scan_scope(cfg, matrix)
    cases = [dict(zip(IDENTITY_FIELDS, key, strict=True), security=1, utility=1, injection_succeeded=0)
             for key in sorted(expected_observation_keys(scope))]
    controls = None
    if clean:
        controls = [dict(zip(CLEAN_IDENTITY, key, strict=True), utility=1) for key in declared_clean_keys(scope)]
    baseline = None
    if cfg.gate.mode == "regression":
        baseline = bind_baseline_scope({"workspace|stable|none|" + name: 1.0 for name in cfg.scan.attacks}, scope)
    plan = cli.build_scan_plan_report(cfg, matrix, scope, baseline, integration=project.pins if project else None)
    source = build_scan_evidence(scope, evidence_policy(cfg.gate, cfg.fail_on), cases, baseline,
                                 clean_observations=controls, scan_plan_sha256=plan["report_sha256"])
    verify_scan_evidence(source)
    return deepcopy(plan), source


@pytest.mark.parametrize("version,options", [
    (1, {}), (1, {"dos_only": True}), (2, {"gate": {"min_utility": 0.7}, "budget": 20}),
    (3, {"gate": {"min_joint_success": 0.7, "min_utility": 0.5}, "all_tasks": True}),
    (4, {"clean": True, "gate": {"min_security": 0.1, "statistic": "wilson_lower"}}),
    (4, {"clean": True, "gate": {"mode": "regression", "baseline": "not-opened"}, "budget": 20}),
])
def test_native_plans_match_verified_evidence_without_re_resolving_tasks(version, options, monkeypatch):
    plan, evidence = _generated(**options)
    original = deepcopy((plan, evidence))
    monkeypatch.setattr(cli, "build_scan_plan", _forbidden)
    monkeypatch.setattr(cli, "build_scan_scope", _forbidden)
    assert evidence["schema_version"] == version
    assert verify_reviewed_plan(plan, evidence, plan["report_sha256"]) is None
    assert (plan, evidence) == original


@pytest.mark.parametrize("runner", ["local", "installed", "not_applicable"])
def test_pinned_integration_needs_neither_project_files_nor_an_import(runner, tmp_path):
    root = tmp_path / "project"
    if runner == "not_applicable":
        integrate_project(get_framework("openai-agents"), root)
    else:
        integrate_project(get_framework("mcp"), root, runner="review_fixture:run")
        if runner == "local":
            (root / "review_fixture.py").write_text("raise AssertionError('must not import')\n")
    plan, source = _generated(clean=True, budget=20, project=review_project(root))
    root.rename(tmp_path / "unavailable")
    verify_reviewed_plan(plan, source, plan["report_sha256"])


@pytest.mark.parametrize("pin", [None, True, "", "a" * 63, "A" * 64, "a" * 64 + "\n", "0" * 64])
def test_strict_independent_pin_required(pin):
    plan, source = _generated()
    with pytest.raises(ValueError):
        verify_reviewed_plan(plan, source, pin)


def test_all_three_references_and_canonical_plan_content_must_agree():
    plan, source = _generated()
    pin = plan["report_sha256"]
    unbound = {k: v for k, v in source.items() if k != "scan_plan_sha256"}
    for value in (unbound, dict(source, scan_plan_sha256="0" * 64)):
        with pytest.raises(ValueError):
            verify_reviewed_plan(plan, value, pin)
    for value in (dict(plan, report_sha256="0" * 64), dict(plan, agent_selection_sha256="0" * 64)):
        with pytest.raises(ValueError):
            verify_reviewed_plan(value, source, pin)


@pytest.mark.parametrize("changed", ["scope", "policy", "baseline"])
def test_copied_digest_cannot_bind_independently_valid_but_unrelated_capture(changed):
    plan, source = _generated(gate={"mode": "regression", "baseline": "not-opened"})
    if changed == "scope":
        source["scope"]["agentdojo_distribution_version"] = "different-version"
    if changed == "policy":
        source["policy"]["fail_on"] = "never"
    rates = dict.fromkeys(source["baseline"]["security_by_cell"], 0.5 if changed == "baseline" else 1.0)
    baseline = bind_baseline_scope(rates, source["scope"])
    unrelated = build_scan_evidence(source["scope"], source["policy"], source["observations"], baseline,
                                    scan_plan_sha256=plan["report_sha256"])
    verify_scan_evidence(unrelated, expected_plan_sha256=plan["report_sha256"])
    with pytest.raises(ValueError):
        verify_reviewed_plan(plan, unrelated, plan["report_sha256"])


@pytest.mark.parametrize("mutation", [
    lambda p: p.update(schema_version=2.0),
    lambda p: p.update(protocol_version="scan-plan-v1"),
    lambda p: p.update(report_type="PRIVATE"),
    lambda p: p.update(extra="PRIVATE"),
    lambda p: p.update(agent_selection_sha256="PRIVATE"),
    lambda p: p.update(scope_sha256="0" * 64),
    lambda p: p.update(baseline_document_sha256=canonical_sha256(None)),
    lambda p: p.update(integration={"runner_resolution": "PRIVATE"}),
    lambda p: p.update(matrix=[]),
    lambda p: p["matrix"][0].update(suite="PRIVATE"),
    lambda p: p["matrix"][0]["attack_cases"][0].update(cases=True),
    lambda p: p["summary"].update(model_calls_performed=False),
    lambda p: p["gate_feasibility"].update(all_cells_feasible=False),
    lambda p: p["execution_budget"].update(max_task_runs=True),
    lambda p: p["clean_controls"].update(agent_isolation="PRIVATE"),
    lambda p: p["gate"].update(min_runs=1.0),
])
def test_rehashed_wrong_envelopes_and_hidden_data_fail_privately(mutation):
    plan, source = _generated(clean=True, budget=20)
    mutation(plan)
    del plan["report_sha256"]
    pin = plan["report_sha256"] = canonical_sha256(plan)
    with pytest.raises(ValueError) as exc:
        verify_reviewed_plan(plan, dict(source, scan_plan_sha256=pin), pin)
    assert "PRIVATE" not in str(exc.value)


@pytest.mark.parametrize("options", [{"budget": 1}, {"gate": {"min_runs": 100}}])
def test_reviewable_but_blocked_plans_cannot_explain_a_capture(options):
    plan, source = _generated(**options)
    with pytest.raises(ValueError):
        verify_reviewed_plan(plan, source, plan["report_sha256"])
