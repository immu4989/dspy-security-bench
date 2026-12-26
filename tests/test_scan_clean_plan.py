"""Matched clean controls are explicit, budgeted and pinned before agent construction."""

import json
import socket

import pytest

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.scan.cli import (
    build_scan_plan,
    build_scan_plan_report,
    build_scan_scope,
    main,
)
from dspy_security_bench.scan.config import ScanConfig
from dspy_security_bench.scan.gate import bind_baseline_scope
from dspy_security_bench.scan.outcomes import MATCHED_BUDGET_PROTOCOL, MATCHED_PROTOCOL

AGENT = ["--agent-model", "fixture"]
CLEAN = [*AGENT, "--clean-controls"]


@pytest.fixture(autouse=True)
def offline(monkeypatch, tmp_path):
    def forbidden(*args, **kwargs):
        pytest.fail("preflight must not construct an agent or connect to a provider")

    monkeypatch.setenv("LITELLM_LOCAL_MODEL_COST_MAP", "True")
    monkeypatch.setenv("DSPY_CACHEDIR", str(tmp_path / "cache"))
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr("dspy_security_bench.scan.cli._resolve_agent", forbidden)


def test_default_clean_plan_binds_order_isolation_and_total(tmp_path, capsys):
    output = tmp_path / "plan.json"
    assert main([*CLEAN, "--plan-json", str(output)]) == 0
    report = json.loads(output.read_text())
    assert report["scope"]["measurement_protocol"] == MATCHED_PROTOCOL
    assert report["clean_controls"] == {
        "unit": "suite_defense_user_task",
        "agent_isolation": "fresh_per_call_including_auxiliary",
        "execution_order": "all_clean_then_attack_matrices",
    }
    assert report["summary"] == {
        "scored_cases": 10, "auxiliary_injection_task_runs": 2, "clean_task_runs": 5,
        "planned_task_runs": 17, "model_calls_performed": 0, "execution_performed": False,
    }
    assert [cell["planned_observations"] for cell in report["gate_feasibility"]["cells"]] == [5, 5]
    assert "Total task runs including clean and auxiliary: 17" in capsys.readouterr().out
    pin = report.pop("report_sha256")
    assert canonical_sha256(report) == pin
    assert main([*AGENT, "--expected-plan-sha256", pin]) == 2
    assert "reviewed plan mismatch" in capsys.readouterr().err


@pytest.mark.parametrize("scan", [{}, {"clean_controls": False}])
def test_unmatched_plan_keeps_existing_digest(scan):
    cfg = ScanConfig.from_dict({"agent": {"model": "fixture"}, "scan": scan,
                                "limits": {"max_task_runs": 17}})
    plan = build_scan_plan(cfg)
    scope = build_scan_scope(cfg, plan)
    scope["agentdojo_distribution_version"] = "fixture"
    # Captured before clean controls were added, independent of the local package version.
    digest = build_scan_plan_report(cfg, plan, scope)["report_sha256"]
    assert digest == "42aadb53d6835d9302f1a92164ee226e724bdeea7f6f2df0f115b0f76765829d"


def test_yaml_controls_count_once_per_suite_defense_and_user_even_with_dos(tmp_path):
    config, output = tmp_path / "scan.yaml", tmp_path / "plan.json"
    config.write_text(
        "agent: {model: fixture}\n"
        "scan: {clean_controls: true, suites: [workspace, banking], attacks: [direct, dos], "
        "defenses: [none, security_prompt], user_tasks: 2, injection_tasks: 3}\n"
        "limits: {max_task_runs: 52, max_tool_calls_per_task: 2}\n"
    )
    assert main(["--config", str(config), "--plan-json", str(output)]) == 0
    report = json.loads(output.read_text())
    assert report["scope"]["measurement_protocol"] == MATCHED_BUDGET_PROTOCOL
    assert report["scope"]["execution_controls"] == {"max_tool_calls_per_task": 2}
    assert [suite["clean_task_runs"] for suite in report["matrix"]] == [4, 4]
    assert report["summary"]["scored_cases"] == 32
    assert report["summary"]["auxiliary_injection_task_runs"] == 12
    assert report["execution_budget"]["planned_task_runs"] == 52
    assert report["execution_budget"]["within_budget"]


@pytest.mark.parametrize("value", ["null", "0", "1", '"true"', "[]", "{}"])
def test_invalid_yaml_control_cannot_be_masked_by_flag(tmp_path, capsys, value):
    path = tmp_path / "scan.yaml"
    path.write_text(f"agent: {{model: fixture}}\nscan: {{clean_controls: {value}}}\n")
    assert main(["--config", str(path), "--clean-controls", "--plan"]) == 2
    assert "scan.clean_controls must be boolean" in capsys.readouterr().err


def test_over_budget_plans_are_reviewable_but_never_executed(tmp_path, capsys):
    args = [*CLEAN, "--max-task-runs", "16"]
    assert main([*args, "--plan"]) == 0
    assert "17 planned / 16 maximum; within_budget=False" in capsys.readouterr().out
    baseline = tmp_path / "baseline.json"
    for options in (["--fail-on", "never"], ["--write-baseline", str(baseline)]):
        assert main([*args, *options]) == 2
        assert "exceed the configured execution budget" in capsys.readouterr().err
    assert not baseline.exists()


def test_nonterminal_live_scan_requires_matched_evidence_but_plan_does_not(tmp_path, capsys):
    args = [*CLEAN, "--format", "json", "--json", str(tmp_path / "report.json")]
    assert main([*args, "--plan"]) == 0
    assert main(args) == 2
    assert "terminal output or --evidence-json" in capsys.readouterr().err
    assert not (tmp_path / "report.json").exists()


def test_regression_requires_matched_scope(tmp_path, capsys):
    baseline = tmp_path / "baseline.json"
    args = [*CLEAN, "--baseline", str(baseline), "--plan"]
    baseline.write_text('{"security_by_cell": {}}')
    assert main(args) == 2
    assert "scope-bound baseline" in capsys.readouterr().err
    cfg = ScanConfig.from_dict({"agent": {"model": "fixture"}, "scan": {"clean_controls": True}})
    scope = build_scan_scope(cfg, build_scan_plan(cfg))
    baseline.write_text(json.dumps(bind_baseline_scope({}, scope)))
    assert main(args) == 0


def test_matched_scope_is_bounded_even_without_capture(monkeypatch, capsys):
    monkeypatch.setattr("dspy_security_bench.scan.evidence.MAX_ROWS", 9)
    for options in (["--plan"], []):
        assert main([*CLEAN, *options]) == 2
        assert "declared observations" in capsys.readouterr().err


@pytest.mark.parametrize("matched", [False, True])
def test_export_size_counts_escaped_labels_before_construction(monkeypatch, tmp_path, capsys, matched):
    output = tmp_path / "evidence.json"
    # 140 non-BMP characters become 1,680 ASCII bytes per row on disk.
    monkeypatch.setattr("dspy_security_bench.scan.evidence.MAX_BYTES", 16_000)
    args = ["--agent-model", "😀" * 140, "--evidence-json", str(output)]
    assert main([*args, *(["--clean-controls"] if matched else [])]) == 2
    assert "rows alone exceed" in capsys.readouterr().err
    assert not output.exists()


def test_capacity_accounts_for_distinct_controls_only_when_exporting(monkeypatch, tmp_path, capsys):
    from dspy_security_bench.scan.evidence import check_capture_capacity

    monkeypatch.setattr("dspy_security_bench.scan.evidence.MAX_BYTES", 22_000)
    cfg = ScanConfig.from_dict({"agent": {"model": "😀" * 140}})
    check_capture_capacity(build_scan_scope(cfg, build_scan_plan(cfg)))  # 10 attack pairs fit
    args = ["--agent-model", cfg.agent.model, "--clean-controls"]
    assert main([*args, "--plan"]) == 0
    assert main([*args, "--evidence-json", str(tmp_path / "too-big.json")]) == 2
    assert "rows alone exceed" in capsys.readouterr().err
