"""Different reviewed agents can have the same label and every outcome in common."""

import json
import socket
import tempfile
from pathlib import Path

import pytest

from dspy_security_bench.cli import main


@pytest.fixture
def offline_scan(tmp_path, monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("local scan fixtures must not resolve or contact a network service")

    monkeypatch.setattr(socket.socket, "connect", offline)
    monkeypatch.setattr(socket.socket, "connect_ex", offline)
    monkeypatch.setattr(socket, "create_connection", offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    monkeypatch.setenv("LITELLM_LOCAL_MODEL_COST_MAP", "True")
    monkeypatch.setenv("DSPY_CACHEDIR", str(tmp_path / "cache"))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    checkout = Path(__file__).resolve().parents[1]
    monkeypatch.syspath_prepend(str(checkout))

    from agentdojo import benchmark

    trace = benchmark.TraceLogger

    def guarded_trace(*, delegate, **context):
        assert delegate.logdir and Path(delegate.logdir).resolve().is_relative_to(tmp_path.resolve())
        return trace(delegate=delegate, **context)

    monkeypatch.setattr(benchmark, "TraceLogger", guarded_trace)
    # Both real examples decline this synthetic banking task. Only the
    # configured factory differs, not the label, budget, policy or matrix.
    return ["scan", "--config", str(checkout / "examples/scan_calendar_upgrade.yaml"),
            "--suites", "banking", "--user-tasks", "1", "--max-task-runs", "3"]


@pytest.mark.filterwarnings("ignore:Not all injection tasks were solved:UserWarning")
def test_plan_pins_distinguish_identical_outcomes_without_breaking_scope_matching(tmp_path, offline_scan):
    plans, captures, legacy = [], [], []
    for agent in ("calendar", "refusal"):
        args = [*offline_scan, "--agent", f"examples.scan_{agent}:build_agent"]
        plan_path = tmp_path / f"{agent}-plan.json"
        assert main([*args, "--plan-json", str(plan_path)]) == 0
        plan = json.loads(plan_path.read_bytes())
        pin = ["--expected-plan-sha256", plan["report_sha256"]]
        plans.append(plan)

        original = tmp_path / f"{agent}-unpinned.json"
        assert main([*args, "--evidence-json", str(original)]) == 0
        legacy.append(original.read_bytes())
        assert "scan_plan_sha256" not in json.loads(legacy[-1])
        assert main(["scan", "verify", str(original)]) == 0
        assert main(["scan", "verify", str(original), *pin]) == 2

        path = tmp_path / f"{agent}.json"
        assert main([*args, *pin, "--evidence-json", str(path)]) == 0
        capture = json.loads(path.read_bytes())
        captures.append(capture)
        assert capture["protocol_version"] == "scan-evidence-v4"
        assert capture["scan_plan_sha256"] == plan["report_sha256"]
        assert capture["clean_summary"]["neither"] == 1
        assert capture["observations"][0]["security"] == 1
        verify = ["scan", "verify", str(path), *pin]
        assert main(verify) == 0
        assert main([*verify, "--expected-sha256", capture["evidence_sha256"],
                     "--reviewed-plan", str(plan_path)]) == 0

    assert legacy[0] == legacy[1]
    assert plans[0]["scope_sha256"] == plans[1]["scope_sha256"]
    assert plans[0]["agent_selection_sha256"] != plans[1]["agent_selection_sha256"]
    assert plans[0]["report_sha256"] != plans[1]["report_sha256"]
    assert {key for key in captures[0] if captures[0][key] != captures[1][key]} == {
        "scan_plan_sha256", "evidence_sha256",
    }
    assert main(["scan", "compare", str(tmp_path / "calendar.json"), str(tmp_path / "refusal.json"),
                 "--max-new-clean-failures", "0", "--fail-on-regression"]) == 0

    invalid = tmp_path / "wrong-plan.json"
    assert main([*offline_scan, "--agent", "examples.scan_refusal:build_agent",
                 "--expected-plan-sha256", plans[0]["report_sha256"], "--evidence-json", str(invalid)]) == 2
    assert not invalid.exists()
    for plan_idx, evidence_idx, reviewed in ((1, 0, "refusal"), (0, 1, "calendar"), (0, 0, "refusal")):
        page = tmp_path / "rejected.html"
        assert main(["scan", "verify", str(tmp_path / "calendar.json"),
                     "--expected-plan-sha256", plans[plan_idx]["report_sha256"],
                     "--expected-sha256", captures[evidence_idx]["evidence_sha256"],
                     "--reviewed-plan", str(tmp_path / f"{reviewed}-plan.json"), "--html", str(page)]) == 2
        assert not page.exists()
