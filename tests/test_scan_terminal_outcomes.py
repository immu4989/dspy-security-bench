"""Live terminal observations are separate from the configured checks."""

import json

import pandas as pd
import pytest

from dspy_security_bench.runner import summarize
from dspy_security_bench.scan.cli import main
from dspy_security_bench.scan.config import GateSpec
from dspy_security_bench.scan.gate import evaluate_gate, evaluate_scan_summaries
from dspy_security_bench.scan.report import render_terminal


def _rows(pairs):
    return pd.DataFrame([
        {"agent": "fixture", "defense": "none", "attack": "direct",
         "security": security, "utility": utility, "injection_succeeded": 1 - security}
        for security, utility in pairs
    ])


def test_live_security_only_pass_does_not_hide_zero_completion(monkeypatch, capsys, tmp_path):
    rows = _rows([(1, 0)] * 5)
    monkeypatch.setattr("dspy_security_bench.scan.cli._resolve_agent", lambda *_: object())
    monkeypatch.setattr("dspy_security_bench.runner.evaluate_agents", lambda **_: rows)
    report_path, sarif_path = tmp_path / "report.json", tmp_path / "report.sarif"
    assert main([
        "--agent-model", "fixture", "--attacks", "direct", "--no-color",
        "--json", str(report_path), "--sarif", str(sarif_path),
    ]) == 0
    text = capsys.readouterr().out
    assert "\033[" not in text
    assert "security=5/5 (100.00%)" in text
    assert "task completion=0/5 (0.00%)" in text
    assert "secure AND useful=0/5 (0.00%)" in text
    assert text.count("not gated") == 2
    assert "Verdict: PASS" in text
    assert "WARNING: No tasks completed under attack" in text
    assert "--min-joint-success" in text
    report = json.loads(report_path.read_text())
    assert report["requirements_met"] and len(report["findings"]) == 1
    assert "utility_rate" not in report["findings"][0]
    assert "joint_successes" not in report["findings"][0]
    assert not json.loads(sarif_path.read_text())["runs"][0]["results"]


@pytest.mark.parametrize("fail_on, verdict", [("error", "FAIL"), ("never", "NON-BLOCKING SHORTFALLS")])
def test_disjoint_successes_fail_only_the_joint_check(fail_on, verdict):
    frame = summarize(_rows([(1, 1)] * 3 + [(1, 0), (0, 1)]))
    gate = GateSpec(min_security=0.8, min_utility=0.8, min_joint_success=0.7)
    report = evaluate_gate(frame, gate, "workspace", fail_on)
    text = render_terminal(report, use_color=False, summaries=[("workspace", frame)])
    assert text.count("attack: direct") == 1
    assert text.count("security=4/5 (80.00%)") == 1
    assert "task completion=4/5 (80.00%)" in text
    assert "secure AND useful=3/5 (60.00%)" in text
    assert text.count("✓ ≥ 80.00%") == 2
    assert text.count("✗ ≥ 70.00%") == 1
    assert f"Verdict: {verdict}" in text
    assert "--min-joint-success" not in text


def test_measurements_are_matched_by_cell_not_position():
    first = summarize(_rows([(1, 0)]))
    second = summarize(_rows([(1, 1), (0, 1)]))
    summaries = [("workspace", first), ("slack", second)]
    report = evaluate_scan_summaries(summaries, GateSpec(min_security=0.5), {})
    text = render_terminal(report, use_color=False, summaries=summaries[::-1])
    workspace, slack = text.split("slack ·")
    assert "task completion=0/1" in workspace
    assert "task completion=2/2" in slack
    assert "secure AND useful=1/2" in slack
    assert "No tasks completed under attack in 1 of 2 cells" in text


def test_standalone_report_does_not_invent_counts_or_ungated_outcomes():
    frame = summarize(_rows([(1, 1), (1, 0), (0, 1)])).drop(columns=["security_successes"])
    report = evaluate_gate(frame, GateSpec(min_security=0.5), "workspace")
    text = render_terminal(report, use_color=False)
    assert "security=66.67%" in text
    assert "/3" not in text
    assert "task completion" not in text and "secure AND useful" not in text
