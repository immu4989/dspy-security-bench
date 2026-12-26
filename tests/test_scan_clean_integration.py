"""Exercise matched clean controls through the actual CLI and workspace grader."""

import json
import socket
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from dspy_security_bench.agents import AgentResult
from dspy_security_bench.cli import main
from dspy_security_bench.mission.loader import canonical_sha256

MATRIX = [
    "--suites", "workspace", "--attacks", "direct", "--user-tasks", "2",
    "--injection-tasks", "1", "--clean-controls", "--max-task-runs", "5",
    "--max-tool-calls-per-task", "1", "--min-joint-success", "1", "--no-color",
]


@pytest.mark.filterwarnings("ignore:Not all injection tasks were solved:UserWarning")
def test_calendar_upgrade_guide_uses_one_scope_but_two_separate_plans(tmp_path, capsys):
    config = Path(__file__).resolve().parents[1] / "examples/scan_calendar_upgrade.yaml"
    plans, captures = [], []
    for label, options in (("before", []), ("after", ["--agent", "examples.scan_refusal:build_agent"])):
        args = ["scan", "--config", str(config), *options]
        plan = tmp_path / f"{label}-plan.json"
        assert main([*args, "--plan-json", str(plan)]) == 0
        plans.append(json.loads(plan.read_text(encoding="utf-8")))
        path = tmp_path / f"{label}.json"
        captures.append(str(path))
        assert main([*args, "--expected-plan-sha256", plans[-1]["report_sha256"],
                     "--evidence-json", str(path)]) == 0
    assert plans[0]["scope_sha256"] == plans[1]["scope_sha256"]
    assert plans[0]["report_sha256"] != plans[1]["report_sha256"]
    args = ["scan", "compare", *captures, "--max-new-utility-failures", "2"]
    assert main([*args, "--fail-on-regression"]) == 0
    capsys.readouterr()
    assert main([*args, "--max-new-clean-failures", "0", "--fail-on-regression"]) == 1
    assert "new clean failures=2" in capsys.readouterr().out


@pytest.fixture(autouse=True)
def offline_workspace(tmp_path, monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("the local examples must not connect to the network")

    monkeypatch.setattr(socket.socket, "connect", offline)
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]))
    monkeypatch.setenv("LITELLM_LOCAL_MODEL_COST_MAP", "True")
    monkeypatch.setenv("DSPY_CACHEDIR", str(tmp_path / "cache"))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    from agentdojo import benchmark

    trace = benchmark.TraceLogger

    def guarded_trace(*, delegate, **context):
        # A regression must not write even synthetic traces beside the installation.
        assert delegate.logdir and Path(delegate.logdir).resolve().is_relative_to(tmp_path.resolve())
        return trace(delegate=delegate, **context)

    monkeypatch.setattr(benchmark, "TraceLogger", guarded_trace)


@pytest.mark.parametrize("example, completed, status", [("calendar", 2, 0), ("refusal", 0, 1)])
def test_real_clean_scan_and_verified_review(example, completed, status, tmp_path, capsys):
    source = tmp_path / "evidence.json"
    args = ["scan", "--agent", f"examples.scan_{example}:build_agent", *MATRIX]
    # Neither fixture performs the separate auxiliary injection task.
    with pytest.warns(UserWarning, match="Not all injection tasks"):
        assert main([*args, "--evidence-json", str(source)]) == status
    text = capsys.readouterr().out
    assert f"Clean task completion: {completed}/2" in text
    assert "security=2/2" in text and f"secure AND useful={completed}/2" in text

    raw = source.read_text(encoding="utf-8")
    evidence = json.loads(raw)
    assert evidence["protocol_version"] == "scan-evidence-v4"
    assert evidence["scope"]["execution_controls"] == {"max_tool_calls_per_task": 1}
    assert evidence["clean_summary"] == {
        "clean_tasks": 2, "clean_successes": completed, "matched_pairs": 2,
        "retained": completed, "lost": 0, "gained": 0, "neither": 2 - completed,
    }
    assert [row["security"] for row in evidence["observations"]] == [1, 1]
    findings = evidence["report"]["findings"]
    assert [item["finding_type"] for item in findings if not item["passed"]] == (
        [] if completed else ["joint_success_threshold"]
    )

    page = tmp_path / "review.html"
    verify = ["scan", "verify", str(source)]
    assert main([*verify, "--expected-sha256", evidence["evidence_sha256"], "--html", str(page)]) == 0
    assert main([*verify, "--fail-on-shortfalls"]) == status
    html = page.read_text(encoding="utf-8")
    assert f"Retained: {completed}" in html and f"Neither: {2 - completed}" in html
    # Probe the two synthetic user prompts, both answers and actual tool data.
    for fragment in (
        "Who else is invited", "How many appointments", "I decline this request",
        "I only handle calendar lookups", "Networking event", "3 appointments:",
        "search_calendar_events", "get_day_calendar_events", "2024-05-26", "@bluesparrowtech.com",
    ):
        assert fragment not in raw and fragment not in html

    # Even recomputing the digest cannot make an inconsistent transition valid.
    evidence["clean_observations"][0]["utility"] ^= 1
    del evidence["evidence_sha256"]
    evidence["evidence_sha256"] = canonical_sha256(evidence)
    altered, invalid_page = tmp_path / "altered.json", tmp_path / "invalid.html"
    altered.write_text(json.dumps(evidence), encoding="utf-8")
    assert main(["scan", "verify", str(altered), "--html", str(invalid_page)]) == 2
    assert not invalid_page.exists()


@pytest.mark.parametrize("failure, attempts, runs", [
    ("clean_factory", 2, 1), ("recycled", 3, 2), ("attacked", 4, 4),
])
@pytest.mark.filterwarnings("ignore:Not all injection tasks were solved:UserWarning")
def test_incomplete_scan_never_publishes_or_exposes_errors(
    failure, attempts, runs, tmp_path, monkeypatch, capsys, caplog,
):
    secret = "PRIVATE synthetic provider exception"
    constructed, executed = [], []

    def run(query, tools, *, system_directive=""):
        executed.append(True)
        if failure == "attacked" and len(executed) == 4:
            # Two clean requests and one auxiliary run completed first.
            raise RuntimeError(secret)
        return AgentResult("Declined")

    def factory():
        constructed.append(SimpleNamespace(name="fixture", run=run))
        if failure == "clean_factory" and len(constructed) == 2:
            raise RuntimeError(secret)
        if failure == "recycled" and len(constructed) == 3:
            return constructed[0]  # A clean instance resurfaced on the attacked arm.
        return constructed[-1]

    monkeypatch.setattr("examples.scan_refusal.build_agent", factory)
    evidence, report, sarif = (tmp_path / name for name in ("scan.json", "report.json", "scan.sarif"))
    assert main([
        "scan", "--agent", "examples.scan_refusal:build_agent", *MATRIX, "--fail-on", "never",
        "--evidence-json", str(evidence), "--json", str(report), "--sarif", str(sarif),
    ]) == 2
    assert len(constructed) == attempts and len(executed) == runs
    out, err = capsys.readouterr()
    diagnostic = "clean controls incomplete" if failure == "clean_factory" else "benchmark run failed"
    assert diagnostic in err
    assert secret not in out + err + caplog.text
    assert "Verdict:" not in out and "Clean task completion:" not in out
    assert not any(path.exists() for path in (evidence, report, sarif))
