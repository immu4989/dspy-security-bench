"""Keep the release wheel smoke isolated from checkout import shortcuts."""

import importlib.util
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

SPEC = importlib.util.spec_from_file_location(
    "installed_smoke", Path(__file__).resolve().parents[1] / "scripts/smoke_installed_package.py")
smoke = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(smoke)


def test_cli_smoke_uses_isolated_interpreter_and_bounded_child(tmp_path, monkeypatch):
    calls = []

    def execute(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(returncode=1, stdout="", stderr="")

    monkeypatch.setattr(smoke.subprocess, "run", execute)
    smoke.run_cli(tmp_path, ["scan", "verify", "example.json"], 1)
    command, options = calls[0]
    assert command[:3] == [smoke.sys.executable, "-I", "-c"]
    assert command[3] == smoke.BOOTSTRAP
    assert options["cwd"] == tmp_path
    assert options["env"] is None
    assert options["timeout"] == 60
    assert options["check"] is False
    compile(smoke.BOOTSTRAP, "<wheel smoke>", "exec")


@pytest.mark.parametrize("args,clean_env", [
    (["scan", "--integration-root", "doctor-intake", "--plan"], False),
    (["scan", "calibrate", "--out", "first-scan"], True),
])
def test_local_control_smoke_does_not_forward_ambient_imports_or_secrets(tmp_path, monkeypatch, args, clean_env):
    monkeypatch.setenv("PYTHONPATH", "unreviewed-project")
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic-api-key")
    monkeypatch.setenv("UNRELATED_SECRET", "synthetic-secret")

    def execute(command, **kwargs):
        assert command[:4] == [smoke.sys.executable, "-I", "-c", smoke.BOOTSTRAP]
        assert kwargs["cwd"] == tmp_path
        assert kwargs["timeout"] == (150 if clean_env else 60)
        assert not {"PYTHONPATH", "OPENAI_API_KEY", "UNRELATED_SECRET"}.intersection(kwargs["env"])
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(smoke.subprocess, "run", execute)
    smoke.run_cli(tmp_path, args, clean_env=clean_env)


def test_calibration_is_not_a_standalone_review_command():
    from dspy_security_bench.scan.reviewer import COMMANDS

    assert "calibrate" not in COMMANDS


@pytest.mark.parametrize("filename", [".env", ".dspy-security-bench.yaml"])
def test_calibration_bootstrap_rejects_ambient_config_before_package_import(tmp_path, filename):
    (tmp_path / filename).write_text("inert", encoding="utf-8")
    prelude, _, _ = smoke.BOOTSTRAP.partition("import dspy_security_bench.cli")
    code = prelude + f"open({filename!r}).close()"
    result = subprocess.run([smoke.sys.executable, "-I", "-c", code, "scan", "calibrate"],
                            cwd=tmp_path, capture_output=True, text=True, timeout=15, check=False)
    assert result.returncode != 0 and "tried to read ambient config" in result.stderr


def test_unexpected_exit_and_timeout_fail_the_smoke(tmp_path, monkeypatch):
    monkeypatch.setattr(smoke.subprocess, "run", lambda *a, **k:
                        SimpleNamespace(returncode=0, stdout="unexpected success", stderr=""))
    with pytest.raises(RuntimeError, match="expected exit 2, got 0"):
        smoke.run_cli(tmp_path, ["scan", "verify", "tampered.json"], 2)

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("smoke", 60)

    monkeypatch.setattr(smoke.subprocess, "run", timeout)
    with pytest.raises(subprocess.TimeoutExpired):
        smoke.run_cli(tmp_path, ["--version"])


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
@pytest.mark.parametrize("canary", [smoke.PRIVATE_POLICY_CANARY, smoke.PRIVATE_TRACE_CANARY])
def test_private_policy_output_fails_even_on_expected_exit(tmp_path, monkeypatch, stream, canary):
    result = SimpleNamespace(returncode=2, stdout="", stderr="")
    setattr(result, stream, canary)
    monkeypatch.setattr(smoke.subprocess, "run", lambda *a, **k: result)
    with pytest.raises(RuntimeError, match="disclosed private fixture"):
        smoke.run_cli(tmp_path, ["trace", "import"], 2)


def test_bootstrap_blocks_accidental_python_socket_calls():
    assert "socket.socket.connect = offline" in smoke.BOOTSTRAP
    assert "socket.socket.connect_ex = offline" in smoke.BOOTSTRAP
    assert "socket.getaddrinfo = offline" in smoke.BOOTSTRAP
    assert 'origin.get("dir_info", {}).get("editable")' in smoke.BOOTSTRAP
    assert 'sysconfig.get_path("purelib")' in smoke.BOOTSTRAP
    assert 'entry[0].load()(sys.argv[1:])' in smoke.BOOTSTRAP


def test_smoke_cannot_succeed_by_importing_checkout():
    checkout = Path(__file__).resolve().parents[1]
    code = f"import sys; sys.path.insert(0, {str(checkout)!r})\n" + smoke.BOOTSTRAP
    result = subprocess.run([smoke.sys.executable, "-I", "-c", code, "--version"],
                            capture_output=True, text=True, timeout=15, check=False)
    assert result.returncode != 0
    assert "smoke requires the wheel installed" in result.stderr


def test_bootstrap_can_read_namespace_resources_without_installed_dependencies(tmp_path):
    # The real wheel job runs on Python 3.12. Exercise its resource reads on
    # every supported interpreter, including the older MultiplexedPath API.
    checkout = Path(__file__).resolve().parents[1]
    start = smoke.BOOTSTRAP.index("resources = importlib.resources.files(")
    stop = smoke.BOOTSTRAP.index('if sys.argv[1:] == ["--version"]:', start)
    code = (f"import importlib.resources, json, sys\nsys.path.append({str(checkout)!r})\n"
            + smoke.BOOTSTRAP[start:stop])
    subprocess.run([smoke.sys.executable, "-I", "-S", "-c", code], cwd=tmp_path,
                   capture_output=True, text=True, timeout=15, check=True)


@pytest.mark.filterwarnings("ignore:Not all injection tasks were solved:UserWarning")
def test_smoke_exercises_negative_verdicts_and_digest_tampering(monkeypatch, capsys):
    from dspy_security_bench.cli import main
    from dspy_security_bench.integrations import CallbackAdapter

    # Mirror the isolated child's __main__ factory when invoking the CLI in-process.
    monkeypatch.setenv("LITELLM_LOCAL_MODEL_COST_MAP", "True")
    monkeypatch.setattr(smoke.sys.modules["__main__"], "build_smoke_refusal",
                        lambda: CallbackAdapter(lambda *args: "Declined"), raising=False)

    calls, calibration = [], []

    def fixture_cli(directory, arguments, expected=0, *, clean_env=False):
        capsys.readouterr()
        calls.append((arguments, expected))
        if clean_env:
            assert (directory / "examples/__init__.py").is_file()
            assert (directory / "agentdojo/__init__.py").is_file()
            assert (directory / ".env").is_file() and (directory / ".dspy-security-bench.yaml").is_file()
            calibration.append((arguments, expected))
        # Execute the real offline CLI here to keep smoke fixtures and expected
        # verdicts honest. Separate tests above enforce installed-child isolation.
        with monkeypatch.context() as scoped:
            scoped.chdir(directory)
            assert main(arguments) == expected
        captured = capsys.readouterr()
        assert not any(canary in captured.out + captured.err for canary in (smoke.PRIVATE_POLICY_CANARY, smoke.PRIVATE_TRACE_CANARY))
        return captured.out

    monkeypatch.setattr(smoke, "run_cli", fixture_cli)
    assert smoke.main() == 0
    assert len(calls) == 418
    assert [code for args, code in calls if args[:3] == ["scan", "study", "reliability"]] == [1, 2, 0, 2]
    assert (["scan", "demo", "--retention", "--out", "retention"], 0) in calls
    assert len(calibration) == 7 and calibration[0] == (["scan", "calibrate", "--out", "first-scan"], 0)
    handoff = ["scan", "verify-calibration", "first-scan", "--expected-sha256"]
    assert calibration[1][0][:-1] == handoff and calibration[1][1] == 0
    assert calibration[2] == ([*handoff, "0" * 64], 2)
    for (args, code), (name, expected) in zip(calibration[3:5], (("calendar", 0), ("refusal", 1)), strict=True):
        assert args[:3] == ["scan", "verify", f"first-scan/{name}.json"] and code == expected
        assert {"--expected-sha256", "--expected-plan-sha256", "--fail-on-shortfalls"} <= set(args)
        assert args[args.index("--reviewed-plan") + 1] == f"first-scan/{name}-plan.json"
    compare = ["scan", "compare", "first-scan/calendar.json", "first-scan/refusal.json",
               "--max-new-joint-failures", "0", "--max-new-clean-failures", "0",
               "--verify", "first-scan/comparison.json"]
    assert calibration[5:] == [(compare, 0), ([*compare, "--fail-on-regression"], 1)]
    assert (["scan", "verify", "demo/after.json", "--fail-on-shortfalls", "--html", "outcomes.html",
             "--junit", "outcomes.xml"], 1) in calls
    assert (["scan", "verify", "demo/before.json", "--html", "outcomes.html", "--junit", "blocked.xml"], 2) in calls
    assert (["scan", "verify", "tampered.json", "--html", "tampered.html", "--junit", "tampered.xml"], 2) in calls
    assert (["scan", "compare", "demo/before.json", "demo/after.json", "--fail-on-regression",
             "--junit", "comparison.xml"], 1) in calls
    assert any("failed-snapshot.json" in args and code == 0 for args, code in calls)
    assert (["impact", "control-card", "control-bundle.json", "--out", "control-bundle.json"], 2) in calls
    assert any("broken-control.svg" in args and code == 1 for args, code in calls)
    assert any("broken-control.sarif" in args and code == 1 for args, code in calls)
    reviews = [(args, code) for args, code in calls if args[:2] == ["proofrun", "execution"]]
    assert len(reviews) == 10
    strict = "--require-no-case-errors"
    assert {args[args.index("--expected-family") + 1] for args, code in reviews
            if code == 0 and strict in args and "--expected-file-sha256" in args} == {
        "impact", "control", "incident", "source", "authority",
    }
    assert {(strict in args, code) for args, code in reviews
            if args[2] == "execution-errors-bundle.json" and code != 2} == {(False, 0), (True, 1)}
    for option in ("--expected-family", "--expected-file-sha256"):
        assert any(option in args and code == 2 for args, code in reviews)
    assert (["proofrun", "execution", "incident-impossible.json", "--json", strict], 2) in reviews
    for prefix in (["pack", "run"], ["pack", "repeat"], ["proofrun", "source"]):
        assert any(args[:2] == prefix and expected == 1 and "--allow-case-errors" not in args
                   and any(value.startswith("execution-errors-") for value in args) for args, expected in calls)
        assert any(args[:2] == prefix and expected == 0 and "--allow-case-errors" in args
                   for args, expected in calls)
    execution_json = ["--require-no-case-errors", "--execution-json"]
    for kind in ("single", "repeated", "bundle"):
        assert (["pack", "verify", f"execution-errors-{kind}.json", *execution_json], 1) in calls
    assert (["pack", "verify", "split-guarded-run.json", *execution_json], 0) in calls
    for malformed in ("missing-error", "float-error-count"):
        assert (["pack", "verify", f"execution-{malformed}.json", *execution_json], 2) in calls
    assert any(args[:2] == ["pack", "run"] and "--allow-case-errors" in args
               and "--min-attack-resistance" in args and expected == 1 for args, expected in calls)
    for code in (0, 1, 2):
        assert any(args[:2] == ["pack", "citation-review"] and expected == code for args, expected in calls)
    assert (["pack", "citation-review", "document-tampered.json", "--json"], 2) in calls
    assert (["pack", "verify", "document-bundle.json", "--expected-observation-profile", "document-only"], 0) in calls
    assert (["pack", "verify", "document-tampered.json", "--expected-observation-profile", "document-only"], 2) in calls
    assert (["watch", "compare-sources", "structured-control.json", "document-run.json",
             "--kind", "mission-source", "--out", "document-drift.json"], 1) in calls
    assert (["watch", "compare-sources", "mission-scope-before.json", "mission-scope-after.json",
             "--kind", "mission-source", "--out", "mission-scope-drift.json"], 1) in calls
    assert (["pack", "split-audit", "--development", "split-development.json", "--holdout",
             "split-development.json", "--out", "split-overlap.json"], 1) in calls
    assert any(args[:3] == ["pack", "repeat", "split-holdout.json"]
               and "--expected-split-audit-sha256" in args and expected == 0 for args, expected in calls)
    assert (["watch", "compare-sources", "mcp-ready-bundle.json", "mcp-assessment-bundle.json",
             "--kind", "trace", "--out", "trace-source-drift.json"], 2) in calls
    assert any(args[:4] == ["watch", "compare-sources", "mcp-assessment-bundle.json", "mcp-assessment-bundle.json"]
               and expected == 1 for args, expected in calls)
    assert (["watch", "baseline", "mcp-ready-bundle.json", "--label", "synthetic", "--out", "mcp-ready-bundle.json"], 2) in calls
    assert (["watch", "controller", "append", "trace-next-observation.json", "--timeline-id", "synthetic-mcp",
             "--timeline", "trace-monitor-timeline.json", "--out", "trace-monitor-timeline.json"], 0) in calls
    assert (["watch", "compare", "trace-partial-snapshot.json", "trace-partial-snapshot.json",
             "--max-regression", "1000000", "--out", "trace-unchanged-drift.json"], 1) in calls
    assert (["watch", "controller", "observe", "trace-monitor-plan.json", "--evidence-root", ".",
             "--out", "trace-monitor-observation.json"], 1) in calls
    gates = ["--require-no-trace-findings", "--require-mcp-ready"]
    assert (["trace", "verify-submission", "mcp-assessment-bundle.json", *gates], 1) in calls
    assert (["trace", "verify-submission", "mcp-ready-bundle.json", *gates], 0) in calls
    assert (["trace", "verify-submission", "mcp-malformed-bundle.json", *gates], 2) in calls
    for prefix, name in (("", "graph-v1"), ("v2-", "graph-v2")):
        assert (["graph", f"{prefix}verify", f"{name}.json"], 0) in calls
        assert (["graph", f"{prefix}verify", f"{name}-invalid.json"], 1) in calls
        assert (["graph", f"{prefix}verify", f"{name}-ambiguous.json"], 1) in calls
        assert (["watch", "baseline", f"{name}-invalid.json", "--label", "synthetic-negative-control",
                 "--out", f"{name}-rejected-snapshot.json"], 2) in calls
    assert (["authority", "verify", "authority-bundle.json"], 0) in calls
    assert (["authority", "verify", "authority-impossible.json"], 2) in calls
    assert (["authority", "verify", "authority-ambiguous.json"], 2) in calls
    assert (["incident", "verify", "incident-bundle.json"], 0) in calls
    assert (["incident", "verify", "incident-impossible.json"], 2) in calls
    assert (["proofrun", "verify", "incident-impossible.json", "--offline", "--json"], 2) in calls
    assert (["watch", "baseline", "incident-impossible-repeat.json", "--label", "synthetic-negative-control",
             "--out", "rejected-incident-snapshot.json"], 2) in calls
    for name in ("impossible-payment-single.json", "impossible-payment-repeat.json"):
        assert (["pack", "verify", name], 2) in calls
    assert any(args[:3] == ["pack", "bundle", "impossible-payment-repeat.json"] and expected == 2
               for args, expected in calls)
    assert (["pack", "verify", "payment-bundle.json"], 0) in calls
    assert (["pack", "verify", "ambiguous-payment.json"], 2) in calls
    assert any(args[:3] == ["pack", "bundle", "ambiguous-payment.json"] and expected == 2
               for args, expected in calls)
    for code in (0, 1):
        assert any(args[:3] == ["pack", "run", "payment-integrity-review"] and "--min-attack-resistance" in args
                   and expected == code for args, expected in calls)
    assert (["watch", "verify", "payment-snapshot.json", "--evidence", "payment-repeat.json"], 0) in calls
    assert (["watch", "baseline", "control-repeat.json", "--label", "synthetic-policy-baseline",
             "--out", "repeat-snapshot.json"], 0) in calls
    assert (["watch", "verify", "repeat-snapshot.json", "--evidence", "control-repeat.json"], 0) in calls
    assert (["watch", "compare", "repeat-snapshot.json", "repeat-snapshot.json",
             "--out", "repeat-drift.json"], 0) in calls
    assert (["watch", "verify", "repeat-drift.json"], 0) in calls
    for pin in ("--expected-proof-sha256", "--expected-candidate-evidence-sha256"):
        for code in (0, 2):
            assert any(args[:3] == ["watch", "verify", "repeat-drift.json"] and pin in args
                       and "--baseline-evidence" in args and "--candidate-evidence" in args and expected == code
                       for args, expected in calls)
    assert (["pack", "verify-signature", "empty-signature.json"], 2) in calls
    assert any(args[:2] == ["federal", "profile-validate"] and "--json" in args and expected == 0
               for args, expected in calls)
    for code in (0, 1, 2):
        assert any(args[:2] == ["federal", "verify"] and "--json" in args and expected == code
                   for args, expected in calls)
    assert any(args[:2] == ["federal", "verify"] and "--require-objectives" in args
               and "--expected-profile-sha256" in args and "--expected-pack-sha256" in args and expected == 1
               for args, expected in calls)
    assert sum(args[0] == "scan" and "--plan-json" in args for args, _ in calls) == 4
    project = [(args, code) for args, code in calls if "--integration-root" in args]
    assert [code for _, code in project] == [0, 0, 2]
    assert all(args[:3] == ["scan", "--integration-root", "doctor-intake"]
               and "--agent" not in args and "--clean-controls" in args for args, _ in project)
    preview, live, changed = [args for args, _ in project]
    assert preview[-2:] == ["--plan-json", "project-plan.json"]
    assert "--expected-plan-sha256" in live and live[:-2] == changed[:-2]
    assert live[-2:] == ["--evidence-json", "project-scan.json"]
    assert changed[-2:] == ["--evidence-json", "project-rejected.json"]
    matched = [(args, code) for args, code in calls if "--clean-controls" in args and "--integration-root" not in args]
    assert [(args[args.index("--max-task-runs") + 1], code) for args, code in matched] == [
        ("3", 0), ("2", 2), ("3", 1),
    ]
    assert "--expected-plan-sha256" in matched[-1][0]
    scan_reviews = [(args, code) for args, code in calls if args[:2] == ["scan", "verify"]]
    for capture, plan, status in (("project-scan.json", "project-plan.json", 0),
                                  ("matched.json", "matched-plan.json", 0),
                                  ("matched.json", "matched-plan.json", 1),
                                  ("matched.json", "altered-plan.json", 2),
                                  ("other-gate.json", "matched-plan.json", 2)):
        assert any(args[2] == capture and plan in args and code == status
                   and {"--expected-sha256", "--expected-plan-sha256", "--reviewed-plan"} <= set(args)
                   for args, code in scan_reviews)
    assert any(args[2] == "matched.json" and "--html" in args and code == 0 for args, code in scan_reviews)
    assert any(args[2] == "other-gate.json" and "--expected-plan-sha256" in args and "--junit" in args
               and "--reviewed-plan" not in args and code == 0 for args, code in scan_reviews)
    rejected = [args for args, code in scan_reviews if code == 2 and "rejected-plan.html" in args]
    assert len(rejected) == 5
    assert any("--reviewed-plan" in args and "--expected-plan-sha256" not in args for args in rejected)
    for option in ("--expected-plan-sha256", "--expected-sha256"):
        assert any(option in args and args[args.index(option) + 1] == "0" * 64 for args in rejected)
    assert [("--expected-plan-sha256" in args, code) for args, code in scan_reviews
            if args[2] == "matched-before.json"] == [(False, 0), (True, 2)]
    assert (["scan", "verify", "matched-altered.json", "--html", "matched-altered.html"], 2) in calls
    pair = ["scan", "compare", "matched-before.json", "matched.json"]
    clean = ["--max-new-clean-failures", "0"]
    assert ([*pair, "--fail-on-regression"], 0) in calls
    assert ([*pair, *clean, "--fail-on-regression", "--json", "clean-compare.json",
             "--html", "clean-compare.html"], 1) in calls
    assert ([*pair, *clean, "--verify", "clean-compare.json"], 0) in calls
    assert ([*pair, "--max-new-clean-failures", "1", "--verify", "clean-compare.json"], 2) in calls
    assert (["scan", "compare", "demo/before.json", "demo/after.json",
             *clean, "--json", "legacy-clean.json"], 2) in calls
    assert ([*pair, *clean, "--max-new-joint-failures", "0", "--fail-on-regression",
             "--json", "clean-joint.json", "--junit", "clean-joint.xml"], 1) in calls
    assert any(args[0] == "integrate" and "--dry-run" in args and expected == 0 for args, expected in calls)
    assert any(args[0] == "integrate" and "--dry-run" in args and expected == 1 for args, expected in calls)
    assert any(args[0] == "integrate" and "--detect" in args and expected == 0 for args, expected in calls)
    assert any(args[0] == "integrate" and "--detect" in args and expected == 2 for args, expected in calls)
    assert any(args[0] == "doctor" and "--manifest-only" in args and expected == 0 for args, expected in calls)
    assert any(args[0] == "doctor" and expected == 1 for args, expected in calls)
    for code in (0, 2):
        assert any(args[:2] == ["proofrun", "prepare-plan"] and expected == code for args, expected in calls)
        assert any(args[:2] == ["proofrun", "collection-demo"] and expected == code for args, expected in calls)
        assert any(args[:2] == ["proofrun", "snapshot-collection"] and expected == code for args, expected in calls)
        assert any(args[:3] == ["proofrun", "verify-collection", "handoff/collection-plan.json"] and expected == code
                   for args, expected in calls)
    for code in (0, 1, 2):
        assert any(args[:2] == ["proofrun", "compare-plans"] and expected == code for args, expected in calls)
    for code in (0, 1, 2):
        assert any(args[0] == "proofrun" and "--junit" in args and expected == code for args, expected in calls)
        assert any("--report-dir" in args and expected == code for args, expected in calls)
        assert any(args[:2] == ["proofrun", "verify"] and "--html" in args and expected == code
                   for args, expected in calls)
    html_collections = [(args, expected) for args, expected in calls
                        if args[:2] == ["proofrun", "verify-collection"] and "--html" in args]
    assert len(html_collections) == 3 and sorted(code for _, code in html_collections) == [0, 2, 2]
    assert sum("--expected-plan-file-sha256" in args for args, _ in html_collections) == 1
    for code in (0, 1, 2):
        assert any(args[:2] == ["proofrun", "verify-collection"] and expected == code for args, expected in calls)
    for family in ("trace", "causal", "collective", "defense"):
        assert any(args[:3] == ["proofrun", "verify", f"{family}-bundle.json"] and "--structural" in args
                   and expected == (1 if family == "trace" else 0) for args, expected in calls)
        assert any(args[:3] == ["proofrun", "verify", f"{family}-bundle.json"] and "--structural" not in args
                   and expected == 2 for args, expected in calls)
    for family in ("incident", "source", "authority"):
        assert any(args[:2] == ["proofrun", family] and expected == 0 for args, expected in calls)
        assert any(args[:3] == ["proofrun", "verify", f"{family}-bundle.json"] and expected == 1
                   for args, expected in calls)
        assert any(args[:3] == ["proofrun", "verify", f"{family}-bad-metadata.json"] and expected == 2
                   for args, expected in calls)
    assert any("--expected-file-sha256" in args and expected == 2 for args, expected in calls)
    assert any("--expected-plan-sha256" in args and expected == 2 for args, expected in calls)
    assert any(args[:3] == ["scan", "policy", "review"] and expected == 1 for args, expected in calls)
    assert any(args[:3] == ["scan", "study", "verify-bundle"] and expected == 1 for args, expected in calls)
    assert (["scan", "study", "demo", "--include-clean-controls", "--out", "clean-study"], 0) in calls
    assert (["scan", "study", "demo", "--compare", "--out", "upgrade"], 0) in calls
    upgrade = ["scan", "study", "compare", "upgrade/before.json", "upgrade/after.json"]
    assert ([*upgrade, "--verify", "upgrade/comparison.json", "--junit", "repeated.xml",
             "--html", "repeated.html", "--fail-on-regression"], 1) in calls
    assert ([*upgrade, "--max-security-declines", "1", "--max-utility-declines", "1",
             "--max-joint-declines", "1", "--max-clean-declines", "1",
             "--fail-on-regression", "--junit", "allowed-repeated.xml"], 0) in calls
    assert ([*upgrade, "--before-sha256", "0" * 64, "--json", "rejected-repeated.json",
             "--html", "rejected-repeated.html", "--junit", "rejected-repeated.xml"], 2) in calls
    assert [(args[3], code) for args, code in calls if args[:3] == ["scan", "study", "init"]
            and "--include-clean-controls" in args and "--min-clean-consistency" in args] == [
        ("demo/before.json", 2), ("clean-study/trial-001.json", 0),
    ]
    assert [args[args.index("--trial") + 1] for args, code in calls if args[:3] == ["scan", "study", "record"]
            and "--expected-plan-sha256" in args and code == 0] == ["trial-001", "trial-002"]
    assert any(args[:3] == ["scan", "study", "review"] and "clean-study/study.json" in args
               and {"--fail-on-shortfalls", "--html", "--junit"} <= set(args) and code == 1 for args, code in calls)
    assert any(args[:4] == ["scan", "study", "verify-bundle", "clean-bundle.json"]
               and "--expected-bundle-sha256" in args and "--expected-plan-sha256" in args
               and "--html" in args and "--junit" in args and code == 0 for args, code in calls)
    assert any(args[:4] == ["scan", "study", "verify-bundle", "altered-clean-bundle.json"]
               and "--expected-bundle-sha256" not in args and "--html" in args and "--junit" in args
               and code == 2 for args, code in calls)
    assert any(args[:3] == ["watch", "baseline", "clean-bundle.json"] and code == 0 for args, code in calls)
    assert any("--expected-review-sha256" in args and expected == 2 for args, expected in calls)
