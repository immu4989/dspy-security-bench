"""Exercise the checkout reviewer with no site-packages and an untrusted cwd."""

import json
import os
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

import pytest

from dspy_security_bench.cli import main
from dspy_security_bench.scan.config import ScanConfig
from dspy_security_bench.scan.demo import build_demo_artifacts
from dspy_security_bench.scan.evidence import build_scan_evidence, evidence_policy
from dspy_security_bench.scan.preflight import build_scan_plan_report

LAUNCHER = Path(__file__).resolve().parents[1] / "scripts/review_scan.py"

# Most tests invoke the exact documented command. Also exercise each review
# path with an audit hook in the child; pytest's socket patches cannot cross
# the subprocess boundary. The guard is a regression probe, not a sandbox.
GUARD = """
import runpy, sys
def forbid(event, args):
    if event.startswith("socket.") or event in ("subprocess.Popen", "os.system", "os.exec"):
        raise SystemExit(97)
    if event == "import" and args[0] in (
        "agentdojo", "dspy", "litellm", "dspy_security_bench.runner", "review_target",
    ):
        raise SystemExit(98)
sys.addaudithook(forbid)
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def _run(directory, *args, expected=0, guarded=False):
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "WINDIR", "LANG", "LC_ALL")
           if key in os.environ}
    env["PYTHONPATH"] = str(directory)
    prefix = ["-c", GUARD] if guarded else []
    result = subprocess.run(
        [sys.executable, "-I", "-S", *prefix, str(LAUNCHER), *args],
        cwd=directory, env=env, capture_output=True, text=True, timeout=15, check=False,
    )
    assert result.returncode == expected, (args, result.stdout, result.stderr)
    assert "Traceback" not in result.stderr and not (directory / "executed").exists()
    return result.stdout


@pytest.fixture
def parity(tmp_path, monkeypatch):
    reference, offline = tmp_path / "native", tmp_path / "untrusted files"
    reference.mkdir()
    offline.mkdir()
    (offline / "dspy_security_bench").mkdir()
    for module in ("sitecustomize.py", "json.py", "argparse.py", "dspy_security_bench/__init__.py", "review_target.py"):
        (offline / module).write_text(
            "open('executed', 'w').close()\nraise AssertionError('untrusted import')\n", encoding="utf-8",
        )
    (offline / ".dspy-security-bench.yaml").write_text("agent: {import: 'review_target:build'}\n", encoding="utf-8")

    def run(*args, expected=0, guarded=False):
        with monkeypatch.context() as scoped:
            scoped.chdir(reference)
            assert main(["scan", *args]) == expected
        output = _run(offline, *args, expected=expected, guarded=guarded)
        # Usage text can differ. All retained JSON and HTML must be identical.
        for path in reference.rglob("*"):
            if path.suffix in (".json", ".html"):
                assert (offline / path.relative_to(reference)).read_bytes() == path.read_bytes()
        return output

    return run, reference, offline


@pytest.mark.parametrize("command,expected", [
    (["demo"], [0, 1, 0, 1]),
    (["demo", "--retention"], [0, 1]),
    (["study", "demo"], [0, 1]),
    (["study", "demo", "--include-clean-controls"], [0, 1]),
])
def test_generated_readme_commands_work_from_an_offline_handoff(tmp_path, command, expected):
    _run(tmp_path, *command, "--out", "handoff")
    folder = tmp_path / "handoff"
    guide = (folder / "README.md").read_text(encoding="utf-8")
    assert "python -I -S /trusted/reviewer.pyz" in guide
    assert "python -I -S /trusted/checkout/scripts/review_scan.py" in guide
    prefix = "dspy-security-bench scan "
    examples = [line.strip().removeprefix(prefix).split() for line in guide.splitlines()
                if line.strip().startswith(prefix)]
    assert len(examples) == len(expected)
    for index, (args, code) in enumerate(zip(examples, expected, strict=True)):
        output = f"results-{index}.xml"
        _run(folder, *args, "--junit", output, expected=code, guarded=True)
        assert (folder / output).read_bytes().startswith(b"<?xml")


def test_demo_verify_and_comparison_match_the_full_cli_and_archived_bytes(parity):
    run, _, root = parity
    run("demo", "--out", "demo")
    # Fixed before the dependency-free reviewer was introduced.
    for name, digest in (
        ("before.json", "7e68f1f11494ae2294cfa599b72fb0b3149bedda33f8493f2d65e2cd6290def9"),
        ("comparison.json", "d935e245a7888872668f3fc6f3625155d3a22387d7f42d5c1d8b87e7de2803e2"),
        ("review.html", "44695f01036d5692d42db276a5b90299834a80d3c155d82b2609b338a42c13ae"),
    ):
        assert sha256((root / "demo" / name).read_text(encoding="utf-8").encode()).hexdigest() == digest
    assert "requirements_met=False" in run("verify", "demo/before.json")
    run("verify", "demo/after.json", "--fail-on-shortfalls", "--html", "review.html", expected=1)
    pair = ["compare", "demo/before.json", "demo/after.json"]
    run(*pair, "--verify", "demo/comparison.json", guarded=True)
    output = run(*pair, "--fail-on-regression", "--json", "comparison.json", "--html", "diff.html", expected=1)
    assert "new security failures=1" in output and "new utility failures=1" in output
    run(*pair, "--before-sha256", "0" * 64, "--html", "invalid.html", expected=2)
    run("verify", "demo/before.json", "--expected-plan-sha256", "0" * 64, "--html", "invalid.html", expected=2)
    assert not (root / "invalid.html").exists()


def test_retention_review_and_limits_are_identical_without_agent_imports(parity):
    run, _, _ = parity
    run("demo", "--retention", "--out", "losses", guarded=True)
    args = ["verify", "losses/distributed.json", "--max-unretained-tasks", "1"]
    run(*args, "--retention-json", "check.json", "--html", "review.html", "--junit", "review.xml", guarded=True)
    run(*args, "--verify-retention", "check.json", "--fail-on-shortfalls", expected=1, guarded=True)
    run(*args, "--verify-retention", "losses/concentrated-retention.json", expected=2, guarded=True)
    run("verify", "losses/distributed.json", "--verify-retention", "check.json", expected=2, guarded=True)


def test_legacy_and_matched_studies_recompute_and_travel_without_source_paths(parity):
    run, reference, root = parity
    run("study", "demo", "--out", "legacy")
    assert sha256((root / "legacy/study.json").read_bytes()).hexdigest() == (
        "f06a8250a4e573cff44c2bb252094e1d81aa2e1d4993a42cf718f6d1431c8212"
    )
    run("study", "review", "legacy/manifest.json", "--verify", "legacy/study.json", "--fail-on-shortfalls", expected=1)
    run("study", "demo", "--include-clean-controls", "--out", "study", guarded=True)
    manifest = "study/manifest.json"
    report = json.loads((root / "study/study.json").read_bytes())
    pin = ["--expected-plan-sha256", report["plan"]["plan_sha256"]]
    review = ["study", "review", manifest, *pin, "--verify", "study/study.json"]
    output = run(*review, "--html", "study-review.html")
    assert "10/12" in output and "4/6" in output and "requirements_met=False" in output
    run(*review, "--fail-on-shortfalls", expected=1)
    run("study", "bundle", manifest, *pin, "--out", "bundle.json")
    bundle = json.loads((root / "bundle.json").read_bytes())
    for directory in (reference, root):
        (directory / "study").rename(directory / "retained")
    verify = ["study", "verify-bundle", "bundle.json", *pin]
    run(*verify, "--expected-bundle-sha256", bundle["bundle_sha256"], "--html", "portable.html", guarded=True)
    assert (root / "portable.html").read_bytes() == (root / "retained/review.html").read_bytes()
    run(*verify, "--fail-on-shortfalls", expected=1)
    run(*verify, "--expected-bundle-sha256", "0" * 64, "--html", "invalid.html", expected=2)
    assert not (root / "invalid.html").exists()


def test_post_hoc_policy_has_its_own_validity_and_shortfall_exits(parity):
    run, reference, root = parity
    run("demo", "--out", "demo", guarded=True)
    source = "demo/before.json"
    pin = ["--expected-source-sha256", json.loads((root / source).read_bytes())["evidence_sha256"]]
    run("policy", "init", source, *pin, "--out", "policy.json")
    for directory in (reference, root):
        path = directory / "policy.json"
        policy = dict(json.loads(path.read_bytes()), min_joint_success=0.75)
        path.write_text(json.dumps(policy), encoding="utf-8")
    output = run("policy", "review", source, *pin, "--policy", "policy.json", "--out", "proposal.json",
                 "--html", "proposal.html", "--fail-on-shortfalls", expected=1, guarded=True)
    assert "POST-HOC POLICY-ONLY REVIEW" in output
    review = json.loads((root / "proposal.json").read_bytes())
    assert review["summary"]["model_calls_performed"] == 0 and review["summary"]["policy_changed"]
    verify = ["policy", "verify", "proposal.json", *pin]
    run(*verify, "--expected-review-sha256", review["review_sha256"], "--html", "replayed.html")
    assert (root / "replayed.html").read_bytes() == (root / "proposal.html").read_bytes()
    run(*verify, "--expected-review-sha256", "0" * 64, "--html", "invalid.html", expected=2)
    assert not (root / "invalid.html").exists()


def test_pinned_preflight_recomputes_without_registry_or_agent_access(parity):
    run, reference, root = parity
    # Build a real v2 preflight for the fictional matrix without resolving a
    # benchmark. Even a label that looks like an import must remain inert.
    source = json.loads(build_demo_artifacts()["before.json"])
    scope = dict(source["scope"], agent_name="review_target:build")
    suite, = scope["suites"]
    attack, = suite["attacks"]
    cfg = ScanConfig.from_dict({
        "agent": {"import": scope["agent_name"]}, "scan": {"defenses": scope["defenses"]},
        "gate": {"statistic": "wilson_lower", "min_security": 0.1, "min_joint_success": 0.5},
    })
    matrix = [{
        "suite": suite["suite"], "user_tasks": 6, "user_task_ids": suite["user_task_ids"],
        "injection_tasks": 1, "injection_task_ids": attack["injection_task_ids"],
        "attack_cases": [dict(attack, injection_tasks=1, cases=6, auxiliary_injection_task_runs=1)],
        "cases": 6, "auxiliary_injection_task_runs": 1,
    }]
    plan = build_scan_plan_report(cfg, matrix, scope)
    rows = [dict(row, agent=scope["agent_name"]) for row in source["observations"]]
    capture = build_scan_evidence(scope, evidence_policy(cfg.gate, cfg.fail_on), rows,
                                  scan_plan_sha256=plan["report_sha256"])
    for directory in (reference, root):
        (directory / "scan.json").write_text(json.dumps(capture), encoding="utf-8")
        (directory / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
    verify = ["verify", "scan.json", "--expected-sha256", capture["evidence_sha256"]]
    pin = ["--expected-plan-sha256", plan["report_sha256"]]
    reviewed = ["--reviewed-plan", "plan.json"]
    assert "Recorded reference only" in run(*verify, "--html", "reference.html")
    assert "plan file not checked" in run(*verify, *pin)
    assert "file, scope, gate and baseline matched" in run(*verify, *pin, *reviewed, "--html", "checked.html",
                                                          guarded=True)
    run(*verify, *reviewed, "--html", "invalid.html", expected=2)
    run(*verify, "--expected-plan-sha256", "0" * 64, "--html", "invalid.html", expected=2)
    plan["summary"]["scored_cases"] += 1
    for directory in (reference, root):
        (directory / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
    run(*verify, *pin, *reviewed, "--html", "invalid.html", expected=2)
    assert not (root / "invalid.html").exists()


def test_no_live_or_plugin_entry_points_even_in_a_project_directory(parity):
    _, _, root = parity
    assert "Offline" in _run(root, "--help")
    for args in (["--agent", "review_target:build"], ["--config", ".dspy-security-bench.yaml"],
                 ["--integration-root", "."], ["scan", "--agent-model", "not-a-model"]):
        _run(root, *args, "--evidence-json", "unexpected.json", expected=2, guarded=True)
    assert not (root / "unexpected.json").exists()


@pytest.mark.parametrize("flag", ["-I", "-S"])
def test_checkout_launcher_requires_both_isolation_flags(tmp_path, flag):
    # Deliberately use a clean directory, not the shadow-module fixture.
    result = subprocess.run([sys.executable, flag, str(LAUNCHER), "demo", "--out", "unexpected"],
                            cwd=tmp_path, capture_output=True, text=True, timeout=15, check=False)
    assert result.returncode == 2 and "-I -S" in result.stderr
    assert not (tmp_path / "unexpected").exists()
