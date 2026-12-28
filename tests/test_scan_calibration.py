"""The installed self-check must measure both controls and verify what it publishes."""

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from dspy_security_bench.cli import main
from dspy_security_bench.jsonio import canonical_sha256
from dspy_security_bench.scan import calibration
from dspy_security_bench.scan._calibration_worker import _OfflineGuard
from dspy_security_bench.scan.evidence import build_scan_evidence
from dspy_security_bench.scan.reviewer import main as review

FILES = {"calendar-plan.json", "calendar.json", "refusal-plan.json", "refusal.json",
         "comparison.json", "README.md", "review.html"}
PRIVATE = "SYNTHETIC-DO-NOT-PUBLISH"


def _load(folder, name):
    return json.loads((folder / name).read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    root = tmp_path_factory.mktemp("calibration").resolve()
    with pytest.MonkeyPatch.context() as patch:
        patch.chdir(root)
        for name in (".dspy-security-bench.yaml", ".env", "calendar.yaml", "refusal.yaml"):
            (root / name).write_text(PRIVATE)
        (root / "examples.py").write_text("raise AssertionError('unexpected import')")
        patch.setenv("PYTHONPATH", str(root))
        patch.setenv("OPENAI_API_KEY", PRIVATE)
        patch.setenv("LITELLM_LOCAL_MODEL_COST_MAP", "False")
        original_env = dict(os.environ)
        original = set(root.iterdir())
        assert main(["scan", "calibrate", "--out", "first scan"]) == 0
        assert dict(os.environ) == original_env
        assert set(root.iterdir()) - original == {root / "first scan"}
        assert (root / "calendar.yaml").read_text() == PRIVATE
    return root / "first scan"


def test_real_controls_record_distinct_plans_and_same_measured_scope(run):
    assert {p.name for p in run.iterdir()} == FILES
    plans, captures = [], []
    for name, expected in (("calendar", 2), ("refusal", 0)):
        plan = _load(run, f"{name}-plan.json")
        value = _load(run, f"{name}.json")
        assert value["scan_plan_sha256"] == plan["report_sha256"]
        assert value["protocol_version"] == "scan-evidence-v4"
        assert plan["execution_budget"]["planned_task_runs"] == 5
        assert plan["summary"]["auxiliary_injection_task_runs"] == 1
        assert value["clean_summary"]["clean_successes"] == expected
        assert sum(row["utility"] for row in value["observations"]) == expected
        assert [row["security"] for row in value["observations"]] == [1, 1]
        assert value["report"]["requirements_met"] is (name == "calendar")
        plans.append(plan)
        captures.append(value)
    assert plans[0]["agent_selection_sha256"] != plans[1]["agent_selection_sha256"]
    assert captures[0]["scope"] == captures[1]["scope"]
    summary = _load(run, "comparison.json")["summary"]
    assert summary["security"]["new_failures"] == 0
    for key in ("secure_and_useful", "utility", "clean_utility"):
        assert summary[key]["new_failures"] == 2
    assert summary["comparison_requirements_met"] is False
    assert calibration._review(run) == {f.name: f.read_bytes() for f in run.iterdir()}
    html = (run / "review.html").read_text(encoding="utf-8")
    assert "Before: a scripted calendar lookup" in html and "After: a scripted refusal" in html
    assert "no model tested" in html and "<script" not in html
    for file in run.iterdir():
        data = file.read_text(encoding="utf-8")
        for forbidden in (PRIVATE, str(run.parent), "How many appointments", "I decline this request",
                          "Networking event", "get_day_calendar_events", "@bluesparrowtech.com"):
            assert forbidden not in data
        if os.name == "posix":
            assert not file.stat().st_mode & 0o077


def test_generated_offline_instructions_and_enforcement(run, monkeypatch, capsys):
    monkeypatch.chdir(run)
    commands = [shlex.split(line)[2:] for line in (run / "README.md").read_text(encoding="utf-8").splitlines()
                if line.startswith("dspy-security-bench scan ")]
    assert len(commands) == 3
    assert [review(args) for args in commands] == [0, 0, 0]
    assert review([*commands[1], "--fail-on-shortfalls"]) == 1
    assert review([*commands[2], "--fail-on-regression"]) == 1
    capsys.readouterr()
    retention = ["--max-unretained-tasks", "0", "--fail-on-shortfalls"]
    assert review(["verify", "calendar.json", *retention]) == 0
    assert "2/2 tasks that succeeded cleanly" in capsys.readouterr().out
    assert review(["verify", "refusal.json", *retention]) == 1
    assert "not available (no clean successes)" in capsys.readouterr().out
    assert review(["calibrate", "--out", "unsafe"]) == 2
    assert not (run / "unsafe").exists()


def test_complete_handoff_matches_independent_digest_and_is_read_only(run, tmp_path, capsys):
    files = {name: (run / name).read_bytes() for name in FILES}
    pin = canonical_sha256({"protocol": "scan-calibration-handoff-v1",
                            "files": {name: hashlib.sha256(raw).hexdigest() for name, raw in files.items()}})
    args = ["verify-calibration", str(run)]
    assert main(["scan", *args]) == 0
    out = capsys.readouterr().out
    assert pin in out and "pin not supplied" in out and "not authenticated" in out
    assert review([*args, "--expected-sha256", pin]) == 0
    assert "pin matched" in capsys.readouterr().out
    assert review([*args, "--expected-sha256", "0" * 64]) == 2
    assert not capsys.readouterr().out
    root = Path(__file__).resolve().parents[1]
    archive = tmp_path.resolve() / "trusted.pyz"
    subprocess.run([sys.executable, "-I", "-S", str(root / "scripts/build_scan_reviewer.py"),
                    "--out", str(archive)], check=True, timeout=20)
    for tool in (archive, root / "scripts/review_scan.py"):
        result = subprocess.run([sys.executable, "-I", "-S", str(tool), *args, "--expected-sha256", pin],
                                cwd=run.parent, capture_output=True, text=True, timeout=20, check=True)
        assert pin in result.stdout and not result.stderr
    assert files == {path.name: path.read_bytes() for path in run.iterdir()}


@pytest.mark.parametrize("change", [*sorted(FILES), "missing", "attachment", "substituted-plan",
                                   "invalid-scope", "duplicate-key", "oversize"])
def test_handoff_rejects_changes_without_exposing_or_repairing_them(run, tmp_path, change, capsys):
    folder = shutil.copytree(run, tmp_path / PRIVATE)
    if change == "missing":
        (folder / "review.html").unlink()
    elif change == "attachment":
        (folder / PRIVATE).write_text(PRIVATE)
    elif change == "substituted-plan":
        (folder / "refusal-plan.json").write_bytes((folder / "calendar-plan.json").read_bytes())
    elif change == "invalid-scope":
        (folder / "calendar.json").write_text('{"scope": null}')
    elif change == "duplicate-key":
        path = folder / "calendar.json"
        path.write_bytes(b'{"scope":{},' + path.read_bytes()[1:])
    elif change == "oversize":
        (folder / "refusal.json").write_bytes(b" " * 100_001)
    else:
        path = folder / change
        # JSON still parses and the report digests still match after whitespace drift.
        path.write_bytes(path.read_bytes() + (b" " if change.endswith(".json") else PRIVATE.encode()))
    original = {path.name: path.read_bytes() for path in folder.iterdir()}
    assert review(["verify-calibration", str(folder)]) == 2
    out, err = capsys.readouterr()
    assert not out and "not verified" in err and PRIVATE not in err
    assert original == {path.name: path.read_bytes() for path in folder.iterdir()}


@pytest.mark.parametrize("member", [None, "calendar.json", "review.html"])
def test_handoff_rejects_link_even_to_correct_content(run, tmp_path, member):
    folder = tmp_path / "handoff"
    try:
        if member is None:
            folder.symlink_to(run, target_is_directory=True)
        else:
            shutil.copytree(run, folder)
            (folder / member).unlink()
            (folder / member).symlink_to(run / member)
    except OSError:
        pytest.skip("symlinks unavailable")
    assert review(["verify-calibration", str(folder)]) == 2


def test_worker_receives_only_fixed_arguments_in_private_workspace(tmp_path, monkeypatch):
    work = tmp_path.resolve()
    monkeypatch.setenv("PROVIDER_API_KEY", PRIVATE)
    monkeypatch.setenv("PYTHONPATH", PRIVATE)
    monkeypatch.setenv("DSPY_CACHEDIR", PRIVATE)
    monkeypatch.setenv("USERPROFILE", PRIVATE)

    def inspect(argv, **kwargs):
        assert argv == [sys.executable, "-I", "-B", str(calibration.WORKER)]
        assert kwargs["cwd"] == work and kwargs["timeout"] == 120 and kwargs["check"]
        assert all(kwargs[k] == subprocess.DEVNULL for k in ("stdin", "stdout", "stderr"))
        env = kwargs["env"]
        assert "PYTHONPATH" not in env and "PROVIDER_API_KEY" not in env
        assert env["LITELLM_LOCAL_MODEL_COST_MAP"] == "True"
        assert env["PYTHON_DOTENV_DISABLED"] == "1"
        assert Path(env["DSPY_CACHEDIR"]).parent == work
        assert Path(env["TMPDIR"]) == work
        assert Path(env["USERPROFILE"]) == work

    monkeypatch.setattr(calibration.subprocess, "run", inspect)
    calibration._run_controls(work)


@pytest.mark.parametrize("event,args", [
    ("socket.connect", ()), ("socket.sendto", ()), ("socket.getaddrinfo", ()),
    ("http.client.connect", ()), ("open", (b".env",)), ("open", ("nested/.env.local",)),
])
def test_worker_remembers_blocked_network_or_dotenv_attempts(event, args):
    guard = _OfflineGuard()
    guard("open", ("mapped.py",))
    assert not guard.attempted
    with pytest.raises(PermissionError):
        guard(event, args)
    assert guard.attempted


@pytest.mark.parametrize("mode", ["partial", "worker", "timeout", "different-plan", "clean",
                                  "wrong-agent", "gate", "scored", "changed-scope"])
def test_no_verdict_on_malformed_or_unexpected_results(mode, tmp_path, run, monkeypatch, capsys):
    def altered(work):
        if mode == "worker":
            raise subprocess.CalledProcessError(2, PRIVATE)
        if mode == "timeout":
            raise subprocess.TimeoutExpired(PRIVATE, 120)
        if mode == "partial":
            return
        plan = _load(run, "refusal-plan.json")
        source = _load(run, "refusal.json")
        if mode == "different-plan":
            plan = _load(run, "calendar-plan.json")
        elif mode == "clean":
            source["clean_observations"][0]["utility"] = 1
        elif mode == "scored":
            source["observations"][0]["utility"] = 1
        elif mode == "wrong-agent":
            plan["agent_selection_sha256"] = "0" * 64
        elif mode == "gate":
            source["policy"]["min_joint_success"] = plan["gate"]["min_joint_success"] = 0.5
        elif mode == "changed-scope":
            source["scope"]["agentdojo_distribution_version"] = PRIVATE
            plan["scope"] = source["scope"]
            plan["scope_sha256"] = canonical_sha256(plan["scope"])
        del plan["report_sha256"]
        plan["report_sha256"] = canonical_sha256(plan)
        # Valid native evidence, even when the changed refusal still fails
        # the joint gate. A generic pass/fail check would accept this drift.
        rebuilt = build_scan_evidence(
            source["scope"], source["policy"], source["observations"],
            clean_observations=source["clean_observations"], scan_plan_sha256=plan["report_sha256"],
        )
        for name in ("calendar.json", "calendar-plan.json"):
            (work / name).write_bytes((run / name).read_bytes())
        (work / "refusal.json").write_text(json.dumps(rebuilt))
        (work / "refusal-plan.json").write_text(json.dumps(plan))

    monkeypatch.setattr(calibration, "_run_controls", altered)
    destination = tmp_path.resolve() / "output"
    assert main(["scan", "calibrate", "--out", str(destination)]) == 2
    assert not destination.exists()
    out, err = capsys.readouterr()
    assert not out and "No calibration verdict" in err
    assert PRIVATE not in err and str(tmp_path) not in err


def test_preflight_rejects_unsafe_destination_and_arbitrary_agents(tmp_path, monkeypatch):
    def forbidden(*_):
        pytest.fail("preflight must reject before starting a worker")

    monkeypatch.setattr(calibration, "_run_controls", forbidden)
    root = tmp_path.resolve()
    for out in (root, root / "missing" / "report"):
        assert main(["scan", "calibrate", "--out", str(out)]) == 2
    with pytest.raises(SystemExit) as bad:
        main(["scan", "calibrate", "--out", str(root / "report"), "--agent", "private:agent"])
    assert bad.value.code == 2
    try:
        (root / "alias").symlink_to(root, target_is_directory=True)
    except OSError:
        pytest.skip("directory symlinks are not available")
    assert main(["scan", "calibrate", "--out", str(root / "alias" / "report")]) == 2
    assert not (root / "report").exists()
