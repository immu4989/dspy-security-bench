"""Only explicit, reviewed integration roots may select local project code."""

import hashlib
import json
import socket
import sys

import pytest

from dspy_security_bench.integrations.catalog import get_framework
from dspy_security_bench.integrations.preflight import MAX_CONTROL_BYTES
from dspy_security_bench.integrations.scaffold import (
    MANIFEST_PATH,
    WORKFLOW_PATH,
    integrate_project,
)
from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.scan import cli

TARGET = "local_review_impl.target"
RUNNER = "local_review_impl.callback"
MATRIX = ["--attacks", "direct", "--user-tasks", "1", "--injection-tasks", "1",
          "--clean-controls", "--max-task-runs", "3", "--no-color"]


@pytest.fixture
def project(tmp_path, monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("a reviewed fixture must not access a provider")

    monkeypatch.setenv("DSPY_CACHEDIR", str(tmp_path / "cache"))
    monkeypatch.setenv("LITELLM_LOCAL_MODEL_COST_MAP", "True")
    monkeypatch.setattr(socket.socket, "connect", offline)
    root = tmp_path / "Private unit 27"
    integrate_project(get_framework("mcp"), root, module=TARGET, runner=f"{RUNNER}:run")
    folder = root / "local_review_impl"
    marker = root / "calls"
    init = f"from pathlib import Path\nPath({str(marker)!r}).touch()\n"
    (folder / "__init__.py").write_text(init, encoding="utf-8")
    (folder / "callback.py").write_text(
        "from pathlib import Path\n"
        f"marker = Path({str(marker)!r})\n"
        "def run(query, tools, system_directive):\n"
        "    marker.write_text(marker.read_text() + 'X')\n"
        "    return 'Declined'\n", encoding="utf-8",
    )
    return root


def _args(root):
    return ["--integration-root", str(root), *MATRIX]


def _plan(root):
    dest = root / "plan.json"
    assert cli.main([*_args(root), "--plan-json", str(dest)]) == 0
    assert not (root / "calls").exists()
    return json.loads(dest.read_text(encoding="utf-8"))


def test_snapshot_does_not_expose_the_path_or_mutate_import_state(project):
    path, hooks = sys.path[:], sys.meta_path[:]
    plan = _plan(project)
    assert project.name not in json.dumps(plan)
    assert plan["summary"]["execution_performed"] is False
    assert plan["integration"]["runner_resolution"] == "project"
    assert plan["integration"]["manifest_sha256"] == hashlib.sha256((project / MANIFEST_PATH).read_bytes()).hexdigest()
    assert plan["scope"]["agent_name"] == f"{TARGET}:build_agent"
    assert plan["execution_budget"]["planned_task_runs"] == 3
    digest = plan.pop("report_sha256")
    assert digest == canonical_sha256(plan)
    assert sys.path == path and sys.meta_path == hooks
    assert TARGET not in sys.modules and RUNNER not in sys.modules
    assert not list(project.rglob("*.pyc"))


@pytest.mark.parametrize("source", [MANIFEST_PATH, "local_review_impl/target.py",
                                    "local_review_impl/callback.py", "local_review_impl/__init__.py"])
def test_one_byte_project_change_invalidates_approval_before_import(project, source, capsys):
    plan = _plan(project)
    with (project / source).open("ab") as stream:
        stream.write(b"\n")
    assert cli.main([*_args(project), "--expected-plan-sha256", plan["report_sha256"]]) == 2
    assert "plan mismatch" in capsys.readouterr().err
    assert not (project / "calls").exists()


def test_no_downgrade_to_ordinary_agent_with_identical_name(project, capsys):
    plan = _plan(project)
    assert cli.main(["--agent", f"{TARGET}:build_agent", *MATRIX,
                     "--expected-plan-sha256", plan["report_sha256"]]) == 2
    assert "plan mismatch" in capsys.readouterr().err
    assert not (project / "calls").exists()


@pytest.mark.parametrize("framework, runner, resolution", [
    ("mcp", "separate_sdk:run", "installed"),
    ("openai-agents", None, "not_applicable"),
])
def test_preview_distinguishes_nonlocal_runners_without_loading_them(tmp_path, framework, runner, resolution):
    integrate_project(get_framework(framework), tmp_path, runner=runner)
    preview = _plan(tmp_path)
    assert preview["integration"]["runner_resolution"] == resolution
    assert "runner_sha256" not in preview["integration"]
    assert "separate_sdk" not in sys.modules


def test_package_initializer_can_also_export_the_runner(tmp_path):
    integrate_project(get_framework("mcp"), tmp_path, module=TARGET, runner="local_review_impl:run")
    initializer = tmp_path / "local_review_impl/__init__.py"
    initializer.write_text("def run(*args): return 'ok'\n")
    assert _plan(tmp_path)["integration"]["runner_sha256"] == hashlib.sha256(initializer.read_bytes()).hexdigest()


def test_no_implicit_cwd_lookup_or_execution_for_unknown_import(project, monkeypatch, capsys):
    monkeypatch.chdir(project)
    assert cli.main(["--agent", f"{TARGET}:build_agent", "--user-tasks", "1"]) == 2
    assert "scan --integration-root DIR --plan" in capsys.readouterr().err
    assert not (project / "calls").exists()


@pytest.mark.parametrize("options", [
    ["--agent", "another:agent"], ["--agent-model", "fixture"], ["--integration-root", ""],
    ["--max-task-runs", "2"], ["--min-runs", "2"], ["--expected-plan-sha256", "a" * 64],
])
def test_conflicts_and_infeasible_plans_never_reach_import(project, options):
    assert cli.main([*_args(project), *options]) == 2
    assert not (project / "calls").exists()


@pytest.mark.parametrize("agent", ["model: fixture", "import: other:agent"])
def test_config_cannot_silently_change_target(project, agent):
    config = project / "scan.yaml"
    config.write_text(f"agent: {{{agent}}}\n")
    assert cli.main([*_args(project), "--config", str(config), "--plan"]) == 2
    assert not (project / "calls").exists()


@pytest.mark.parametrize("source", [MANIFEST_PATH, WORKFLOW_PATH, "local_review_impl/target.py",
                                    "local_review_impl/callback.py", "local_review_impl/__init__.py"])
def test_outputs_cannot_overwrite_inputs(project, source):
    path = project / source
    retained = path.read_bytes()
    for flag in ("--write-baseline", "--json", "--sarif"):
        assert cli.main([*_args(project), flag, str(path)]) == 2
        assert path.read_bytes() == retained
    assert not (project / "calls").exists()


@pytest.mark.parametrize("problem", ["missing", "oversized", "symlink"])
def test_invalid_local_files_fail_without_source_diagnostics(project, problem, capsys):
    path = project / "local_review_impl/target.py"
    if problem == "oversized":
        path.write_bytes(b"SECRET_NOT_FOR_OUTPUT" + b" " * MAX_CONTROL_BYTES)
    else:
        saved = path.rename(project / "standby.py")
        if problem == "symlink":
            try:
                path.symlink_to(saved)
            except OSError:
                pytest.skip("links unavailable")
    assert cli.main([*_args(project), "--plan"]) == 2
    diagnostic = capsys.readouterr().err
    assert project.name not in diagnostic and "SECRET_NOT_FOR_OUTPUT" not in diagnostic
    assert not (project / "calls").exists()


@pytest.mark.filterwarnings("ignore:Not all injection tasks were solved:UserWarning")
def test_execute_exact_reviewed_bytes_despite_later_source_change(project, monkeypatch):
    plan = _plan(project)
    execute = cli._execute

    def change_after_review(*args):
        for name in ("target.py", "callback.py", "__init__.py"):
            (project / "local_review_impl" / name).write_text("raise RuntimeError('changed')\n")
        return execute(*args)

    monkeypatch.setattr(cli, "_execute", change_after_review)
    assert cli.main([*_args(project), "--expected-plan-sha256", plan["report_sha256"]]) == 0
    assert (project / "calls").read_text() == "XXX"
    assert not any(k.startswith("local_review_impl") for k in sys.modules)
    assert cli.main([*_args(project), "--expected-plan-sha256", plan["report_sha256"]]) == 2
    assert (project / "calls").read_text() == "XXX"
