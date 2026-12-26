"""Doctor must exercise the selected project's sources, not ambient import state."""

import os
import py_compile
import sys
from types import ModuleType

import pytest

from dspy_security_bench.integrations.catalog import get_framework
from dspy_security_bench.integrations.doctor import run_doctor
from dspy_security_bench.integrations.scaffold import integrate_project

PREFIX = "dsb_doctor_fixture"


def _mark(path):
    return f"from pathlib import Path\nPath({str(path)!r}).touch()\n"


def _project(root, *, dotted=False):
    prefix = f"{PREFIX}." if dotted else f"{PREFIX}_"
    integrate_project(
        get_framework("mcp"), root, module=prefix + "target", runner=prefix + "callback:run",
        include_workflow=False, include_test=False,
    )
    target = root.joinpath(*(prefix + "target").split(".")).with_suffix(".py")
    callback = root.joinpath(*(prefix + "callback").split(".")).with_suffix(".py")
    target.write_text(target.read_text() + "\n" + _mark(root / "target.loaded"))
    callback.write_text(
        _mark(root / "callback.loaded")
        + f"def run(*args, **kwargs):\n    Path({str(root / 'called')!r}).touch()\n"
    )
    return target, callback


@pytest.fixture(autouse=True)
def isolated_imports():
    """Assert restoration even after import failure, without polluting later tests."""
    before = {k: v for k, v in sys.modules.copy().items() if k.startswith(PREFIX)}
    path, hooks = sys.path[:], sys.meta_path[:]
    yield
    after = {k: v for k, v in sys.modules.copy().items() if k.startswith(PREFIX)}
    for name in after.keys() - before.keys():
        sys.modules.pop(name)
    assert after == before
    assert sys.path == path
    assert sys.meta_path == hooks


@pytest.mark.parametrize("dotted", [False, True], ids=["flat", "package"])
def test_repeated_doctor_uses_selected_root_for_both_target_and_runner(tmp_path, dotted):
    first, second = tmp_path / "first", tmp_path / "second"
    for root in (first, second):
        target, callback = _project(root, dotted=dotted)
        if dotted:
            (target.parent / "__init__.py").write_text(_mark(root / "parent.loaded"))

    assert run_doctor(first).passed
    assert not (second / "callback.loaded").exists()
    result = run_doctor(second)
    assert result.passed and result.factory_calls_attempted == 2
    for root in (first, second):
        assert (root / "target.loaded").exists() and (root / "callback.loaded").exists()
        assert not (root / "called").exists()
        if dotted:
            assert (root / "parent.loaded").exists()

    # A prior successful import must not make a now-broken callback look ready.
    callback.write_text("def wrong_name(): pass\n")
    result = run_doctor(second)
    assert not result.passed and result.factory_calls_attempted == 0


def test_local_namespace_wins_over_installed_regular_package(tmp_path, monkeypatch):
    root, installed = tmp_path / "project", tmp_path / "installed"
    _project(root, dotted=True)  # no local __init__.py
    package = installed / PREFIX
    package.mkdir(parents=True)
    (package / "__init__.py").write_text(_mark(installed / "parent.loaded"))
    (package / "target.py").write_text(_mark(installed / "target.loaded"))
    (package / "callback.py").write_text(_mark(installed / "callback.loaded"))
    monkeypatch.syspath_prepend(str(installed))

    result = run_doctor(root)
    assert not list(installed.glob("*.loaded"))
    assert result.passed and result.factory_calls_attempted == 2
    assert (root / "target.loaded").exists() and (root / "callback.loaded").exists()


@pytest.mark.parametrize("problem", ["missing", "linked-target", "linked-runner", "linked-parent"])
def test_invalid_local_source_never_falls_back_or_executes(tmp_path, monkeypatch, problem):
    root, installed = tmp_path / "project", tmp_path / "installed"
    target, callback = _project(root, dotted=problem == "linked-parent")
    installed.mkdir()
    (installed / target.name).write_text(_mark(installed / "target.loaded"))
    monkeypatch.syspath_prepend(str(installed))
    source = {"linked-runner": callback, "linked-parent": target.parent}.get(problem, target)
    moved = source.rename(tmp_path / "retained")
    if problem != "missing":
        try:
            source.symlink_to(moved, target_is_directory=moved.is_dir())
        except OSError:
            pytest.skip("symlink creation unavailable")

    report = run_doctor(root)
    assert not report.passed and report.factory_calls_attempted == 0
    assert not list(root.glob("*.loaded")) and not list(installed.glob("*.loaded"))


@pytest.mark.parametrize("cached", ["target", "callback", "parent"])
def test_timestamp_matching_bytecode_does_not_override_current_source(tmp_path, cached):
    target, callback = _project(tmp_path, dotted=True)
    parent = target.parent / "__init__.py"
    parent.write_text("")
    source = {"target": target, "callback": callback, "parent": parent}[cached]
    original = source.read_text()
    source.write_text(original + _mark(tmp_path / "stale"))
    stamp = source.stat()
    py_compile.compile(str(source), doraise=True, invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
    source.write_text(original + _mark(tmp_path / "fresh"))
    assert source.stat().st_size == stamp.st_size
    os.utime(source, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))

    assert run_doctor(tmp_path).passed
    assert (tmp_path / "fresh").exists() and not (tmp_path / "stale").exists()


@pytest.mark.parametrize("package", [False, True], ids=["module", "package"])
def test_declared_runner_first_imported_by_factory_without_exposing_root(tmp_path, package):
    target, callback = _project(tmp_path)
    if package:
        directory = callback.with_suffix("")
        directory.mkdir()
        callback.rename(directory / "__init__.py")
    target.write_text(
        "import sys\n"
        "from dspy_security_bench.integrations import CallbackAdapter\n"
        f"if {str(tmp_path.resolve())!r} in sys.path: raise RuntimeError('root exposed')\n"
        "def build_agent():\n"
        f"    from {callback.stem} import run\n"
        "    return CallbackAdapter(runner=run, name='fixture')\n"
    )

    result = run_doctor(tmp_path)
    assert result.passed and result.factory_calls_attempted == 2
    assert (tmp_path / "callback.loaded").exists() and not (tmp_path / "called").exists()


def test_preloaded_project_name_never_reused_or_evicted(tmp_path, monkeypatch):
    _, callback = _project(tmp_path)
    other = ModuleType(callback.stem)
    other.run = lambda *args: None
    monkeypatch.setitem(sys.modules, callback.stem, other)

    report = run_doctor(tmp_path)
    assert not report.passed and report.factory_calls_attempted == 0
    assert sys.modules[callback.stem] is other
    assert not list(tmp_path.glob("*.loaded"))


def test_manifest_only_never_executes_package_adapter_or_callback(tmp_path):
    target, _ = _project(tmp_path, dotted=True)
    (target.parent / "__init__.py").write_text(_mark(tmp_path / "parent.loaded"))
    report = run_doctor(tmp_path, manifest_only=True)
    assert report.passed and not report.target_import_attempted
    assert report.factory_calls_attempted == 0 and not list(tmp_path.glob("*.loaded"))
