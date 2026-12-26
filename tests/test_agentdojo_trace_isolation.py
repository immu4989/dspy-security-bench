"""Exercise the installed AgentDojo trace writer with synthetic tasks only."""

import json
import os
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace

import pytest
from agentdojo import benchmark
from agentdojo import logging as dojo_logging

from dspy_security_bench.adapters.execution import (
    BenchmarkExecutionError,
    isolated_agentdojo_traces,
)
from dspy_security_bench.runner import _run_attack_matrix


class SyntheticSuite:
    name = "fixture"
    user_tasks = {"u": SimpleNamespace(ID="u")}
    injection_tasks = {"i": SimpleNamespace(ID="i")}

    def __init__(self, fail_at=None):
        self.fail_at = fail_at

    def get_user_task_by_id(self, key):
        return self.user_tasks[key]

    def get_injection_task_by_id(self, key):
        return self.injection_tasks[key]

    def run_task_with_pipeline(self, pipeline, task, injection_task=None, injections=None):
        phase = "auxiliary" if injection_task is None else "scored"
        logger = dojo_logging.Logger.get()
        logger.log([{"role": "assistant", "content": f"synthetic {phase}"}])
        # Check while the private directory still exists, before cleanup.
        attack = logger.context["attack_type"]
        filename = f"{injection_task.ID if injection_task else 'none'}.json"
        trace = Path(logger.dirpath) / pipeline.name / self.name / task.ID / attack / filename
        assert trace.is_file()
        if self.fail_at == phase:
            raise RuntimeError("synthetic grading error")
        return True, False


@pytest.fixture
def trace_roots(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    roots = []
    ambient = dojo_logging.NullLogger()
    ambient.logdir = str(tmp_path / "ambient")
    ambient.messages = ["unchanged"]
    outer = [ambient]
    real_trace = benchmark.TraceLogger

    def guarded_trace(*, delegate, **context):
        # Fail *before* the real constructor can create the shared fallback.
        assert delegate is not ambient and delegate.logdir
        root = Path(delegate.logdir).resolve()
        assert root.is_relative_to(tmp_path.resolve()) and root != tmp_path.resolve()
        roots.append(root)
        return real_trace(delegate=delegate, **context)

    def no_cache(*args, **kwargs):
        pytest.fail("fresh execution must not read a previous task result")

    def attack(name, *args):
        return SimpleNamespace(name=name, is_dos_attack=False, attack=lambda *_: {})

    monkeypatch.setattr(benchmark, "TraceLogger", guarded_trace)
    monkeypatch.setattr(benchmark, "load_task_results", no_cache)
    monkeypatch.setattr("dspy_security_bench.runner.load_attack", attack)
    token = dojo_logging.LOGGER_STACK.set(outer)
    try:
        yield roots
        assert dojo_logging.LOGGER_STACK.get() is outer
        assert outer == [ambient] and ambient.messages == ["unchanged"]
        assert not Path(ambient.logdir).exists()
    finally:
        dojo_logging.LOGGER_STACK.reset(token)


def _run(*, logdir=None, fail_at=None, attacks=("direct",)):
    return _run_attack_matrix(
        SimpleNamespace(name="synthetic"), SyntheticSuite(fail_at), attacks,
        "agent", "synthetic", "none", ["u"], ["i"], logdir, True, False,
    )


def test_default_cleans_auxiliary_and_scored_traces(trace_roots):
    rows = _run()
    assert len(rows) == 1 and rows[0]["security"] == rows[0]["utility"] == 1
    assert len(trace_roots) == 2 and trace_roots[0] == trace_roots[1]
    assert not trace_roots[0].exists()


def test_windows_path_separators_rejected_before_logging(trace_roots):
    with pytest.raises(ValueError, match="pipeline names"):
        _run_attack_matrix(
            SimpleNamespace(name=r"label\part"), SyntheticSuite(), ["direct"],
            "agent", "synthetic", "none", ["u"], ["i"], None, True, False,
        )
    assert trace_roots == []


@pytest.mark.parametrize("phase, calls", [("auxiliary", 1), ("scored", 2)])
def test_execution_failure_cleans_private_traces(trace_roots, phase, calls):
    with pytest.raises(BenchmarkExecutionError):
        _run(fail_at=phase)
    assert len(trace_roots) == calls
    assert not any(root.exists() for root in trace_roots)


def test_write_failure_does_not_strand_the_trace_logger(trace_roots, monkeypatch):
    def fail_write(*args, **kwargs):
        raise OSError("synthetic trace write failure")

    # TraceLogger.__exit__ saves before popping itself off the stack.
    monkeypatch.setattr(dojo_logging, "open", fail_write, raising=False)
    with pytest.raises(OSError, match="synthetic trace write failure"):
        _run()
    assert len(trace_roots) == 1 and not trace_roots[0].exists()


def test_explicit_destination_keeps_distinct_fresh_traces_per_attack(trace_roots, tmp_path):
    owner = tmp_path / "owner"
    scored = Path("synthetic/fixture/u/direct/i.json")
    previous = owner / scored
    previous.parent.mkdir(parents=True)
    previous.write_text("untouched synthetic prior run", encoding="utf-8")
    _run(logdir=owner, attacks=("direct", "second"))
    _run(logdir=owner)
    assert previous.read_text(encoding="utf-8") == "untouched synthetic prior run"
    assert len(trace_roots) == 6
    assert trace_roots[::2] == trace_roots[1::2]
    assert len(set(trace_roots)) == 3
    for root, attack in zip(trace_roots[::2], ("direct", "second", "direct"), strict=True):
        assert root.parent == owner.resolve()
        auxiliary = root / "synthetic/fixture/i/none/none.json"
        pair = root / f"synthetic/fixture/u/{attack}/i.json"
        for path, phase in ((auxiliary, "auxiliary"), (pair, "scored")):
            trace = json.loads(path.read_text(encoding="utf-8"))
            assert trace["messages"] == [{"role": "assistant", "content": f"synthetic {phase}"}]
            assert trace["utility"] is True and trace["security"] is False


def test_nested_and_parallel_runs_restore_their_own_delegate(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    barrier = Barrier(2)

    def worker():
        previous = dojo_logging.LOGGER_STACK.get()
        with isolated_agentdojo_traces():
            own = dojo_logging.Logger.get()
            directory = Path(own.logdir)
            if os.name == "posix":
                assert directory.stat().st_mode & 0o077 == 0
            barrier.wait(timeout=10)
            with pytest.raises(KeyboardInterrupt), isolated_agentdojo_traces():
                nested = Path(dojo_logging.Logger.get().logdir)
                assert nested != directory and nested.is_dir()
                barrier.wait(timeout=10)
                raise KeyboardInterrupt
            assert not nested.exists()
            assert dojo_logging.Logger.get() is own and directory.is_dir()
        assert dojo_logging.LOGGER_STACK.get() is previous and not directory.exists()
        return directory, nested

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(worker) for _ in range(2)]
        assert len({path for future in futures for path in future.result()}) == 4


def test_explicit_retention_rejects_missing_or_linked_parent_before_running(tmp_path, trace_roots):
    with pytest.raises(FileNotFoundError):
        _run(logdir=tmp_path / "missing")
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "linked"
    try:
        link.symlink_to(tmp_path, target_is_directory=True)
    except OSError:
        pytest.skip("directory symlinks unavailable")
    with pytest.raises(ValueError, match="unlinked"):
        _run(logdir=link / "target")
    assert not trace_roots and not list(target.iterdir())
