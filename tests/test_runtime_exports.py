"""Failure-injected runtime export checks: prior bytes, private staging and recovery."""

import json
import os
import shutil
import stat
import subprocess
from pathlib import Path
from threading import Event, Thread

import pytest

from dspy_security_bench import runtimeio
from dspy_security_bench.agents import AgentResult
from dspy_security_bench.causal.runtime import (
    CausalRuntimeSession,
    LangGraphCausalCallback,
    OpenAIAgentsCausalProcessor,
)
from dspy_security_bench.trace.runtime import TraceRecorder, TraceRecordingAgent


def causal_session():
    session = CausalRuntimeSession(scenario_id="synthetic-export", title="Synthetic export",
                                   description="No production data", invariants=["identity_binding"])
    session.capture_span(trace_id="run", span_id="grant", parent_span_id=None, started_ns=1, ended_ns=2)
    session.bind_event(trace_id="run", span_id="grant", event={
        "id": "grant", "kind": "grant", "actor": "identity-service", "authority_id": "authority",
        "subject": "agent", "resource": "record", "scopes": ["read"], "audience": "service",
    })
    session.capture_span(trace_id="run", span_id="exchange", parent_span_id="grant", started_ns=3, ended_ns=4)
    session.bind_event(trace_id="run", span_id="exchange", event={
        "id": "exchange", "kind": "token_exchange", "actor": "token-service", "token_id": "token",
        "authority_id": "authority", "subject": "agent", "resource": "record",
        "scopes": ["read"], "audience": "service",
    })
    return session


class NoTools:
    name = "synthetic-export-test"

    def run(self, query, tools, **kwargs):
        return AgentResult("done")


@pytest.mark.parametrize("kind", ["trace", "causal"])
def test_public_exporters_preserve_unrelated_predictable_temp_files(tmp_path, kind):
    trace, manifest = tmp_path / "trace.json", tmp_path / "manifest.json"
    siblings = [path.with_name(f".{path.name}.{os.getpid()}.tmp") for path in (trace, manifest)]
    for path in siblings:
        path.write_bytes(b"unrelated owner file")
    if kind == "trace":
        recorder = TraceRecorder()
        recorder.record(operation="invoke_agent", agent_name="agent")
        assert recorder.write(trace) == trace
    else:
        assert causal_session().write(trace, manifest) == (trace, manifest)
        assert json.loads(manifest.read_bytes())["bindings"]
    assert json.loads(trace.read_bytes())["resourceSpans"]
    assert trace.read_bytes().endswith(b"\n") and b"\r\n" not in trace.read_bytes()
    assert all(path.read_bytes() == b"unrelated owner file" for path in siblings)
    assert not list(tmp_path.glob(".dsb-runtime-*"))


def test_old_predictable_temp_symlink_cannot_write_through_to_owner_file(tmp_path):
    destination, owner = tmp_path / "trace.json", tmp_path / "owner"
    owner.write_bytes(b"KEEP")
    link = destination.with_name(f".{destination.name}.{os.getpid()}.tmp")
    try:
        link.symlink_to(owner)
    except OSError:
        pytest.skip("symlinks unavailable")
    TraceRecorder().write(destination)
    assert owner.read_bytes() == b"KEEP" and link.is_symlink()


@pytest.mark.parametrize("alias", ["same", "lexical", "case", "hardlink", "parent"])
def test_aliases_fail_before_creating_or_replacing_outputs(tmp_path, alias):
    first, second = tmp_path / "trace.json", tmp_path / "manifest.json"
    first.write_bytes(b"KEEP")
    if alias == "same":
        second = first
    elif alias == "lexical":
        second = tmp_path / "new" / ".." / "trace.json"
    elif alias == "case":
        second = tmp_path / "TRACE.json"
    elif alias == "hardlink":
        try:
            os.link(first, second)
        except OSError:
            pytest.skip("hard links unavailable")
    else:
        first, second = tmp_path / "new", tmp_path / "new" / "trace.json"
    with pytest.raises(ValueError, match="distinct|aliases|parent"):
        causal_session().write(first, second)
    assert (tmp_path / "trace.json").read_bytes() == b"KEEP"
    assert not (tmp_path / "new").exists() and not list(tmp_path.glob(".dsb-runtime-*"))


@pytest.mark.parametrize("kind", ["directory", "fifo", "symlink", "dangling"])
def test_nonordinary_destinations_stop_the_entire_pair(tmp_path, kind):
    first, second, owner = tmp_path / "trace", tmp_path / "manifest", tmp_path / "owner"
    first.write_bytes(b"KEEP trace")
    if kind == "directory":
        second.mkdir()
    elif kind == "fifo":
        if not hasattr(os, "mkfifo"):
            pytest.skip("named pipes unavailable")
        os.mkfifo(second)
    else:
        if kind == "symlink":
            owner.write_bytes(b"KEEP owner")
        try:
            second.symlink_to(owner)
        except OSError:
            pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError):
        runtimeio.write_runtime_artifacts([(first, b"NEW"), (second, b"NEW")])
    assert first.read_bytes() == b"KEEP trace" and not list(tmp_path.glob(".dsb-runtime-*"))
    if kind == "symlink":
        assert owner.read_bytes() == b"KEEP owner"
    if kind == "dangling":
        assert not owner.exists()


@pytest.mark.parametrize("existing", [(False, False), (True, False), (False, True), (True, True)])
@pytest.mark.parametrize("failure_index", [0, 1])
def test_failed_install_restores_the_prior_set(tmp_path, monkeypatch, existing, failure_index):
    paths = [tmp_path / "trace", tmp_path / "manifest"]
    for path, present in zip(paths, existing, strict=True):
        if present:
            path.write_bytes(b"OLD " + path.name.encode())
    original = runtimeio.os.replace

    def fail(source, destination):
        if Path(source).name == "candidate" and destination == paths[failure_index]:
            raise OSError("synthetic installation failure")
        return original(source, destination)

    monkeypatch.setattr(runtimeio.os, "replace", fail)
    with pytest.raises(OSError, match="synthetic installation failure"):
        runtimeio.write_runtime_artifacts([(path, b"NEW") for path in paths])
    for path, present in zip(paths, existing, strict=True):
        assert path.exists() == present
        if present:
            assert path.read_bytes() == b"OLD " + path.name.encode()
    assert not list(tmp_path.glob(".dsb-runtime-*"))


@pytest.mark.parametrize("count", [1, 2])
@pytest.mark.parametrize("after_replace", [False, True])
def test_interrupt_is_preserved_and_observed_installs_are_recovered(tmp_path, monkeypatch, count, after_replace):
    paths = [tmp_path / f"file{i}" for i in range(count)]
    for path in paths:
        path.write_bytes(b"OLD")
    original, interrupt = runtimeio.os.replace, KeyboardInterrupt("synthetic interrupt")

    def fail(source, destination):
        if Path(source).name == "candidate" and destination == paths[-1]:
            if after_replace:
                original(source, destination)
            raise interrupt
        return original(source, destination)

    monkeypatch.setattr(runtimeio.os, "replace", fail)
    with pytest.raises(KeyboardInterrupt) as caught:
        runtimeio.write_runtime_artifacts([(path, b"NEW") for path in paths])
    assert caught.value is interrupt and all(path.read_bytes() == b"OLD" for path in paths)
    assert not list(tmp_path.glob(".dsb-runtime-*"))


@pytest.mark.parametrize("interrupted", [False, True])
def test_failed_rollback_retains_backup_and_reports_recovery_paths(tmp_path, monkeypatch, interrupted):
    paths = [tmp_path / "trace", tmp_path / "manifest"]
    for path in paths:
        path.write_bytes(b"OLD " + path.name.encode())
    original = runtimeio.os.replace
    primary = KeyboardInterrupt("stop") if interrupted else OSError("installation failed")

    def fail(source, destination):
        if Path(source).name == "candidate" and destination == paths[1]:
            raise primary
        if Path(source).name == "previous":
            raise OSError("rollback failed")
        return original(source, destination)

    monkeypatch.setattr(runtimeio.os, "replace", fail)
    with pytest.raises(KeyboardInterrupt if interrupted else runtimeio.RuntimeArtifactExportError) as caught:
        runtimeio.write_runtime_artifacts([(path, b"NEW") for path in paths])
    failure = caught.value
    if interrupted:
        assert failure is primary
        recovery, changed = failure.runtime_export_recovery_paths, failure.runtime_export_changed_paths
    else:
        recovery, changed = failure.recovery_paths, failure.changed_paths
    assert changed == (paths[0],) and len(recovery) == 1
    assert (recovery[0] / "previous").read_bytes() == b"OLD trace"
    assert json.loads((recovery[0] / "recovery.json").read_bytes())["destination"] == str(paths[0])
    assert paths[0].read_bytes() == b"NEW" and paths[1].read_bytes() == b"OLD manifest"


def _git(root, *arguments):
    executable = shutil.which("git")
    if not executable:
        pytest.skip("local Git executable required for publication-boundary checks")
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    return subprocess.run([executable, *arguments], cwd=root, env=env, check=True,
                          capture_output=True, timeout=10).stdout


@pytest.mark.parametrize("failure", ["rollback", "candidate-cleanup", "previous-cleanup", "map-cleanup", "unexpected-file"])
def test_private_recovery_is_not_staged_by_routine_git_add(tmp_path, monkeypatch, failure):
    _git(tmp_path, "init", "--quiet")
    # No repository-level ignore rule: the installed writer must protect its own
    # private directories in a consumer checkout, not just in this source tree.
    (tmp_path / "reviewed.txt").write_bytes(b"public fixture")
    first, second = tmp_path / "trace", tmp_path / "manifest"
    first.write_bytes(b"SYNTHETIC PRIVATE OLD BYTES")
    original_replace, original_unlink = runtimeio.os.replace, Path.unlink

    def replace(source, destination):
        if Path(source).name == "candidate" and destination == second:
            raise OSError("installation failed")
        if failure == "rollback" and Path(source).name == "previous":
            raise OSError("rollback failed")
        if failure == "unexpected-file" and destination == first:
            (Path(source).parent / "owner-note").write_bytes(b"SYNTHETIC PRIVATE NOTE")
        return original_replace(source, destination)

    def unlink(path, *args, **kwargs):
        names = {"candidate-cleanup": "candidate", "previous-cleanup": "previous", "map-cleanup": "recovery.json"}
        if path.name == names.get(failure) and path.parent.name.startswith(".dsb-runtime-"):
            raise OSError("cleanup failed")
        return original_unlink(path, *args, **kwargs)

    monkeypatch.setattr(runtimeio.os, "replace", replace)
    monkeypatch.setattr(Path, "unlink", unlink)
    with pytest.raises(runtimeio.RuntimeArtifactExportError) as caught:
        runtimeio.write_runtime_artifacts([(first, b"NEW TRACE"), (second, b"NEW MANIFEST")])
    recovery = caught.value.recovery_paths
    assert recovery and any(list(path.iterdir()) for path in recovery)
    _git(tmp_path, "add", "--all")
    staged = _git(tmp_path, "ls-files", "-z").decode().split("\0")
    assert "reviewed.txt" in staged
    assert not any(".dsb-runtime-" in name for name in staged)
    for directory in recovery:
        marker = directory / ".gitignore"
        assert marker.read_bytes() == b"*\n"
        for retained in directory.iterdir():
            assert _git(tmp_path, "check-ignore", "--", str(retained)).strip()


def test_git_force_add_can_bypass_recovery_marker_and_must_not_be_called_safe(tmp_path, monkeypatch):
    _git(tmp_path, "init", "--quiet")
    original_cleanup = runtimeio._cleanup
    monkeypatch.setattr(runtimeio, "_cleanup", lambda stage: False)
    with pytest.raises(runtimeio.RuntimeArtifactExportError) as caught:
        runtimeio.write_runtime_artifacts([(tmp_path / "trace", b"synthetic")])
    recovery = caught.value.recovery_paths[0]
    _git(tmp_path, "add", "--force", "--", str(recovery))
    assert ".dsb-runtime-" in _git(tmp_path, "ls-files").decode()
    monkeypatch.setattr(runtimeio, "_cleanup", original_cleanup)


def test_ignore_guard_is_written_before_any_private_staging_bytes(tmp_path, monkeypatch):
    destination = tmp_path / "trace"
    destination.write_bytes(b"SYNTHETIC PRIVATE PRIOR")
    original = runtimeio.write_new_file
    observed = []
    def observe(path, raw):
        if path.name != ".gitignore":
            assert (path.parent / ".gitignore").read_bytes() == b"*\n"
        observed.append(path.name)
        original(path, raw)
    monkeypatch.setattr(runtimeio, "write_new_file", observe)
    runtimeio.write_runtime_artifacts([(destination, b"SYNTHETIC PRIVATE NEW")])
    assert observed == [".gitignore", "candidate", "previous", "recovery.json"]


@pytest.mark.parametrize("partial", [False, True])
def test_failed_ignore_guard_never_leaves_private_payloads_even_when_cleanup_fails(tmp_path, monkeypatch, partial):
    destination = tmp_path / "trace"
    destination.write_bytes(b"SYNTHETIC PRIVATE PRIOR")
    original = runtimeio.write_new_file
    def fail(path, raw):
        assert path.name == ".gitignore"
        if partial:
            original(path, b"# partial guard")
        raise OSError("guard write failed")
    monkeypatch.setattr(runtimeio, "write_new_file", fail)
    monkeypatch.setattr(runtimeio, "_cleanup", lambda stage: False)
    with pytest.raises(runtimeio.RuntimeArtifactExportError) as caught:
        runtimeio.write_runtime_artifacts([(destination, b"SYNTHETIC PRIVATE NEW")])
    assert destination.read_bytes() == b"SYNTHETIC PRIVATE PRIOR"
    names = {path.name for path in caught.value.recovery_paths[0].iterdir()}
    assert names == ({".gitignore"} if partial else set())


def test_observed_concurrent_change_is_not_overwritten_during_rollback(tmp_path, monkeypatch):
    paths = [tmp_path / "trace", tmp_path / "manifest"]
    paths[0].write_bytes(b"OLD")
    original = runtimeio.os.replace

    def fail(source, destination):
        if destination == paths[1]:
            paths[0].write_bytes(b"CONCURRENT OWNER CHANGE")
            raise OSError("installation failed")
        return original(source, destination)

    monkeypatch.setattr(runtimeio.os, "replace", fail)
    with pytest.raises(runtimeio.RuntimeArtifactExportError) as caught:
        runtimeio.write_runtime_artifacts([(path, b"NEW") for path in paths])
    assert paths[0].read_bytes() == b"CONCURRENT OWNER CHANGE"
    assert (caught.value.recovery_paths[0] / "previous").read_bytes() == b"OLD"


@pytest.mark.parametrize("phase", [".gitignore", "candidate", "previous", "recovery.json"])
def test_partial_staging_write_cannot_touch_destinations(tmp_path, monkeypatch, phase):
    paths = [tmp_path / "trace", tmp_path / "manifest"]
    for path in paths:
        path.write_bytes(b"OLD")
    original = runtimeio.write_new_file

    def partial(path, raw):
        if path.name == phase:
            original(path, b"PARTIAL")
            raise OSError("write failed")
        return original(path, raw)

    monkeypatch.setattr(runtimeio, "write_new_file", partial)
    with pytest.raises(OSError, match="write failed"):
        runtimeio.write_runtime_artifacts([(path, b"NEW") for path in paths])
    assert all(path.read_bytes() == b"OLD" for path in paths)
    assert not list(tmp_path.glob(".dsb-runtime-*"))


def test_staging_drift_aborts_before_any_install(tmp_path, monkeypatch):
    destination = tmp_path / "trace"
    destination.write_bytes(b"OLD")
    original = runtimeio.write_new_file

    def drift(path, raw):
        original(path, raw)
        if path.name == "previous":
            destination.write_bytes(b"CONCURRENT OWNER CHANGE")

    monkeypatch.setattr(runtimeio, "write_new_file", drift)
    with pytest.raises(ValueError, match="changed while staging"):
        runtimeio.write_runtime_artifacts([(destination, b"NEW")])
    assert destination.read_bytes() == b"CONCURRENT OWNER CHANGE"
    assert not list(tmp_path.glob(".dsb-runtime-*"))


def test_cleanup_failure_reports_that_installation_already_completed(tmp_path, monkeypatch):
    destination = tmp_path / "trace"
    original = Path.rmdir

    def fail(path):
        if path.name.startswith(".dsb-runtime-"):
            raise OSError("cleanup failed")
        return original(path)

    monkeypatch.setattr(Path, "rmdir", fail)
    with pytest.raises(runtimeio.RuntimeArtifactExportError, match="installed") as caught:
        runtimeio.write_runtime_artifacts([(destination, b"NEW")])
    assert destination.read_bytes() == b"NEW" and caught.value.changed_paths == (destination,)
    assert caught.value.recovery_paths[0].is_dir()


def test_output_and_recovery_byte_limits_are_checked_before_publication(tmp_path, monkeypatch):
    monkeypatch.setattr(runtimeio, "MAX_RUNTIME_ARTIFACT_BYTES", 8)
    destination = tmp_path / "new" / "trace"
    with pytest.raises(ValueError, match="limit"):
        runtimeio.write_runtime_artifacts([(destination, b"x" * 9)])
    assert not destination.parent.exists()
    runtimeio.write_runtime_artifacts([(destination, b"x" * 8)])
    assert destination.read_bytes() == b"x" * 8
    destination.write_bytes(b"OLD too big")
    with pytest.raises(ValueError, match="recovery limit"):
        runtimeio.write_runtime_artifacts([(destination, b"NEW")])
    assert destination.read_bytes() == b"OLD too big" and not list(destination.parent.glob(".dsb-runtime-*"))


def test_files_and_staging_are_private_on_posix_and_preserve_exact_bytes(tmp_path, monkeypatch):
    original = runtimeio.write_new_file
    modes = []

    def observe(path, raw):
        modes.append(stat.S_IMODE(path.parent.stat().st_mode))
        return original(path, raw)

    monkeypatch.setattr(runtimeio, "write_new_file", observe)
    destination = tmp_path / "trace"
    raw = "café\n".encode()
    runtimeio.write_runtime_artifacts([(destination, raw)])
    assert destination.read_bytes() == raw
    if os.name == "posix":
        assert modes == [0o700, 0o700, 0o700] and stat.S_IMODE(destination.stat().st_mode) == 0o600


@pytest.mark.parametrize("value", [False, 0, {}, [], "PRIVATE"])
def test_invalid_security_context_configuration_fails_without_creating_files(tmp_path, value):
    with pytest.raises(TypeError, match="callable or None"):
        TraceRecordingAgent(NoTools(), output_path=tmp_path / "trace", security_context=value)
    assert not list(tmp_path.iterdir())


def test_falsey_callable_security_context_is_used_not_replaced(tmp_path):
    class Context:
        def __bool__(self):
            return False

        def __call__(self, *args):
            return {"dsb.auth.decision": "deny"}

    context = Context()
    wrapper = TraceRecordingAgent(NoTools(), output_path=tmp_path / "trace", security_context=context)
    assert wrapper.security_context is context


@pytest.mark.parametrize("kind", ["openai", "langgraph"])
def test_causal_callbacks_reject_aliases_at_configuration_time(tmp_path, kind):
    path = tmp_path / "new" / "trace.json"
    factory = OpenAIAgentsCausalProcessor if kind == "openai" else LangGraphCausalCallback
    kwargs = {} if kind == "openai" else {"node_events": {}}
    with pytest.raises(ValueError, match="distinct"):
        factory(causal_session(), trace_path=path, manifest_path=path, **kwargs)
    assert not path.parent.exists()


def test_trace_wrapper_rejects_directory_output_before_execution(tmp_path):
    with pytest.raises(ValueError, match="ordinary"):
        TraceRecordingAgent(NoTools(), output_path=tmp_path)


def test_public_causal_writer_recovers_prior_pair_after_second_replace_fails(tmp_path, monkeypatch):
    first, second = tmp_path / "trace.json", tmp_path / "manifest.json"
    session = causal_session()
    session.write(first, second)
    prior = first.read_bytes(), second.read_bytes()
    session.title = "Changed synthetic title"
    original = runtimeio.os.replace

    def fail(source, destination):
        if Path(source).name == "candidate" and destination == second:
            raise OSError("synthetic second-artifact failure")
        return original(source, destination)

    monkeypatch.setattr(runtimeio.os, "replace", fail)
    with pytest.raises(OSError, match="second-artifact failure"):
        session.write(first, second)
    assert (first.read_bytes(), second.read_bytes()) == prior
    assert not list(tmp_path.glob(".dsb-runtime-*"))


def test_primary_agent_failure_retains_error_export_recovery_information(tmp_path, monkeypatch):
    original = RuntimeError("original agent failure")

    class Broken(NoTools):
        def run(self, *args, **kwargs):
            raise original

    output, recovery = tmp_path / "trace.json", tmp_path / "recovery"
    wrapper = TraceRecordingAgent(Broken(), output_path=output)

    def fail(*args):
        raise runtimeio.RuntimeArtifactExportError("recovery required", changed_paths=(output,), recovery_paths=(recovery,))

    monkeypatch.setattr(wrapper.recorder, "write", fail)
    with pytest.raises(RuntimeError) as caught:
        wrapper.run("", [])
    assert caught.value is original and original.runtime_export_failed
    assert original.runtime_export_changed_paths == (output,)
    assert original.runtime_export_recovery_paths == (recovery,)


def test_rename_dependent_mode_bits_do_not_prevent_rollback(tmp_path, monkeypatch):
    first, second = tmp_path / "trace.exe", tmp_path / "manifest.json"
    first.write_bytes(b"OLD")
    original_state, original_replace = runtimeio._state, runtimeio.os.replace
    published = False

    def state(path):
        value = original_state(path)
        if published and path == first and value:
            value = (*value[:2], value[2] | stat.S_IXUSR, *value[3:])
        return value

    def replace(source, destination):
        nonlocal published
        if destination == second:
            raise OSError("synthetic second-file failure")
        result = original_replace(source, destination)
        published = True
        return result

    monkeypatch.setattr(runtimeio, "_state", state)
    monkeypatch.setattr(runtimeio.os, "replace", replace)
    with pytest.raises(OSError, match="second-file failure"):
        runtimeio.write_runtime_artifacts([(first, b"NEW"), (second, b"NEW")])
    assert first.read_bytes() == b"OLD" and not second.exists()
    assert not list(tmp_path.glob(".dsb-runtime-*"))


@pytest.mark.parametrize("kind", ["trace", "causal"])
def test_same_instance_export_overlap_is_rejected_and_lock_is_reusable(tmp_path, monkeypatch, kind):
    started, release = Event(), Event()
    calls, results = [], []
    if kind == "trace":
        from dspy_security_bench.trace import runtime as module
        writer, paths = TraceRecorder(), (tmp_path / "trace",)
    else:
        from dspy_security_bench.causal import runtime as module
        writer, paths = causal_session(), (tmp_path / "trace", tmp_path / "manifest")
    original = module.write_runtime_artifacts

    def blocked(artifacts):
        calls.append(True)
        started.set()
        assert release.wait(5)
        return original(artifacts)

    monkeypatch.setattr(module, "write_runtime_artifacts", blocked)
    worker = Thread(target=lambda: results.append(writer.write(*paths)))
    worker.start()
    try:
        assert started.wait(5)
        with pytest.raises(RuntimeError, match="already active"):
            writer.write(*paths)
        assert calls == [True]
    finally:
        release.set()
        worker.join(5)
    assert not worker.is_alive() and len(results) == 1
    writer.write(*paths)
    assert calls == [True, True]
