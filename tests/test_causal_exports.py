"""Causal CLI must preserve input evidence and requested output sets on failure."""

import json
import os
from pathlib import Path

import pytest

from dspy_security_bench import runtimeio
from dspy_security_bench.causal import cli
from dspy_security_bench.causal.proof import analyze_causality, build_demo_inputs


@pytest.fixture
def inputs(tmp_path):
    trace, manifest = tmp_path / "trace.json", tmp_path / "manifest.json"
    for path, payload in zip((trace, manifest), build_demo_inputs(), strict=True):
        path.write_text(json.dumps(payload), encoding="utf-8")
    return trace, manifest


def destinations(tmp_path):
    return [tmp_path / name for name in ("report.json", "scenario.json", "schedule.json")]


def run(inputs, outputs, *flags):
    args = ["run", *map(str, inputs)]
    for option, path in zip(("--report-out", "--scenario-out", "--schedule-report-out"), outputs, strict=False):
        args.extend((option, str(path)))
    return cli.main([*args, *flags])


@pytest.mark.parametrize("slot", [0, 1, 2])
@pytest.mark.parametrize("source", [0, 1])
@pytest.mark.parametrize("alias", ["same", "lexical", "case", "hardlink", "symlink"])
def test_input_aliases_are_rejected_before_reading_or_writing(tmp_path, inputs, monkeypatch, slot, source, alias):
    outputs = destinations(tmp_path)
    original = [path.read_bytes() for path in inputs]
    target = inputs[source]
    if alias == "same":
        outputs[slot] = target
    elif alias == "lexical":
        outputs[slot] = tmp_path / "not-created" / ".." / target.name
    elif alias == "case":
        outputs[slot] = target.with_name(target.name.upper())
    else:
        try:
            if alias == "hardlink":
                os.link(target, outputs[slot])
            else:
                outputs[slot].symlink_to(target)
        except OSError:
            pytest.skip("filesystem links unavailable")
    monkeypatch.setattr(cli, "read_trace_file", lambda *a: pytest.fail("alias reached evidence reading"))
    assert run(inputs, outputs) == 2
    assert [path.read_bytes() for path in inputs] == original
    assert not (tmp_path / "not-created").exists()
    assert not list(tmp_path.glob(".dsb-runtime-*"))


@pytest.mark.parametrize("pair", [(0, 1), (0, 2), (1, 2)])
def test_three_artifact_hardlink_aliases_are_checked_pairwise(tmp_path, inputs, pair):
    outputs = destinations(tmp_path)
    outputs[pair[0]].write_bytes(b"KEEP")
    try:
        os.link(outputs[pair[0]], outputs[pair[1]])
    except OSError:
        pytest.skip("hard links unavailable")
    assert run(inputs, outputs) == 2
    assert outputs[pair[0]].read_bytes() == b"KEEP"
    assert outputs[pair[1]].read_bytes() == b"KEEP"


@pytest.mark.parametrize("existing", [False, True])
@pytest.mark.parametrize("failure_index", [0, 1, 2])
@pytest.mark.parametrize("interrupt", [False, True])
def test_failed_three_artifact_publication_restores_prior_bytes(tmp_path, inputs, monkeypatch, existing, failure_index, interrupt):
    outputs = destinations(tmp_path)
    prior = [b"OLD " + path.name.encode() for path in outputs]
    if existing:
        for path, raw in zip(outputs, prior, strict=True):
            path.write_bytes(raw)
    original = runtimeio.os.replace
    failure = KeyboardInterrupt("synthetic") if interrupt else OSError("synthetic install failure")
    def replace(source, destination):
        if Path(source).name == "candidate" and destination == outputs[failure_index]:
            # Model interruption immediately after a successful rename as well.
            if interrupt:
                original(source, destination)
            raise failure
        return original(source, destination)
    monkeypatch.setattr(runtimeio.os, "replace", replace)
    if interrupt:
        with pytest.raises(KeyboardInterrupt) as caught:
            run(inputs, outputs)
        assert caught.value is failure
    else:
        assert run(inputs, outputs) == 2
    for path, raw in zip(outputs, prior, strict=True):
        assert path.exists() is existing
        if existing:
            assert path.read_bytes() == raw
    assert not list(tmp_path.glob(".dsb-runtime-*"))


@pytest.mark.parametrize("phase", ["analysis", "serialization"])
def test_all_analysis_and_serialization_finish_before_first_replacement(tmp_path, inputs, monkeypatch, phase):
    outputs = destinations(tmp_path)
    for path in outputs:
        path.write_bytes(b"KEEP")
    def fail(*args):
        if phase == "analysis":
            raise ValueError("synthetic schedule failure")
        return {"bad": float("nan")}
    monkeypatch.setattr(cli, "analyze_scenario", fail)
    assert run(inputs, outputs) == 2
    assert all(path.read_bytes() == b"KEEP" for path in outputs)


def cyclic_inputs(inputs):
    trace = json.loads(inputs[0].read_bytes())
    records = trace["resourceSpans"][0]["scopeSpans"][0]["spans"]
    records[0]["parentSpanId"] = records[-1]["spanId"]
    assert analyze_causality(trace, json.loads(inputs[1].read_bytes()))["schedule_scenario"] is None
    inputs[0].write_text(json.dumps(trace), encoding="utf-8")


def test_missing_schedule_cannot_leave_a_new_report_beside_stale_requested_outputs(tmp_path, inputs):
    cyclic_inputs(inputs)
    outputs = destinations(tmp_path)
    for path in outputs:
        path.write_bytes(b"KEEP")
    assert run(inputs, outputs) == 2
    assert all(path.read_bytes() == b"KEEP" for path in outputs)


@pytest.mark.parametrize("flag,expected", [(None, 0), ("--fail-on-review", 1), ("--fail-on-unsafe", 1), ("--require-complete", 1)])
def test_unavailable_schedule_fails_requested_gates_but_can_export_a_review_report(tmp_path, inputs, flag, expected):
    cyclic_inputs(inputs)
    outputs = destinations(tmp_path)[:1]
    assert run(inputs, outputs, *([flag] if flag else [])) == expected
    report = json.loads(outputs[0].read_bytes())
    assert report["summary"]["status"] == "review_required" and report["schedule_scenario"] is None


def test_successful_unsafe_result_is_retained_as_a_complete_output_set(tmp_path, inputs):
    outputs = destinations(tmp_path)
    assert run(inputs, outputs, "--fail-on-unsafe") == 1
    assert json.loads(outputs[2].read_bytes())["summary"]["status"] == "unsafe"
    assert all(path.read_bytes().endswith(b"\n") and b"\r\n" not in path.read_bytes() for path in outputs)
    assert cli.main(["verify", str(outputs[0]), *map(str, inputs)]) == 0


def test_init_force_does_not_permit_aliasing_and_nonforce_preserves_existing_pair(tmp_path):
    path = tmp_path / "same.json"
    assert cli.main(["init", "--trace-out", str(path), "--manifest-out", str(path), "--force"]) == 2
    assert not path.exists()
    path.write_bytes(b"KEEP")
    second = tmp_path / "second.json"
    assert cli.main(["init", "--trace-out", str(path), "--manifest-out", str(second)]) == 2
    assert path.read_bytes() == b"KEEP" and not second.exists()


def test_bundle_cannot_replace_either_source(tmp_path, inputs):
    original = [path.read_bytes() for path in inputs]
    for path in inputs:
        assert cli.main(["bundle", *map(str, inputs), "--submitter", "synthetic", "--runtime", "offline",
                         "--source-repository", "https://example.com/repo", "--out", str(path)]) == 2
    assert [path.read_bytes() for path in inputs] == original


@pytest.mark.parametrize("command", ["demo", "scaffold", "init"])
def test_starter_export_failures_return_cli_error_and_do_not_touch_existing_outputs(tmp_path, monkeypatch, command):
    names = {"demo": ["causalproof.report.json", "scheduleproof.scenario.json", "scheduleproof.report.json"],
             "scaffold": ["bridge.py"], "init": ["trace.json", "manifest.json"]}[command]
    outputs = [tmp_path / name for name in names]
    for path in outputs:
        path.write_bytes(b"KEEP")
    def fail(path, raw):
        raise OSError("synthetic staging failure")
    monkeypatch.setattr(runtimeio, "write_new_file", fail)
    args = {"demo": ["demo", "--out-dir", str(tmp_path)],
            "scaffold": ["scaffold", "langgraph", "--out", str(outputs[0]), "--force"],
            "init": ["init", "--trace-out", str(outputs[0]), "--manifest-out", str(outputs[-1]), "--force"]}[command]
    assert cli.main(args) == 2
    assert all(path.read_bytes() == b"KEEP" for path in outputs)


@pytest.mark.parametrize("count", [0, 4])
def test_shared_writer_rejects_sets_outside_the_three_artifact_limit(tmp_path, count):
    with pytest.raises(ValueError, match="one through three"):
        runtimeio.write_runtime_artifacts([(tmp_path / str(i), b"data") for i in range(count)])
    assert not list(tmp_path.iterdir())
