"""Watch exports preserve evidence and publish recoverable complete JSON files."""

import json
import os
from pathlib import Path

import pytest

from dspy_security_bench import runtimeio
from dspy_security_bench.continuous import cli, controller, proof
from tests.test_continuous_sources import source as value_source


def _plan(evidence, *, now=1000, references=("source.json",)):
    return controller.build_plan(
        plan_id="synthetic-watch", evaluation_time=now,
        jobs=[{
            "job_id": f"job-{index}", "evidence_ref": reference,
            "expected_evidence_kind": "value", "last_updated_at": now - 1,
            "max_age_seconds": 100, "max_regression": 0.0,
            "baseline": proof.build_evidence_snapshot(evidence, label="retained"),
        } for index, reference in enumerate(references)],
    )


@pytest.fixture
def sources(tmp_path):
    evidence = value_source()
    baseline = proof.build_evidence_snapshot(evidence, label="baseline")
    candidate = proof.build_evidence_snapshot(evidence, label="candidate")
    plan = _plan(evidence)
    first = controller.observe_plan(plan, lambda _: evidence)
    second = controller.observe_plan(_plan(evidence, now=1001), lambda _: evidence)
    timeline = controller.append_timeline(None, first, timeline_id="synthetic-timeline")
    payloads = {"source": evidence, "baseline": baseline, "candidate": candidate,
                "plan": plan, "first": first, "second": second, "timeline": timeline}
    paths = {name: tmp_path / f"{name}.json" for name in payloads}
    for name, value in payloads.items():
        paths[name].write_text(json.dumps(value), encoding="utf-8")
    return paths


def _command(command, paths, output):
    arguments = {
        "baseline": ["baseline", str(paths["source"]), "--label", "synthetic"],
        "compare": ["compare", str(paths["baseline"]), str(paths["candidate"])],
        "init": ["controller", "init", "--plan-id", "synthetic-watch", "--evaluation-time", "1000",
                 "--job-id", "job-0", "--evidence-ref", "source.json", "--kind", "value",
                 "--last-updated-at", "999", "--max-age", "100", "--baseline", str(paths["baseline"])],
        "observe": ["controller", "observe", str(paths["plan"]), "--evidence-root", str(paths["source"].parent)],
        "append": ["controller", "append", str(paths["second"]), "--timeline", str(paths["timeline"]),
                   "--timeline-id", "synthetic-timeline"],
    }[command]
    return [*arguments, "--out", str(output)]


def _alias(target, alias, tmp_path):
    if alias == "same":
        return target
    if alias == "lexical":
        return target.parent / "uncreated" / ".." / target.name
    if alias == "case":
        return target.with_name(target.name.upper())
    output = tmp_path / "alias.json"
    try:
        if alias == "hardlink":
            os.link(target, output)
        else:
            output.symlink_to(target)
    except OSError:
        pytest.skip("filesystem links unavailable")
    return output


@pytest.mark.parametrize("command,role", [
    ("baseline", "source"), ("compare", "baseline"), ("compare", "candidate"),
    ("init", "baseline"), ("observe", "plan"), ("append", "second"),
])
@pytest.mark.parametrize("alias", ["same", "lexical", "case", "hardlink", "symlink"])
def test_direct_inputs_cannot_be_any_output_alias_before_reading(tmp_path, sources, monkeypatch, command, role, alias):
    before = {name: path.read_bytes() for name, path in sources.items()}
    output = _alias(sources[role], alias, tmp_path)

    def forbidden(*args, **kwargs):
        pytest.fail("output alias reached input reading")

    monkeypatch.setattr(cli, "_read", forbidden)
    if hasattr(cli, "_read_snapshot"):
        monkeypatch.setattr(cli, "_read_snapshot", forbidden)
    assert cli.main(_command(command, sources, output)) == 2
    assert {name: path.read_bytes() for name, path in sources.items()} == before
    assert not (tmp_path / "uncreated").exists()
    assert not list(tmp_path.glob(".dsb-runtime-*"))


@pytest.mark.parametrize("alias", ["case", "hardlink", "symlink"])
def test_only_exact_normalized_timeline_path_can_be_replaced(tmp_path, sources, monkeypatch, alias):
    output = _alias(sources["timeline"], alias, tmp_path)
    before = {name: path.read_bytes() for name, path in sources.items()}

    def forbidden(*args, **kwargs):
        pytest.fail("timeline alias reached input reading")

    monkeypatch.setattr(cli, "_read", forbidden)
    if hasattr(cli, "_read_snapshot"):
        monkeypatch.setattr(cli, "_read_snapshot", forbidden)
    assert cli.main(_command("append", sources, output)) == 2
    assert {name: path.read_bytes() for name, path in sources.items()} == before


@pytest.mark.parametrize("alias", ["same", "lexical", "case", "hardlink", "symlink"])
def test_observe_guards_declared_source_after_one_plan_read(tmp_path, sources, monkeypatch, alias):
    before = {name: path.read_bytes() for name, path in sources.items()}
    output = _alias(sources["source"], alias, tmp_path)
    original, reads = cli._read, []

    def read_plan_only(path):
        reads.append(Path(path))
        assert Path(path) == sources["plan"]
        assert len(reads) == 1
        return original(path)

    monkeypatch.setattr(cli, "_read", read_plan_only)
    assert cli.main(_command("observe", sources, output)) == 2
    assert reads == ([] if alias == "symlink" else [sources["plan"]])
    assert {name: path.read_bytes() for name, path in sources.items()} == before


@pytest.mark.parametrize("state", ["missing", "invalid"])
@pytest.mark.parametrize("location", ["same", "child", "case", "case-child"])
def test_all_declared_refs_are_protected_even_when_the_input_cannot_load(tmp_path, sources, state, location):
    bad_source = tmp_path / "unavailable.json"
    if state == "invalid":
        bad_source.write_bytes(b"PRIVATE invalid source")
    plan = _plan(value_source(), references=("source.json", bad_source.name))
    sources["plan"].write_text(json.dumps(plan), encoding="utf-8")
    before = {name: path.read_bytes() for name, path in sources.items()}
    output = {"same": bad_source, "child": bad_source / "result.json",
              "case": bad_source.with_name(bad_source.name.upper()),
              "case-child": bad_source.with_name(bad_source.name.upper()) / "result.json"}[location]
    assert cli.main(_command("observe", sources, output)) == 2
    assert {name: path.read_bytes() for name, path in sources.items()} == before
    assert bad_source.exists() is (state == "invalid")
    if state == "invalid":
        assert bad_source.read_bytes() == b"PRIVATE invalid source"
    assert not list(tmp_path.glob(".dsb-runtime-*"))


@pytest.mark.parametrize("state", ["missing", "invalid", "directory"])
def test_unreadable_planned_source_still_produces_review_at_safe_output(tmp_path, sources, capsys, state):
    target = tmp_path / "unavailable.json"
    if state == "invalid":
        target.write_bytes(b"PRIVATE invalid source")
    elif state == "directory":
        target.mkdir()
    plan = _plan(value_source(), references=("source.json", target.name))
    sources["plan"].write_text(json.dumps(plan), encoding="utf-8")
    output = tmp_path / "observation-out.json"
    output.write_bytes(b"KEEP prior observation")
    assert cli.main(_command("observe", sources, output)) == 1
    observation = json.loads(output.read_bytes())
    assert observation["summary"]["invalid_count"] == 1
    assert observation["summary"]["actions_taken"] == 0
    assert observation["summary"]["status"] == "review_required"
    captured = capsys.readouterr()
    assert "PRIVATE" not in captured.out + captured.err + output.read_text()
    assert target.exists() is (state != "missing")
    if state == "invalid":
        assert target.read_bytes() == b"PRIVATE invalid source"
    elif state == "directory":
        assert target.is_dir() and not list(target.iterdir())


@pytest.mark.parametrize("case_alias", [False, True])
def test_output_cannot_create_a_missing_ancestor_of_planned_evidence(tmp_path, sources, case_alias):
    root = tmp_path / "missing-evidence-root"
    output = root.with_name(root.name.upper()) if case_alias else root
    arguments = _command("observe", sources, output)
    arguments[arguments.index("--evidence-root") + 1] = str(root)
    before = {name: path.read_bytes() for name, path in sources.items()}
    assert cli.main(arguments) == 2
    assert not root.exists() and not output.exists()
    assert {name: path.read_bytes() for name, path in sources.items()} == before
    assert not list(tmp_path.glob(".dsb-runtime-*"))


@pytest.mark.parametrize("command,role", [("baseline", "source"), ("compare", "baseline"), ("append", "second")])
@pytest.mark.parametrize("location", ["parent", "child"])
def test_output_cannot_be_a_source_parent_or_child(tmp_path, sources, command, role, location):
    before = {name: path.read_bytes() for name, path in sources.items()}
    output = sources[role].parent if location == "parent" else sources[role] / "result.json"
    assert cli.main(_command(command, sources, output)) == 2
    assert {name: path.read_bytes() for name, path in sources.items()} == before


@pytest.mark.parametrize("command", ["baseline", "compare", "init", "observe", "append"])
@pytest.mark.parametrize("existing", [True, False])
def test_normal_outputs_replace_complete_json_without_touching_sources(tmp_path, sources, command, existing):
    before = {name: path.read_bytes() for name, path in sources.items()}
    output = tmp_path / "output.json"
    if existing:
        output.write_bytes(b"KEEP prior output")
    assert cli.main(_command(command, sources, output)) == 0
    assert isinstance(json.loads(output.read_bytes()), dict)
    assert output.read_bytes().endswith(b"\n")
    assert {name: path.read_bytes() for name, path in sources.items()} == before
    assert not list(tmp_path.glob(".dsb-runtime-*"))
    if os.name == "posix":
        assert output.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("alias", ["same", "lexical"])
def test_in_place_append_preserves_old_entries_and_reads_timeline_once(tmp_path, sources, monkeypatch, alias):
    output = _alias(sources["timeline"], alias, tmp_path)
    previous = json.loads(sources["timeline"].read_bytes())
    original, reads = cli._read_snapshot, []

    def read_once(path):
        reads.append(Path(path))
        return original(path)

    monkeypatch.setattr(cli, "_read_snapshot", read_once)
    before_observation = sources["second"].read_bytes()
    assert cli.main(_command("append", sources, output)) == 0
    updated = json.loads(sources["timeline"].read_bytes())
    assert len(updated["entries"]) == 2
    assert updated["entries"][0] == previous["entries"][0]
    assert controller.verify_timeline(updated) == ()
    assert reads == [sources["timeline"]]
    assert sources["second"].read_bytes() == before_observation
    assert not (tmp_path / "uncreated").exists()


@pytest.mark.parametrize("failure", ["duplicate", "timeline-id", "tampered-observation"])
def test_invalid_in_place_append_keeps_the_existing_timeline(tmp_path, sources, failure):
    before = sources["timeline"].read_bytes()
    args = _command("append", sources, sources["timeline"])
    if failure == "duplicate":
        args[2] = str(sources["first"])
    elif failure == "timeline-id":
        args[args.index("--timeline-id") + 1] = "different"
    else:
        value = json.loads(sources["second"].read_bytes())
        value["summary"]["actions_taken"] = 1
        sources["second"].write_text(json.dumps(value), encoding="utf-8")
    assert cli.main(args) == 2
    assert sources["timeline"].read_bytes() == before
    assert not list(tmp_path.glob(".dsb-runtime-*"))


@pytest.mark.parametrize("existing", [True, False])
@pytest.mark.parametrize("phase", ["derive", "serialize", "nonfinite", "oversize", "stage"])
def test_export_failure_preserves_prior_destination_or_absence(tmp_path, sources, monkeypatch, capsys, existing, phase):
    output = tmp_path / "output.json"
    if existing:
        output.write_bytes(b"KEEP prior output")
    before = {name: path.read_bytes() for name, path in sources.items()}

    def fail(*args, **kwargs):
        raise ValueError("PRIVATE failure detail")

    if phase == "derive":
        monkeypatch.setattr(proof, "build_evidence_snapshot", fail)
    elif phase in {"serialize", "nonfinite"}:
        monkeypatch.setattr(proof, "build_evidence_snapshot", lambda *args, **kwargs: {
            "invalid": object() if phase == "serialize" else float("nan"),
        })
    elif phase == "oversize":
        from dspy_security_bench.continuous import output as output_module

        monkeypatch.setattr(output_module, "MAX_OUTPUT_BYTES", 64)
    else:
        monkeypatch.setattr(runtimeio, "write_new_file", fail)
    assert cli.main(_command("baseline", sources, output)) == 2
    assert output.exists() is existing
    if existing:
        assert output.read_bytes() == b"KEEP prior output"
    assert {name: path.read_bytes() for name, path in sources.items()} == before
    assert not list(tmp_path.glob(".dsb-runtime-*"))
    if phase != "derive":
        assert "PRIVATE" not in capsys.readouterr().err


@pytest.mark.parametrize("existing", [True, False])
@pytest.mark.parametrize("after_effect", [True, False])
@pytest.mark.parametrize("interrupt", [True, False])
def test_replace_failure_rolls_back_even_after_side_effect(tmp_path, sources, monkeypatch, existing, after_effect, interrupt):
    output = tmp_path / "output.json"
    if existing:
        output.write_bytes(b"KEEP prior output")
    original = runtimeio.os.replace
    failure = KeyboardInterrupt("synthetic interrupt") if interrupt else OSError("synthetic replacement failure")

    def replace(source, destination):
        if Path(source).name == "candidate" and Path(destination) == output:
            if after_effect:
                original(source, destination)
            raise failure
        return original(source, destination)

    monkeypatch.setattr(runtimeio.os, "replace", replace)
    if interrupt:
        with pytest.raises(KeyboardInterrupt) as captured:
            cli.main(_command("baseline", sources, output))
        assert captured.value is failure
    else:
        assert cli.main(_command("baseline", sources, output)) == 2
    assert output.exists() is existing
    if existing:
        assert output.read_bytes() == b"KEEP prior output"
    assert not list(tmp_path.glob(".dsb-runtime-*"))


def test_incomplete_rollback_retains_local_recovery_and_reports_it(tmp_path, sources, monkeypatch, capsys):
    output = tmp_path / "output.json"
    output.write_bytes(b"PRIVATE prior destination")
    original = runtimeio.os.replace

    def replace(source, destination):
        if Path(source).name == "candidate" and Path(destination) == output:
            original(source, destination)
            raise OSError("PRIVATE post-replacement failure")
        if Path(source).name == "previous":
            raise OSError("PRIVATE rollback failure")
        return original(source, destination)

    monkeypatch.setattr(runtimeio.os, "replace", replace)
    assert cli.main(_command("baseline", sources, output)) == 2
    retained = list(tmp_path.glob(".dsb-runtime-*"))
    assert len(retained) == 1
    assert (retained[0] / "previous").read_bytes() == b"PRIVATE prior destination"
    assert json.loads((retained[0] / "recovery.json").read_bytes())["destination"] == str(output)
    error = capsys.readouterr().err
    assert str(retained[0]) in error
    assert "recovery" in error.lower()
    assert "PRIVATE" not in error


def test_successful_install_with_incomplete_cleanup_is_not_reported_as_success(tmp_path, sources, monkeypatch, capsys):
    output = tmp_path / "output.json"
    output.write_bytes(b"PRIVATE prior destination")
    monkeypatch.setattr(runtimeio, "_cleanup", lambda stage: False)
    assert cli.main(_command("baseline", sources, output)) == 2
    assert json.loads(output.read_bytes())["proof_type"] == proof.SNAPSHOT_TYPE
    retained = list(tmp_path.glob(".dsb-runtime-*"))
    assert len(retained) == 1
    assert (retained[0] / "previous").read_bytes() == b"PRIVATE prior destination"
    captured = capsys.readouterr()
    assert "captured verified baseline" not in captured.out
    assert str(retained[0]) in captured.err and "recovery" in captured.err.lower()
    assert "PRIVATE" not in captured.err


def test_failed_staging_of_in_place_append_preserves_original_timeline(tmp_path, sources, monkeypatch):
    before = sources["timeline"].read_bytes()

    def fail(*args, **kwargs):
        raise OSError("synthetic staging failure")

    monkeypatch.setattr(runtimeio, "write_new_file", fail)
    assert cli.main(_command("append", sources, sources["timeline"])) == 2
    assert sources["timeline"].read_bytes() == before
    assert not list(tmp_path.glob(".dsb-runtime-*"))


def test_output_alias_is_rechecked_after_derivation(tmp_path, sources, monkeypatch):
    output = tmp_path / "output.json"
    original = proof.build_evidence_snapshot

    def derive(*args, **kwargs):
        result = original(*args, **kwargs)
        try:
            os.link(sources["source"], output)
        except OSError:
            pytest.skip("hard links unavailable")
        return result

    monkeypatch.setattr(proof, "build_evidence_snapshot", derive)
    before = sources["source"].read_bytes()
    assert cli.main(_command("baseline", sources, output)) == 2
    assert output.samefile(sources["source"])
    assert sources["source"].read_bytes() == before


def test_in_place_append_rejects_a_timeline_changed_after_read(tmp_path, sources, monkeypatch):
    original = controller.append_timeline
    replacement = b"OWNER replaced timeline after read"

    def derive(*args, **kwargs):
        result = original(*args, **kwargs)
        sources["timeline"].write_bytes(replacement)
        return result

    monkeypatch.setattr(controller, "append_timeline", derive)
    assert cli.main(_command("append", sources, sources["timeline"])) == 2
    assert sources["timeline"].read_bytes() == replacement
    assert not list(tmp_path.glob(".dsb-runtime-*"))


def test_init_does_not_guess_a_future_evidence_root(tmp_path, sources):
    output = tmp_path / "future-plan.json"
    arguments = _command("init", sources, output)
    arguments[arguments.index("--evidence-ref") + 1] = output.name
    assert cli.main(arguments) == 0
    plan = json.loads(output.read_bytes())
    assert plan["jobs"][0]["evidence_ref"] == output.name
    assert controller.verify_plan(plan) == ()
