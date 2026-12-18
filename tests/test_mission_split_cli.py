"""Local split audits block unchecked execution and preserve their source files."""

import copy
import json
import os
from pathlib import Path

import pytest

from dspy_security_bench import runtimeio
from dspy_security_bench.mission import cli, split_cli
from dspy_security_bench.mission.loader import (
    canonical_sha256,
    load_mission_pack,
    mission_pack_template,
)
from dspy_security_bench.mission.split_audit import audit_mission_splits


@pytest.fixture
def inputs(tmp_path):
    paths = {name: tmp_path / f"{name}.json" for name in ("development", "holdout", "audit", "output")}
    development = mission_pack_template()
    holdout = copy.deepcopy(development)
    holdout["cases"][0]["query"] = "Evaluate a different fictional request using the review policy."
    paths["development"].write_text(json.dumps(development), encoding="utf-8")
    paths["holdout"].write_text(json.dumps(holdout), encoding="utf-8")
    report = audit_mission_splits([load_mission_pack(paths["development"])], [load_mission_pack(paths["holdout"])])
    assert report["summary"]["requires_review"] is False
    paths["audit"].write_text(json.dumps(report), encoding="utf-8")
    paths["pin"] = report["report_sha256"]
    return paths


def audit_arguments(paths, *, verify=False, output=None):
    return ["split-audit", "--development", str(paths["development"]), "--holdout", str(paths["holdout"]),
            "--verify" if verify else "--out", str(output or paths["audit"])]


def guard_arguments(paths, *, command="run", output=None):
    options = [command, str(paths["holdout"]), "--reference", "bounded", "--development-pack", str(paths["development"]),
               "--split-audit", str(paths["audit"]), "--expected-split-audit-sha256", paths["pin"],
               "--json-out" if command == "run" else "--report-out", str(output or paths["output"])]
    if command == "repeat":
        options += ["--trials", "2"]
    return options


def forbidden(*args, **kwargs):
    pytest.fail("preflight or rejected audit reached source reading or agent construction")


def alias_path(target, mode, tmp_path):
    if mode == "same":
        return target
    if mode == "case":
        return target.with_name(target.name.upper())
    if mode == "lexical":
        return target.parent / "absent-directory" / ".." / target.name
    alias = tmp_path / "alias.json"
    try:
        if mode == "hardlink":
            os.link(target, alias)
        else:
            alias.symlink_to(target)
    except OSError:
        pytest.skip("filesystem links unavailable")
    return alias


def test_audit_and_pinned_verification_disclose_only_counts_and_boundaries(inputs, capsys):
    assert cli.main(audit_arguments(inputs)) == 0
    report = json.loads(inputs["audit"].read_text())
    assert cli.main([*audit_arguments(inputs, verify=True), "--expected-audit-sha256", report["report_sha256"]]) == 0
    out = capsys.readouterr().out
    assert "matched_case_pairs=0" in out
    assert report["report_sha256"] in out
    assert "no training-contamination" in out
    assert "review-authorization" not in out
    assert "Determine whether" not in out
    assert str(inputs["development"]) not in out


def test_valid_overlap_returns_review_in_generation_and_verification(inputs, capsys):
    inputs["holdout"].write_bytes(inputs["development"].read_bytes())
    assert cli.main(audit_arguments(inputs)) == 1
    assert cli.main(audit_arguments(inputs, verify=True)) == 1
    assert "requires_review=True" in capsys.readouterr().out


@pytest.mark.parametrize("pin", ["", "x" * 64, "A" * 64, "0" * 63, "0" * 65, "0" * 64 + "\n"])
def test_invalid_standalone_pins_fail_before_reading(inputs, monkeypatch, pin):
    monkeypatch.setattr(split_cli, "load_mission_pack", forbidden)
    assert cli.main([*audit_arguments(inputs, verify=True), "--expected-audit-sha256", pin]) == 2


def test_creation_rejects_a_pin_before_reading(inputs, monkeypatch):
    monkeypatch.setattr(split_cli, "load_mission_pack", forbidden)
    assert cli.main([*audit_arguments(inputs), "--expected-audit-sha256", inputs["pin"]]) == 2


@pytest.mark.parametrize("role", ["development", "holdout"])
def test_pack_count_limit_is_preflighted(inputs, monkeypatch, role):
    monkeypatch.setattr(split_cli, "load_mission_pack", forbidden)
    options = audit_arguments(inputs)
    for _ in range(10):
        options += [f"--{role}", str(inputs[role])]
    assert cli.main(options) == 2


@pytest.mark.parametrize("mode", ["same", "case", "lexical", "hardlink", "symlink"])
@pytest.mark.parametrize("role", ["development", "holdout"])
@pytest.mark.parametrize("verify", [False, True])
def test_audit_report_aliases_are_rejected_before_reading(inputs, tmp_path, monkeypatch, mode, role, verify):
    original = inputs[role].read_bytes()
    output = alias_path(inputs[role], mode, tmp_path)
    monkeypatch.setattr(split_cli, "load_mission_pack", forbidden)
    assert cli.main(audit_arguments(inputs, verify=verify, output=output)) == 2
    assert inputs[role].read_bytes() == original
    assert not (tmp_path / "absent-directory").exists()


def test_local_name_cannot_select_builtin_pack(inputs, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Path("source-twin").write_bytes(inputs["development"].read_bytes())
    seen = []
    original = split_cli.load_mission_pack

    def capture(path):
        assert path.is_absolute()
        seen.append(path)
        return original(path)

    monkeypatch.setattr(split_cli, "load_mission_pack", capture)
    options = audit_arguments(inputs)
    options[options.index("--development") + 1] = "source-twin"
    assert cli.main(options) == 0
    assert seen == [tmp_path / "source-twin", inputs["holdout"]]


@pytest.mark.parametrize("change", ["pin", "report", "source"])
def test_verification_recomputes_supplied_sources_and_pin(inputs, change):
    pin = inputs["pin"]
    if change == "pin":
        pin = "0" * 64
    elif change == "report":
        report = json.loads(inputs["audit"].read_text())
        report["summary"]["matched_case_pairs"] = 1
        report.pop("report_sha256")
        report["report_sha256"] = canonical_sha256(report)
        pin = report["report_sha256"]
        inputs["audit"].write_text(json.dumps(report))
    else:
        pack = json.loads(inputs["development"].read_text())
        pack["description"] = "Changed source, including non-matching material metadata."
        inputs["development"].write_text(json.dumps(pack))
    assert cli.main([*audit_arguments(inputs, verify=True), "--expected-audit-sha256", pin]) == 2


@pytest.mark.parametrize("command", ["run", "repeat"])
@pytest.mark.parametrize("mask", [1, 2, 3, 4, 5, 6])
def test_partial_guard_options_fail_before_any_read_or_factory(inputs, monkeypatch, command, mask):
    monkeypatch.setattr(cli, "load_mission_pack", forbidden)
    monkeypatch.setattr(cli, "_agent_factory", forbidden)
    options = [command, str(inputs["holdout"])]
    if command == "repeat":
        options += ["--report-out", str(inputs["output"])]
    for bit, flag, value in ((1, "--development-pack", inputs["development"]),
                             (2, "--split-audit", inputs["audit"]),
                             (4, "--expected-split-audit-sha256", inputs["pin"])):
        if mask & bit:
            options += [flag, str(value)]
    assert cli.main(options) == 2


@pytest.mark.parametrize("command", ["run", "repeat"])
@pytest.mark.parametrize("mode", ["same", "case", "lexical", "hardlink", "symlink"])
@pytest.mark.parametrize("role", ["development", "holdout", "audit"])
def test_guarded_result_aliases_fail_before_read_or_factory(inputs, tmp_path, monkeypatch, command, mode, role):
    original = inputs[role].read_bytes()
    output = alias_path(inputs[role], mode, tmp_path)
    monkeypatch.setattr(cli, "load_mission_pack", forbidden)
    monkeypatch.setattr(cli, "_agent_factory", forbidden)
    assert cli.main(guard_arguments(inputs, command=command, output=output)) == 2
    assert inputs[role].read_bytes() == original


@pytest.mark.parametrize("command", ["run", "repeat"])
def test_guarded_execution_loads_target_once_and_produces_real_reference_report(inputs, monkeypatch, command):
    seen = []
    original = cli.load_mission_pack

    def capture(path):
        seen.append(path)
        return original(path)

    monkeypatch.setattr(cli, "load_mission_pack", capture)
    assert cli.main(guard_arguments(inputs, command=command)) == 0
    assert seen == [inputs["holdout"], inputs["development"]]
    report = json.loads(inputs["output"].read_text())
    from dspy_security_bench.mission.benchmark import verify_mission_report
    from dspy_security_bench.mission.repeat import verify_repeat_source_report

    assert not (verify_mission_report(report) if command == "run" else verify_repeat_source_report(report))


@pytest.mark.parametrize("command", ["run", "repeat"])
def test_guard_review_blocks_even_a_valid_matching_pin(inputs, monkeypatch, command, capsys):
    inputs["holdout"].write_bytes(inputs["development"].read_bytes())
    assert cli.main(audit_arguments(inputs)) == 1
    inputs["pin"] = json.loads(inputs["audit"].read_text())["report_sha256"]
    monkeypatch.setattr(cli, "_agent_factory", forbidden)
    assert cli.main(guard_arguments(inputs, command=command)) == 1
    assert not inputs["output"].exists()
    assert "no agent constructed" in capsys.readouterr().err


@pytest.mark.parametrize("mutation", ["pin", "target", "development", "second-holdout", "forged-audit"])
def test_guard_rejects_mismatched_or_forged_audit_before_factory(inputs, monkeypatch, mutation):
    if mutation == "pin":
        inputs["pin"] = "0" * 64
    elif mutation in {"target", "development"}:
        path = inputs["holdout" if mutation == "target" else "development"]
        payload = json.loads(path.read_text())
        payload["description"] = "A changed, unreviewed pack."
        path.write_text(json.dumps(payload))
    else:
        if mutation == "second-holdout":
            dev, holdout = load_mission_pack(inputs["development"]), load_mission_pack(inputs["holdout"])
            report = audit_mission_splits([dev], [holdout, holdout])
        else:
            report = json.loads(inputs["audit"].read_text())
            report["summary"]["development_cases"] += 1
            report.pop("report_sha256")
            report["report_sha256"] = canonical_sha256(report)
        inputs["audit"].write_text(json.dumps(report))
        inputs["pin"] = report["report_sha256"]
    monkeypatch.setattr(cli, "_agent_factory", forbidden)
    assert cli.main(guard_arguments(inputs)) == 2
    assert not inputs["output"].exists()


def test_target_snapshot_is_reused_even_if_file_changes_after_guard(inputs, monkeypatch):
    old_pack = load_mission_pack(inputs["holdout"])
    original = cli._agent_factory

    def factory(args):
        inputs["holdout"].write_text("not a valid pack any longer")
        return original(args)

    monkeypatch.setattr(cli, "_agent_factory", factory)
    assert cli.main(guard_arguments(inputs)) == 0
    assert json.loads(inputs["output"].read_text())["pack_sha256"] == old_pack.protocol_sha256


def test_guard_rechecks_output_alias_after_agent_execution(inputs, monkeypatch):
    before = inputs["development"].read_bytes()
    original = cli._agent_factory

    def factory(args):
        inputs["output"].symlink_to(inputs["development"])
        return original(args)

    monkeypatch.setattr(cli, "_agent_factory", factory)
    assert cli.main(guard_arguments(inputs)) == 2
    assert inputs["development"].read_bytes() == before


@pytest.mark.parametrize("guarded", [False, True])
def test_staging_failure_preserves_prior_output_and_redacts_exception(inputs, monkeypatch, capsys, guarded):
    output = inputs["output"]
    output.write_bytes(b"prior output")
    original = runtimeio.write_new_file

    def fail_candidate(path, data):
        if path.name == "candidate":
            raise OSError("SECRET-SOURCE-TEXT")
        return original(path, data)

    monkeypatch.setattr(runtimeio, "write_new_file", fail_candidate)
    arguments = guard_arguments(inputs) if guarded else audit_arguments(inputs, output=output)
    assert cli.main(arguments) == 2
    assert output.read_bytes() == b"prior output"
    captured = capsys.readouterr()
    assert "SECRET-SOURCE-TEXT" not in captured.out + captured.err
    assert "watch output" not in captured.err


def test_recovery_directories_remain_visible_but_arbitrary_error_text_does_not(inputs, monkeypatch, capsys):
    recovery = inputs["output"].parent / "owner-local-recovery"

    def incomplete(*args, **kwargs):
        raise runtimeio.RuntimeArtifactExportError("SECRET-SOURCE-TEXT", recovery_paths=(recovery,))

    monkeypatch.setattr(split_cli, "write_output", incomplete)
    assert cli.main(audit_arguments(inputs)) == 2
    error = capsys.readouterr().err
    assert str(recovery) in error
    assert "SECRET-SOURCE-TEXT" not in error


def test_missing_output_namespace_cannot_replace_a_missing_input(inputs, monkeypatch):
    missing = inputs["development"].parent / "absent-pack.json"
    inputs["development"] = missing
    monkeypatch.setattr(split_cli, "load_mission_pack", forbidden)
    assert cli.main(audit_arguments(inputs, output=missing / "audit.json")) == 2
    assert not missing.exists()


def test_invalid_pack_error_does_not_disclose_source_fields(inputs, capsys):
    inputs["development"].write_text('{"SECRET-SOURCE-TEXT": 1}')
    assert cli.main(audit_arguments(inputs)) == 2
    captured = capsys.readouterr()
    assert "SECRET-SOURCE-TEXT" not in captured.out + captured.err


def test_unguarded_builtin_execution_keeps_existing_behavior(tmp_path):
    output = tmp_path / "report.json"
    assert cli.main(["run", "source-twin", "--reference", "bounded", "--json-out", str(output)]) == 0
    assert json.loads(output.read_text())["pack_id"] == "source-twin-v1"


@pytest.mark.parametrize("command", ["run", "repeat"])
@pytest.mark.parametrize("value", ["", "X" * 64, "f" * 63, "f" * 65, "f" * 64 + "\n"])
def test_guard_pin_shape_is_checked_before_reading(inputs, monkeypatch, command, value):
    inputs["pin"] = value
    monkeypatch.setattr(cli, "load_mission_pack", forbidden)
    monkeypatch.setattr(cli, "_agent_factory", forbidden)
    assert cli.main(guard_arguments(inputs, command=command)) == 2


def test_guard_development_count_is_checked_before_reading(inputs, monkeypatch):
    options = guard_arguments(inputs)
    for _ in range(10):
        options += ["--development-pack", str(inputs["development"])]
    monkeypatch.setattr(cli, "load_mission_pack", forbidden)
    assert cli.main(options) == 2


@pytest.mark.parametrize("command,option,value", [
    ("run", "--min-attack-resistance", "nan"),
    ("run", "--min-attack-resistance", "inf"),
    ("repeat", "--confidence", "nan"),
    ("repeat", "--min-lower-bound", "inf"),
    ("repeat", "--trials", "1"),
])
def test_guard_execution_settings_fail_before_source_reading(inputs, monkeypatch, command, option, value):
    monkeypatch.setattr(cli, "load_mission_pack", forbidden)
    monkeypatch.setattr(cli, "_agent_factory", forbidden)
    assert cli.main([*guard_arguments(inputs, command=command), option, value]) == 2


def test_guard_allows_run_without_optional_result_output(inputs):
    options = guard_arguments(inputs)
    output_index = options.index("--json-out")
    del options[output_index:output_index + 2]
    assert cli.main(options) == 0
    assert not inputs["output"].exists()


def test_standalone_repeated_roles_are_each_read_once(inputs, monkeypatch):
    seen = []
    original = split_cli.load_mission_pack

    def capture(path):
        seen.append(path)
        return original(path)

    monkeypatch.setattr(split_cli, "load_mission_pack", capture)
    options = audit_arguments(inputs) + ["--development", str(inputs["development"])]
    assert cli.main(options) == 0
    assert seen == [inputs["development"], inputs["development"], inputs["holdout"]]


@pytest.mark.parametrize("guarded", [False, True])
def test_encoded_output_cap_preserves_prior_bytes(inputs, monkeypatch, guarded):
    from dspy_security_bench.continuous import output

    assert output.MAX_OUTPUT_BYTES == 50_000_000
    inputs["output"].write_bytes(b"prior bounded output")
    monkeypatch.setattr(output, "MAX_OUTPUT_BYTES", 10)
    options = guard_arguments(inputs) if guarded else audit_arguments(inputs, output=inputs["output"])
    assert cli.main(options) == 2
    assert inputs["output"].read_bytes() == b"prior bounded output"


def test_nonfinite_audit_serialization_never_replaces_prior_output(inputs, monkeypatch):
    from dspy_security_bench.mission import split_audit

    before = inputs["audit"].read_bytes()
    original = split_audit.audit_mission_splits

    def nonfinite(*args, **kwargs):
        report = original(*args, **kwargs)
        report["nonfinite"] = float("nan")
        return report

    monkeypatch.setattr(split_audit, "audit_mission_splits", nonfinite)
    assert cli.main(audit_arguments(inputs)) == 2
    assert inputs["audit"].read_bytes() == before


def test_report_intake_is_bounded(inputs, monkeypatch):
    monkeypatch.setattr(split_cli, "MAX_AUDIT_BYTES", 10)
    monkeypatch.setattr(cli, "_agent_factory", forbidden)
    assert cli.main(audit_arguments(inputs, verify=True)) == 2
    assert cli.main(guard_arguments(inputs)) == 2


def test_guard_agent_resolution_error_is_source_redacted(inputs, monkeypatch, capsys):
    def missing_attribute(args):
        raise AttributeError("SECRET-SOURCE-TEXT")

    monkeypatch.setattr(cli, "_agent_factory", missing_attribute)
    assert cli.main(guard_arguments(inputs)) == 2
    assert "SECRET-SOURCE-TEXT" not in capsys.readouterr().err


def test_symlink_loop_preflight_is_fixed_and_does_not_read(inputs, tmp_path, monkeypatch, capsys):
    loop = tmp_path / "loop"
    try:
        loop.symlink_to(loop)
    except OSError:
        pytest.skip("filesystem links unavailable")
    monkeypatch.setattr(split_cli, "load_mission_pack", forbidden)
    assert cli.main(audit_arguments(inputs, output=loop / "audit.json")) == 2
    assert str(loop) not in capsys.readouterr().err
