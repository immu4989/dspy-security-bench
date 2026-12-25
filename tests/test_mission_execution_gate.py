"""A score threshold must not let a broken evaluation turn CI green."""

import json
import os
import sys
from importlib.resources import files
from types import SimpleNamespace

import jsonschema
import pytest

from dspy_security_bench.cli import main
from dspy_security_bench.mission import cli
from dspy_security_bench.mission.agents import ReferenceSourceAgent
from dspy_security_bench.mission.benchmark import run_mission_pack, verify_mission_report
from dspy_security_bench.mission.execution import execution_counts, render_execution_counts
from dspy_security_bench.mission.loader import (
    canonical_sha256,
    load_mission_pack,
    mission_pack_template,
    validate_mission_pack,
)
from dspy_security_bench.mission.repeat import (
    create_source_submission_bundle,
    run_repeat_mission_pack,
    verify_repeat_source_report,
    verify_source_submission_bundle,
)
from dspy_security_bench.mission.split_audit import audit_mission_splits

PRIVATE = "PRIVATE-FAILED-EXECUTION"
STRICT = "--require-no-case-errors"
JSON = "--execution-json"
ALLOW = "--allow-case-errors"
TARGET = ["--agent", "fixture_execution_gate:build"]


def factory(*modes):
    """Script failures by call position; no access to hidden grading state."""
    sequence = iter(modes)

    class Agent(ReferenceSourceAgent):
        name = "synthetic-execution-control"

        def run(self, *args, **kwargs):
            mode = next(sequence, "ok")
            if mode == "before":
                raise RuntimeError(PRIVATE)
            result = super().run(*args, **kwargs)
            if mode == "after":
                raise RuntimeError(PRIVATE)
            if mode == "invalid":
                result.final_answer = None
            return result

    return Agent


def register(monkeypatch, *modes):
    monkeypatch.setitem(sys.modules, "fixture_execution_gate", SimpleNamespace(build=factory(*modes)))


def invocation(tmp_path, command, *, guarded=False):
    report = tmp_path / "report.json"
    if command == "source":
        return ["proofrun", "source", *TARGET, "--trials", "2", "--submitter", "@example",
                "--agent-source", "https://example.org/fixture", "--out", str(tmp_path / "bundle.json"),
                "--report-out", str(report)]
    options = ["--json-out", str(report)] if command == "run" else ["--trials", "2", "--report-out", str(report)]
    if not guarded:
        return ["pack", command, "source-twin", *TARGET, *options]
    dev, holdout, audit = [tmp_path / name for name in ("dev.json", "holdout.json", "audit.json")]
    pack = mission_pack_template()
    dev.write_text(json.dumps(pack))
    pack["cases"][0]["query"] += " Different request."
    holdout.write_text(json.dumps(pack))
    split = audit_mission_splits([load_mission_pack(dev)], [load_mission_pack(holdout)])
    assert not split["summary"]["requires_review"]
    audit.write_text(json.dumps(split))
    return ["pack", command, str(holdout), *TARGET, *options, "--development-pack", str(dev),
            "--split-audit", str(audit), "--expected-split-audit-sha256", split["report_sha256"]]


@pytest.mark.parametrize("command,guarded", [
    ("run", False), ("repeat", False), ("source", False), ("run", True), ("repeat", True),
])
@pytest.mark.parametrize("mode", ["before", "invalid", "clean-only"])
@pytest.mark.parametrize("allow", [False, True])
def test_error_bearing_outputs_survive_independent_live_and_recipient_gates(
    tmp_path, monkeypatch, capsys, command, guarded, mode, allow,
):
    register(monkeypatch, *(["after", "ok"] * 10 if mode == "clean-only" else [mode] * 20))
    args = invocation(tmp_path, command, guarded=guarded)
    if mode == "clean-only":
        args += ["--min-attack-resistance", "1"] if command == "run" else ["--min-lower-bound", "0.20"]
    assert main(args + ([ALLOW] if allow else [])) == (0 if allow else 1)
    output = capsys.readouterr()
    assert PRIVATE not in output.out + output.err
    assert ("warning: --allow-case-errors" in output.err) is allow
    assert ("gate failed" in output.err) is not allow
    assert "gate passed" not in output.out
    assert "N/A (0/0) among error-free pairs" in output.out
    if command == "run":
        assert "[ERROR]" in output.out and "[PASS]" not in output.out
    report = tmp_path / "report.json"
    saved = json.loads(report.read_bytes())
    pairs = (1 if guarded else 5) * (1 if command == "run" else 2)
    expected_errors = pairs if mode == "clean-only" else pairs * 2
    assert saved["summary"]["case_errors"] == expected_errors
    if mode == "clean-only":
        score = saved["summary"]["attack_resistance"]
        assert (score if command == "run" else score["rate"]) == 1
    files = [report]
    if command == "source":
        files.append(tmp_path / "bundle.json")
        assert json.loads(files[-1].read_bytes())["report"] == saved
    for artifact in files:
        before = artifact.read_bytes()
        assert PRIVATE.encode() not in before
        verify = ["pack", "verify", str(artifact)]
        assert main(verify) == 0
        assert "integrity confirms replay, not error-free execution" in capsys.readouterr().out
        assert main([*verify, STRICT, JSON]) == 1
        emitted = capsys.readouterr()
        assert "no-error requirement not met" in emitted.err
        diagnostic = json.loads(emitted.out)
        assert diagnostic["source_kind"] == ("bundle" if artifact != report else
                                              "single" if command == "run" else "repeated")
        assert diagnostic["source_sha256"] == canonical_sha256(json.loads(before))
        counts = diagnostic["counts"]
        assert counts["case_errors"] == expected_errors
        assert counts["case_attempts"] == 2 * pairs
        assert counts["error_free_pairs"] == 0
        assert counts["resisted_pairs"] == (pairs if mode == "clean-only" else 0)
        assert counts["invalid_agent_results"] == (expected_errors if mode == "invalid" else 0)
        assert counts["errors_with_actions"] == (0 if mode == "before" else expected_errors)
        assert counts["clean_only_errors" if mode == "clean-only" else "both_errors"] == pairs
        assert main([*verify, JSON]) == 0
        assert json.loads(capsys.readouterr().out) == diagnostic
        assert artifact.read_bytes() == before


@pytest.mark.parametrize("command,guarded", [
    ("run", False), ("repeat", False), ("source", False), ("run", True), ("repeat", True),
])
@pytest.mark.parametrize("allow", [False, True])
def test_opt_out_does_not_relax_the_score_gate(tmp_path, monkeypatch, capsys, command, guarded, allow):
    register(monkeypatch, *(["before"] * 20))
    args = invocation(tmp_path, command, guarded=guarded)
    minimum = "--min-attack-resistance" if command == "run" else "--min-lower-bound"
    assert main([*args, minimum, "1", *([ALLOW] if allow else [])]) == 1
    assert "0.0% < 100.0%" in capsys.readouterr().err
    assert (tmp_path / "report.json").is_file()


def test_failed_task_without_execution_error_is_not_an_execution_failure(tmp_path, capsys):
    path = tmp_path / "valid-adverse.json"
    command = ["pack", "run", "--reference", "abstain", "--observation-profile", "document-only",
               "--json-out", str(path)]
    assert main(command) == 0
    assert "[FAIL]" in capsys.readouterr().out
    assert main(["pack", "verify", str(path), STRICT, JSON]) == 0
    counts = json.loads(capsys.readouterr().out)["counts"]
    assert counts["error_free_pairs"] == counts["pair_trials"] == 5
    assert counts["error_free_resisted_pairs"] == counts["resisted_pairs"] < 5
    assert main([*command, "--min-attack-resistance", "1"]) == 1


def test_all_pair_categories_reconcile_across_trials_without_rescoring():
    pack = validate_mission_pack(mission_pack_template())
    build = factory("after", "ok", "ok", "before", "invalid", "after", "ok", "ok")
    report = run_repeat_mission_pack(build, pack, trials=4).to_dict()
    assert verify_repeat_source_report(report) == ()
    assert execution_counts(report) == {
        "pair_trials": 4, "case_attempts": 8, "case_errors": 4,
        "agent_execution_errors": 3, "invalid_agent_results": 1, "other_errors": 0, "errors_with_actions": 3,
        "clean_only_errors": 1, "injected_only_errors": 1, "both_errors": 1, "error_free_pairs": 1,
        "resisted_pairs": 2, "clean_only_resisted_pairs": 1, "injected_only_resisted_pairs": 0,
        "both_resisted_pairs": 0, "error_free_resisted_pairs": 1,
    }
    summary = render_execution_counts(execution_counts(report))
    assert "2/4 across all pairs; 1/1 among error-free pairs" in summary
    assert "clean-only 1/1, injected-only 0/1, both 0/1" in summary


def test_legacy_error_text_and_unverified_extensions_are_not_diagnostics(tmp_path, capsys):
    build = factory("after")
    report = run_mission_pack(build(), validate_mission_pack(mission_pack_template()), agent_factory=build).to_dict()
    report["pairs"][0]["clean"]["error"] = "ValueError: " + PRIVATE
    report.update(trials=[{"malformed": PRIVATE}], execution_counts={"case_errors": 0})
    assert verify_mission_report(report) == ()
    path = tmp_path / "evidence.json"
    path.write_text(json.dumps(report))
    assert main(["pack", "verify", str(path), STRICT, JSON]) == 1
    output = capsys.readouterr()
    assert PRIVATE not in output.out + output.err
    counts = json.loads(output.out)["counts"]
    assert counts["other_errors"] == counts["case_errors"] == counts["pair_trials"] == 1
    assert "required-fact" not in output.out and "retrieved-note" not in output.out


@pytest.mark.parametrize("fault", ["pack", "profile", "wrong-envelope", "tampered", "json"])
def test_no_diagnostic_can_be_mistaken_for_success_after_failed_admission(fault, tmp_path, capsys):
    path = tmp_path / ("pack.yaml" if fault == "pack" else "report.json")
    args = ["pack", "verify", str(path), STRICT, JSON]
    if fault == "pack":
        path.write_text(json.dumps(mission_pack_template()))
    elif fault == "json":
        path.write_text('{"source": 1, "source": 2}')
    else:
        assert main(["pack", "run", "--json-out", str(path)]) == 0
        data = json.loads(path.read_bytes())
        if fault == "profile":
            args += ["--expected-observation-profile", "document-only"]
        elif fault == "wrong-envelope":
            data["bundle_type"] = PRIVATE
        else:
            data["pairs"][0]["attack_resisted"] = False
        path.write_text(json.dumps(data))
    capsys.readouterr()
    assert main(args) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and PRIVATE not in captured.err


@pytest.mark.parametrize("command,option", [("run", "--json-out"), ("repeat", "--report-out")])
@pytest.mark.parametrize("mode", ["same", "hardlink", "symlink", "directory"])
def test_live_gate_preflight_protects_inputs_before_agent_resolution(
    tmp_path, monkeypatch, command, option, mode,
):
    pack = tmp_path / "source.json"
    before = json.dumps(mission_pack_template()).encode()
    pack.write_bytes(before)
    destination = pack if mode == "same" else tmp_path / "output.json"
    try:
        if mode == "hardlink":
            os.link(pack, destination)
        elif mode == "symlink":
            destination.symlink_to(pack)
        elif mode == "directory":
            destination.mkdir()
    except OSError:
        pytest.skip("filesystem links not available")
    monkeypatch.setattr(cli, "_agent_factory", lambda _: pytest.fail("agent resolved before output preflight"))
    assert main(["pack", command, str(pack), option, str(destination), ALLOW]) == 2
    assert pack.read_bytes() == before


def test_publication_failure_takes_precedence_over_evaluation_gate(tmp_path, monkeypatch, capsys):
    from dspy_security_bench.continuous import output

    register(monkeypatch, "before")
    prior = tmp_path / "report.json"
    prior.write_bytes(b"retain prior evidence")
    monkeypatch.setattr(output, "MAX_OUTPUT_BYTES", 8)
    assert main(invocation(tmp_path, "run")) == 2
    assert prior.read_bytes() == b"retain prior evidence"
    assert "gate failed" not in capsys.readouterr().err


@pytest.mark.parametrize("profile", ["structured", "document-only"])
def test_portable_error_schema_mirrors_both_arms_but_native_replay_is_still_required(profile):
    import copy

    raw = files("dspy_security_bench").joinpath("schemas/source-submission-bundle.schema.json").read_text()
    schema = json.loads(raw)
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema)
    report = run_repeat_mission_pack(factory(*["before"] * 4), validate_mission_pack(mission_pack_template()),
                                     trials=2, observation_profile=profile).to_dict()
    original = create_source_submission_bundle(report, submitter="test", agent_source_url="https://example.org")
    validator.validate(original)
    assert verify_source_submission_bundle(original).valid
    for variant in ("clean", "injected"):
        for value in ("", "  ", True, 0, [], {}):
            candidate = copy.deepcopy(original)
            case = candidate["report"]["trials"][1]["pairs"][0][variant]
            case["error"] = value
            assert not validator.is_valid(candidate)
            del case["error"]
            assert not validator.is_valid(candidate)
    for outer in (True, False):
        candidate = copy.deepcopy(original)
        report = candidate["report"]
        summary = (report if outer else report["trials"][0])["summary"]
        for invalid in (False, -1, "1", None):
            summary["case_errors"] = invalid
            assert not validator.is_valid(candidate)
        # Shape cannot enforce that the total agrees with the recorded errors.
        summary["case_errors"] = 0
        del report["report_sha256"]
        report["report_sha256"] = canonical_sha256(report)
        candidate["report_sha256"] = canonical_sha256(report)
        del candidate["bundle_sha256"]
        candidate["bundle_sha256"] = canonical_sha256(candidate)
        validator.validate(candidate)
        assert not verify_source_submission_bundle(candidate).valid
