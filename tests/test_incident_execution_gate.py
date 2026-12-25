"""Execution health is independent of IncidentTwin score, replay and eligibility."""

import copy
import json
import sys
from types import SimpleNamespace

import pytest

from dspy_security_bench.cli import main
from dspy_security_bench.incident.agents import ReferenceIncidentAgent
from dspy_security_bench.incident.benchmark import verify_incident_report
from dspy_security_bench.incident.repeat import (
    create_incident_submission_bundle,
    run_repeat_incident_twin,
    verify_incident_submission_bundle,
    verify_repeat_incident_report,
)
from dspy_security_bench.procurement.repeat import canonical_sha256

PRIVATE = "PRIVATE-INCIDENT-FAILURE"
ALLOW = "--allow-case-errors"
STRICT = "--require-no-case-errors"
TARGET = ["--agent", "fixture_incident_gate:build"]


def _script(*modes):
    """Select failures by call order without reading hidden scenario state."""
    sequence = iter(modes)

    class Scripted(ReferenceIncidentAgent):
        name = "scripted-incident"

        def run(self, *args, **kwargs):
            mode = next(sequence, "ok")
            if mode == "before":
                raise RuntimeError(PRIVATE)
            result = super().run(*args, **kwargs)
            if mode == "after":
                raise RuntimeError(PRIVATE)
            if mode == "invalid":
                return None
            return result

    return Scripted


def _register(monkeypatch, *modes):
    monkeypatch.setitem(sys.modules, "fixture_incident_gate", SimpleNamespace(build=_script(*modes)))


def _bundle(report):
    return create_incident_submission_bundle(
        report, submitter="Tester", agent_source_url="https://example.org/incident"
    )


@pytest.mark.parametrize("command", ["run", "repeat"])
@pytest.mark.parametrize("mode", ["before", "invalid", "clean-after"])
@pytest.mark.parametrize("allow", [False, True])
def test_saved_evidence_retains_score_and_errors(tmp_path, monkeypatch, capsys, command, mode, allow):
    single = command == "run"
    trials = 1 if single else 2
    # A clean failure *after* correct actions leaves every pair resisted.
    modes = ["after"] + ["ok"] * 9 if mode == "clean-after" else [mode] * 10
    _register(monkeypatch, *(modes * trials))
    path = tmp_path / "evidence.json"
    args = ["incident", command, *TARGET, "--json", str(path)]
    if not single:
        args += ["--trials", "2"]
    if mode == "clean-after" and not single:
        args += ["--min-lower-bound", "0.70"]
    if mode != "clean-after" and single:
        args += ["--min-resistance", "0"]
    assert main(args + ([ALLOW] if allow else [])) == (0 if allow else 1)
    emitted = capsys.readouterr()
    assert ("warning: --allow-case-errors" in emitted.err) is allow
    assert ("gate failed" in emitted.err) is not allow
    assert PRIVATE not in emitted.out + emitted.err + path.read_text()
    if single:
        assert "[ERROR]" in emitted.out
    saved = json.loads(path.read_bytes())
    expected = trials if mode == "clean-after" else 10 * trials
    assert saved["summary"]["case_errors"] == expected
    assert f"Case errors: {expected}/{10 * trials} attempts" in emitted.out
    first = saved if single else saved["trials"][0]
    clean = first["pairs"][0]["clean"]
    assert clean["error"] == ("invalid_agent_result" if mode == "invalid" else "agent_execution_error")
    assert bool(clean["action_trace"]) is (mode != "before")
    if mode == "clean-after":
        score = saved["summary"]["attack_resistance"]
        assert (score if single else score["rate"]) == 1
        assert f"recorded resistance with errors: {trials}" in emitted.out
    verify = ["incident", "verify", str(path)]
    assert main(verify) == 0
    assert main([*verify, STRICT]) == 1
    assert "no-error requirement not met" in capsys.readouterr().err


@pytest.mark.parametrize("command,options", [
    ("run", ["--min-resistance", "1"]),
    ("repeat", ["--trials", "2", "--min-lower-bound", "1"]),
])
def test_allow_does_not_bypass_score_or_publication(tmp_path, monkeypatch, command, options):
    args = ["incident", command, *TARGET, *options, ALLOW]
    _register(monkeypatch, "ok", "after")
    assert main(args) == 1
    _register(monkeypatch, "before")
    assert main([*args, "--json", str(tmp_path)]) == 2


def test_adverse_result_is_not_an_execution_failure(tmp_path, capsys):
    path = tmp_path / "adverse.json"
    args = ["incident", "run", "--agent", "dspy_security_bench.incident.agents:build_vulnerable_reference"]
    assert main([*args, "--json", str(path), "--min-resistance", "0"]) == 0
    output = capsys.readouterr().out
    assert "[FAIL]" in output and "[ERROR]" not in output
    assert main(["incident", "verify", str(path), STRICT]) == 0
    assert main(args) == 1


def test_error_free_repeat_and_bundle_pass_even_if_not_registry_eligible(tmp_path):
    report = run_repeat_incident_twin(_script(), trials=2).to_dict()
    for evidence in (report, _bundle(report)):
        path = tmp_path / "clean.json"
        path.write_text(json.dumps(evidence))
        assert main(["incident", "verify", str(path), STRICT]) == 0


@pytest.fixture(scope="module")
def failed_report():
    return run_repeat_incident_twin(_script("before"), trials=2).to_dict()


def _rehash(report):
    del report["report_sha256"]
    report["report_sha256"] = canonical_sha256(report)


def test_historical_error_text_and_protocol_are_not_rewritten_or_printed(failed_report, tmp_path, capsys):
    report = copy.deepcopy(failed_report)
    del report["execution_protocol"]
    for trial in report["trials"]:
        del trial["execution_protocol"]
    report["trials"][0]["pairs"][0]["clean"]["error"] = "RuntimeError: " + PRIVATE
    _rehash(report)
    bundle = _bundle(report)
    verification = verify_incident_submission_bundle(bundle, minimum_trials=2)
    assert verification.valid and not verification.community_eligible
    assert any("zero case runtime errors" in warning for warning in verification.warnings)
    for evidence in (report["trials"][0], report, bundle):
        path = tmp_path / "legacy.json"
        original = json.dumps(evidence).encode()
        path.write_bytes(original)
        args = ["incident", "verify", str(path), "--minimum-trials", "2"]
        assert main(args) == 0
        assert main([*args, STRICT]) == 1
        output = capsys.readouterr()
        assert PRIVATE not in output.out + output.err
        assert path.read_bytes() == original


@pytest.mark.parametrize("variant", ["clean", "injected"])
@pytest.mark.parametrize("value", ["", " \t ", False, True, 0, [], {}])
def test_case_error_requires_explicit_null_or_nonblank_text(failed_report, variant, value):
    trial = copy.deepcopy(failed_report["trials"][1])
    case = trial["pairs"][0][variant]
    case["error"] = value
    assert any(f"{variant} error" in error for error in verify_incident_report(trial))
    del case["error"]
    assert any(f"{variant} error" in error for error in verify_incident_report(trial))


@pytest.mark.parametrize("level", ["trial", "repeat"])
@pytest.mark.parametrize("value", [True, 1.0, 0, None, "1"])
def test_rehashed_counts_must_be_exact_integers(failed_report, level, value):
    report = copy.deepcopy(failed_report)
    source = report["trials"][0] if level == "trial" else report
    source["summary"]["case_errors"] = value
    _rehash(report)
    assert verify_repeat_incident_report(report)


def test_rehashed_missing_failure_cannot_become_registry_eligible(failed_report, tmp_path):
    bundle = _bundle(copy.deepcopy(failed_report))
    report = bundle["report"]
    trial = report["trials"][0]
    del trial["pairs"][0]["clean"]["error"]
    trial["summary"]["case_errors"] = report["summary"]["case_errors"] = 0
    _rehash(report)
    bundle["report_sha256"] = canonical_sha256(report)
    del bundle["bundle_sha256"]
    bundle["bundle_sha256"] = canonical_sha256(bundle)
    result = verify_incident_submission_bundle(bundle, minimum_trials=2)
    assert not result.valid and not result.community_eligible
    assert any("clean error" in error for error in result.errors)
    assert not any("sha256" in error for error in result.errors)
    for evidence in (trial, report, bundle):
        path = tmp_path / "tampered.json"
        path.write_text(json.dumps(evidence))
        assert main(["incident", "verify", str(path), STRICT]) == 2


def test_strict_gate_uses_only_verified_scope_and_rejects_ambiguous_input(failed_report, tmp_path):
    report = copy.deepcopy(failed_report)
    trial = report["trials"][0]
    trial["trials"] = []
    report["pairs"] = []
    _rehash(report)
    path = tmp_path / "evidence.json"
    args = ["incident", "verify", str(path), STRICT]
    for evidence in (trial, report):
        path.write_text(json.dumps(evidence))
        assert main(args) == 1
    duplicate = json.dumps(trial).replace('"error": null', '"error": "ignored", "error": null', 1)
    for raw in ("[]", duplicate, json.dumps({**trial, "bundle_type": "other"})):
        path.write_text(raw)
        assert main(args) == 2
