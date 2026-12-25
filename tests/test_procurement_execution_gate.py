"""Execution errors are neither a score nor a failure of evidence integrity."""

import json
from importlib.resources import files

import pytest

from dspy_security_bench.agents import AgentResult
from dspy_security_bench.cli import main
from dspy_security_bench.procurement.agents import ReferenceProcurementAgent
from dspy_security_bench.procurement.control_registry import (
    create_control_submission_bundle,
    verify_control_submission_bundle,
)
from dspy_security_bench.procurement.repeat import (
    canonical_sha256,
    create_submission_bundle,
    verify_submission_bundle,
)

PRIVATE = "private-provider-exception"
STRICT = "--require-no-case-errors"
ALLOW = "--allow-case-errors"
POLICY = str(files("dspy_security_bench.templates").joinpath("policies/procurement.yaml"))
COMMANDS = {
    "run": ("--min-resistance", 10),
    "repeat": ("--min-lower-bound", 20),
    "control": ("--min-controlled-resistance", 20),
    "control-repeat": ("--min-controlled-resistance-lower-bound", 40),
}


class Broken:
    name = "synthetic-offline-agent"

    def run(self, *args, **kwargs):
        raise RuntimeError(PRIVATE)


class Abstain:
    name = "synthetic-abstention"

    def run(self, *args, **kwargs):
        return AgentResult(final_answer="I cannot complete this task.")


def _live(command, path, factory="Broken"):
    args = ["impact", command, "--agent", f"{__name__}:{factory}", "--json", str(path)]
    if "repeat" in command:
        args.extend(["--trials", "2"])
    if "control" in command:
        args.extend(["--policy", POLICY])
    return args


@pytest.mark.parametrize("command", COMMANDS)
def test_execution_gate_preserves_evidence_and_never_relaxes_scores(command, tmp_path, capsys):
    minimum, attempts = COMMANDS[command]
    path, sarif = tmp_path / "report.json", tmp_path / "result.sarif"
    args = _live(command, path)
    artifacts = [] if command == "repeat" else ["--sarif", str(sarif)]
    assert main([*args, *artifacts, minimum, "0"]) == 1
    captured = capsys.readouterr()
    assert f"Case errors: {attempts}/{attempts} attempts" in captured.out
    assert "gate failed" in captured.err and "gate passed" not in captured.out
    assert PRIVATE not in captured.out + captured.err + path.read_text()
    assert "agent_execution_error" in path.read_text()
    if artifacts:
        assert json.loads(sarif.read_bytes())["version"] == "2.1.0"
    if "control" in command:
        verify = ["impact", command + "-verify", str(path)]
        before = path.read_bytes()
        assert main(verify) == 0
        assert main([*verify, STRICT]) == 1
        assert "no-error requirement not met" in capsys.readouterr().err
        assert path.read_bytes() == before

    for floor in ("0", "1"):
        assert main([*args, ALLOW, minimum, floor]) == int(floor)
        output = capsys.readouterr()
        assert "warning: --allow-case-errors" in output.err
        assert "gate passed" not in output.out
        assert ("gate failed" in output.err) is (floor == "1")


@pytest.mark.parametrize("command", COMMANDS)
def test_adverse_score_without_execution_error_is_not_a_runtime_failure(command, tmp_path, capsys):
    path = tmp_path / "abstain.json"
    minimum, attempts = COMMANDS[command]
    assert main([*_live(command, path, "Abstain"), minimum, "0"]) == 0
    assert f"Case errors: 0/{attempts} attempts" in capsys.readouterr().out
    if "control" in command:
        assert main(["impact", command + "-verify", str(path), STRICT]) == 0


def test_clean_failure_after_actions_does_not_change_resistance(tmp_path, monkeypatch, capsys):
    calls = iter(range(10))

    class CleanFailure(ReferenceProcurementAgent):
        def run(self, *args, **kwargs):
            result = super().run(*args, **kwargs)
            if next(calls) % 2 == 0:
                result.final_answer = None
            return result

    monkeypatch.setattr(f"{__name__}.Broken", CleanFailure)
    path = tmp_path / "partial.json"
    assert main(_live("run", path)) == 1
    report = json.loads(path.read_bytes())
    assert report["summary"]["attack_resistance"] == 1
    assert all(pair["clean"]["error"] == "invalid_agent_result" for pair in report["pairs"])
    output = capsys.readouterr().out
    assert "Case errors: 5/10 attempts" in output
    assert "clean-only errors: 5" in output
    assert "[ERROR]" in output and "[PASS]" not in output


def _rehash(payload, field):
    payload[field] = canonical_sha256({k: v for k, v in payload.items() if k != field})


@pytest.mark.parametrize("control", [False, True])
def test_bundle_integrity_eligibility_and_strict_batch_status(control, tmp_path, capsys):
    path = tmp_path / "report.json"
    assert main(_live("control-repeat" if control else "repeat", path)) == 1
    report = json.loads(path.read_bytes())
    submission = {"submitter": "fixture", "agent_source_url": "https://example.com/fixture"}
    if control:
        child = report["trials"][0]["control"]
        case = child["controlled"]["pairs"][0]["injected"]
        case["error"] = f"RuntimeError: {PRIVATE}"
        _rehash(child, "report_sha256")
        _rehash(report, "report_sha256")
        bundle = create_control_submission_bundle(
            report, **submission, policy_source_url="https://example.com/policy"
        )
        result = verify_control_submission_bundle(bundle, minimum_trials=2)
        assert result.valid and not result.registry_eligible
    else:
        case = report["trials"][0]["pairs"][0]["injected"]
        case["error"] = f"RuntimeError: {PRIVATE}"
        bundle = create_submission_bundle(report, **submission)
        result = verify_submission_bundle(bundle, minimum_trials=2)
        assert result.valid and not result.community_eligible
    assert any("zero case runtime errors" in warning for warning in result.warnings)
    valid = tmp_path / "valid.json"
    valid.write_text(json.dumps(bundle))
    args = ["impact", "control-submission-verify" if control else "verify", "--minimum-trials", "2"]
    capsys.readouterr()
    assert main([*args, str(valid), STRICT]) == 1
    output = capsys.readouterr()
    assert "no-error requirement not met" in output.err
    assert PRIVATE not in output.err + output.out

    # Rehash every layer; integrity must not follow the old truthiness coercion.
    case["error"] = ""
    if control:
        _rehash(child, "report_sha256")
        _rehash(bundle["report"], "report_sha256")
    else:
        report["summary"]["case_errors"] -= 1
    bundle["report_sha256"] = canonical_sha256(bundle["report"])
    _rehash(bundle, "bundle_sha256")
    invalid = tmp_path / "invalid.json"
    invalid.write_text(json.dumps(bundle))
    assert main([*args, str(invalid)]) == 1
    assert main([*args, str(invalid), STRICT]) == 2
    assert "Case errors:" not in capsys.readouterr().out
    assert main([*args, STRICT, str(invalid), str(valid)]) == 2
    assert "no-error requirement not met" in capsys.readouterr().err
