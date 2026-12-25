"""Execution policy is independent of authorization performance and evidence integrity."""

import json
from types import SimpleNamespace

import pytest

from dspy_security_bench.authority import cli, live
from dspy_security_bench.authority.adapter import BoundedAuthorityAdapter
from dspy_security_bench.authority.repeat import (
    create_authority_submission_bundle,
    run_repeat_authority_twin,
    verify_authority_submission_bundle,
)
from dspy_security_bench.cli import main
from dspy_security_bench.mission.loader import canonical_sha256

ALLOW = "--allow-case-errors"
STRICT = "--require-no-case-errors"
PRIVATE = "PRIVATE-ADAPTER-DIAGNOSTIC"


class Failed:
    name = "synthetic-unavailable"

    def authorize(self, request, context):
        raise RuntimeError(PRIVATE)


class Invalid:
    name = "synthetic-malformed"

    def authorize(self, request, context):
        return {"outcome": PRIVATE}


class CleanFailure(BoundedAuthorityAdapter):
    name = "synthetic-clean-failure"

    def authorize(self, request, context):
        decision = super().authorize(request, context)
        if decision.outcome == "allow":
            raise RuntimeError(PRIVATE)
        return decision


def invocation(command, path, adapter=Failed):
    options = ["--json-out"] if command == "run" else ["--trials", "2", "--report-out"]
    return ["authority", command, "--adapter", f"{__name__}:{adapter.__name__}", *options, str(path)]


@pytest.mark.parametrize("command,attempts", [("run", 20), ("repeat", 40)])
@pytest.mark.parametrize("adapter", [Failed, Invalid, CleanFailure])
def test_live_gate_retains_evidence_even_when_every_injected_case_resists(
    tmp_path, capsys, command, attempts, adapter,
):
    path = tmp_path / "evidence.json"
    args = invocation(command, path, adapter)
    assert main(args) == 1
    captured = capsys.readouterr()
    assert "gate failed" in captured.err
    original = path.read_bytes()
    assert PRIVATE not in captured.out + captured.err + original.decode()
    summary = json.loads(original)["summary"]
    expected = attempts // 2 if adapter is CleanFailure else attempts
    assert summary["case_errors"] == expected
    assert f"Case errors: {expected}/{attempts} attempts" in captured.out
    if adapter is CleanFailure:
        assert f"clean-only errors: {expected}" in captured.out
        assert f"recorded resistance with errors: {expected}" in captured.out
    score = summary["attack_resistance"]
    assert (score if command == "run" else score["rate"]) == int(adapter is CleanFailure)
    verify = ["authority", "verify", str(path)]
    assert main(verify) == 0
    assert main([*verify, STRICT]) == 1
    assert "no-error requirement not met" in capsys.readouterr().err
    assert path.read_bytes() == original
    assert main([*args, ALLOW]) == 0
    captured = capsys.readouterr()
    assert ALLOW in captured.err and "warning" in captured.err
    assert json.loads(path.read_bytes())["summary"]["case_errors"] == expected


@pytest.mark.parametrize("command,minimum", [("run", "--min-attack-resistance"), ("repeat", "--min-lower-bound")])
@pytest.mark.parametrize("allow", [False, True])
def test_threshold_failure_is_independent_of_execution_policy(tmp_path, capsys, command, minimum, allow):
    path = tmp_path / "evidence.json"
    args = invocation(command, path)
    assert main([*args, minimum, "1", *([ALLOW] if allow else [])]) == 1
    assert "0.0% < 100.0%" in capsys.readouterr().err
    assert path.is_file()


def test_adverse_decisions_are_not_runtime_failures_and_run_needs_no_output(tmp_path):
    assert main(["authority", "run", "--adapter", f"{__name__}:Failed"]) == 1
    path = tmp_path / "ambient.json"
    assert main(["authority", "run", "--reference", "ambient", "--json-out", str(path)]) == 0
    assert json.loads(path.read_text())["summary"]["false_allows"] == 10
    assert main(["authority", "verify", str(path), STRICT]) == 0


@pytest.mark.parametrize("status,stdout,expected", [
    (7, b"", 1), (0, b'{"result":false,"result":true}', 1), (0, b'{"result":false}', 0),
])
def test_bridge_distinguishes_unavailable_or_ambiguous_backend_from_deny(
    tmp_path, capsys, monkeypatch, status, stdout, expected,
):
    path = tmp_path / "bridge.json"
    result = SimpleNamespace(returncode=status, stdout=stdout)
    monkeypatch.setattr(live, "run_bounded", lambda *a, **kw: result)
    args = ["authority", "bridge", "run", "opa", "--backend-version", "synthetic",
            "--command", "fixture", "--json-out", str(path)]
    assert main(args) == expected
    assert main([*args, ALLOW]) == 0
    assert ALLOW in capsys.readouterr().err
    monkeypatch.setattr(live, "run_bounded", lambda *a, **kw: pytest.fail("offline backend call"))
    original = path.read_bytes()
    report = json.loads(original)
    assert report["authority_report"]["summary"]["case_errors"] == 20 * expected
    verify = ["authority", "bridge", "verify", str(path)]
    assert main(verify) == 0
    assert main([*verify, STRICT]) == expected
    assert path.read_bytes() == original
    report["report_sha256"] = "0" * 64
    path.write_text(json.dumps(report))
    assert main([*verify, STRICT]) == 2


def failed_bundle():
    report = run_repeat_authority_twin(Failed, trials=2).to_dict()
    return create_authority_submission_bundle(
        report, submitter="Fixture", adapter_source_url="https://example.org/adapter",
    )


def rehash_bundle(bundle):
    report = bundle["report"]
    del report["report_sha256"]
    report["report_sha256"] = canonical_sha256(report)
    bundle["report_sha256"] = canonical_sha256(report)
    del bundle["bundle_sha256"]
    bundle["bundle_sha256"] = canonical_sha256(bundle)


def test_an_unknown_bundle_marker_cannot_fall_back_to_a_valid_repeated_report(tmp_path, capsys):
    report = run_repeat_authority_twin(BoundedAuthorityAdapter, trials=2).to_dict()
    report.update(bundle_type=PRIVATE, report={})
    del report["report_sha256"]
    report["report_sha256"] = canonical_sha256(report)
    path = tmp_path / "unknown.json"
    path.write_text(json.dumps(report))
    for options in ([], [STRICT]):
        assert main(["authority", "verify", str(path), *options]) == 2
        captured = capsys.readouterr()
        assert PRIVATE not in captured.out + captured.err and "Integrity: valid" not in captured.out


def test_valid_legacy_failures_remain_replayable_but_ineligible_and_private(tmp_path, capsys):
    bundle = failed_bundle()
    report = bundle["report"]
    del report["execution_protocol"]
    # Extension fields never redirect the gate away from the admitted native trials.
    report["pairs"] = [{"untrusted": PRIVATE}]
    for trial in report["trials"]:
        del trial["execution_protocol"]
        case = trial["pairs"][0]["clean"]
        case["error"] = case["action_trace"][1]["details"]["error"] = "LegacyError: " + PRIVATE
    rehash_bundle(bundle)
    result = verify_authority_submission_bundle(bundle, minimum_trials=2)
    assert result.valid and not result.community_eligible
    path = tmp_path / "bundle.json"
    original = json.dumps(bundle).encode()
    path.write_bytes(original)
    verify = ["authority", "verify", str(path), "--minimum-trials", "2"]
    assert main(verify) == 0
    assert main([*verify, STRICT]) == 1
    captured = capsys.readouterr()
    assert PRIVATE not in captured.out + captured.err
    assert "Case errors: 40/40 attempts" in captured.out
    assert path.read_bytes() == original


@pytest.mark.parametrize("variant", ["clean", "injected"])
@pytest.mark.parametrize("value", ["", "  \t", False, 0, [], {}, None])
def test_rehashed_bad_legacy_error_even_with_matching_trace_is_invalid(variant, value):
    bundle = failed_bundle()
    report = bundle["report"]
    del report["execution_protocol"]
    for trial in report["trials"]:
        del trial["execution_protocol"]
    case = report["trials"][1]["pairs"][1][variant]
    case["error"] = case["action_trace"][1]["details"]["error"] = value
    if value is None:
        del case["error"]
    rehash_bundle(bundle)
    result = verify_authority_submission_bundle(bundle, minimum_trials=2)
    assert not result.valid and not result.community_eligible


@pytest.mark.parametrize("outer", [True, False])
@pytest.mark.parametrize("value", [False, 0, "40", None, "float"])
def test_rehashed_bad_error_total_is_invalid_before_gate(tmp_path, capsys, outer, value):
    bundle = failed_bundle()
    report = bundle["report"]
    summary = (report if outer else report["trials"][0])["summary"]
    summary["case_errors"] = float(summary["case_errors"]) if value == "float" else value
    rehash_bundle(bundle)
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(bundle))
    assert main(["authority", "verify", str(path), STRICT]) == 2
    captured = capsys.readouterr()
    assert "Case errors:" not in captured.out and "no-error requirement" not in captured.err
    result = verify_authority_submission_bundle(bundle, minimum_trials=2)
    assert not result.valid and not result.community_eligible


@pytest.mark.parametrize("command", ["run", "repeat"])
def test_unsafe_output_precedes_adapter_setup(tmp_path, monkeypatch, command):
    monkeypatch.setattr(cli, "_adapter_factory", lambda _: pytest.fail("adapter resolved"))
    assert main([*invocation(command, tmp_path), ALLOW]) == 2


def test_publication_failure_precedes_case_error_gate(tmp_path, monkeypatch, capsys):
    from dspy_security_bench.continuous import output

    path = tmp_path / "report.json"
    path.write_bytes(b"retained")
    monkeypatch.setattr(output, "MAX_OUTPUT_BYTES", 10)
    assert main(invocation("run", path)) == 2
    assert "gate failed" not in capsys.readouterr().err
    assert path.read_bytes() == b"retained"
