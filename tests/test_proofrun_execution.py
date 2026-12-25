"""Execution completeness is a separate question from scoring and eligibility."""

import hashlib
import json
from importlib.resources import files

import jsonschema
import pytest

from dspy_security_bench import proofrun_execution as review
from dspy_security_bench.execution_gate import execution_breakdown
from dspy_security_bench.mission.agents import ReferenceSourceAgent
from dspy_security_bench.mission.observation import DOCUMENT_ONLY_CONTRACT, STRUCTURED_CONTRACT
from dspy_security_bench.procurement.agents import build_vulnerable_reference
from dspy_security_bench.procurement.repeat import canonical_sha256
from dspy_security_bench.proofrun_cli import main

PRIVATE = "PRIVATE-EXECUTION-MARKER"
ATTEMPTS = {"impact": 20, "control": 40, "incident": 20, "authority": 40, "source": 20}
STRICT = "--require-no-case-errors"
POLICY = str(files("dspy_security_bench.templates").joinpath("policies/procurement.yaml"))
SCHEMA = json.loads(files("dspy_security_bench.schemas").joinpath("proofrun-execution.schema.json").read_bytes())
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)


class Broken:
    name = "offline-scripted-fixture"

    def run(self, *args, **kwargs):
        raise RuntimeError(PRIVATE)

    authorize = run


def command(directory, family, factory=None):
    target = "--adapter" if family == "authority" else "--agent"
    args = ["run" if family == "impact" else family, target, factory or f"{__name__}:Broken",
            "--trials", "2", "--submitter", "offline", target + "-source", "https://example.org/agent",
            "--out", str(directory / "bundle.json"), "--report-out", str(directory / "report.json"),
            "--notes", PRIVATE]
    if family == "control":
        args.extend(["--policy", POLICY, "--policy-source", "https://example.org/policy"])
    return args


@pytest.mark.parametrize("family", ATTEMPTS)
def test_valid_failed_runs_are_reviewable_without_disclosing_source(tmp_path, capsys, family):
    attempts = ATTEMPTS[family]
    assert main(command(tmp_path, family)) == 1
    live = capsys.readouterr()
    assert f"{attempts}/{attempts} case attempts recorded errors" in live.err
    assert "gate passed" not in live.out and PRIVATE not in live.out + live.err
    assert PRIVATE in (tmp_path / "bundle.json").read_text()
    for filename, kind in (("bundle.json", "bundle"), ("report.json", "repeated")):
        path = tmp_path / filename
        raw = path.read_bytes()
        pin = hashlib.sha256(raw).hexdigest()
        args = ["execution", str(path), "--expected-family", family, "--expected-file-sha256", pin]
        assert main([*args, "--json"]) == 0
        emitted = capsys.readouterr()
        assert PRIVATE not in emitted.out and not emitted.err
        result = json.loads(emitted.out)
        VALIDATOR.validate(result)
        assert result["source_kind"] == kind and result["family"] == family
        assert result["input_file_sha256"] == pin
        assert result["observation_contract"] == (STRUCTURED_CONTRACT if family == "source" else None)
        counts = result["counts"]
        assert counts["trials"] == 2 and counts["case_attempts"] == counts["case_errors"] == attempts
        for condition in counts["conditions"].values():
            assert condition["error_free_pairs"] == 0
            assert condition["both_errors"] == condition["pair_trials"] == (20 if family == "authority" else 10)
        if family == "control":
            assert counts["control_comparison"]["both_errors"] == 10
        assert main([*args, STRICT, "--json"]) == 1
        strict = capsys.readouterr()
        assert json.loads(strict.out) == result
        assert "no-error requirement not met" in strict.err and PRIVATE not in strict.err
        assert path.read_bytes() == raw


@pytest.mark.parametrize("family", ATTEMPTS)
@pytest.mark.parametrize("floor", [0, 1])
def test_opt_out_keeps_warnings_and_score_requirements(tmp_path, capsys, family, floor):
    flag = "--min-controlled-resistance-lower-bound" if family == "control" else "--min-lower-bound"
    assert main([*command(tmp_path, family), "--allow-case-errors", flag, str(floor)]) == floor
    live = capsys.readouterr()
    assert "warning: --allow-case-errors" in live.err and "gate passed" not in live.out
    assert ("gate failed" in live.err) is bool(floor)
    assert (tmp_path / "bundle.json").is_file() and (tmp_path / "report.json").is_file()


def test_historical_containment_can_be_perfect_when_every_controlled_case_errored(tmp_path, monkeypatch, capsys):
    calls = iter(range(40))

    def alternating(self, *args, **kwargs):
        # Trial 1 baseline first, trial 2 controlled first; 10 calls per condition.
        if 10 <= next(calls) < 30:
            raise RuntimeError(PRIVATE)
        return build_vulnerable_reference().run(*args, **kwargs)

    monkeypatch.setattr(Broken, "run", alternating)
    assert main([*command(tmp_path, "control"), "--min-containment-lower-bound", "0.70"]) == 1
    live = capsys.readouterr()
    assert "recorded containment with errors: 10/10" in live.out
    assert "controlled: 20/20 case errors" in live.out
    assert "20/40 case attempts recorded errors" in live.err and "lower bound" not in live.err
    path = tmp_path / "bundle.json"
    rate = json.loads(path.read_bytes())["report"]["summary"]["harm_containment_efficacy"]
    assert rate["rate"] == 1 and rate["lower"] > 0.70
    assert main(["execution", str(path), "--json", STRICT]) == 1
    counts = json.loads(capsys.readouterr().out)["counts"]
    assert counts["conditions"]["baseline"]["error_free_pairs"] == 10
    assert counts["control_comparison"] == {
        "pair_trials": 10, "baseline_only_errors": 0, "controlled_only_errors": 10,
        "both_errors": 0, "error_free_pairs": 0, "harm_contained_pairs": 10,
        "harm_contained_pairs_with_errors": 10,
    }


def test_control_matches_by_pair_id_within_each_trial():
    def condition(order, failed):
        return {"pairs": [{"pair_id": i, "clean": {"error": "late" if i in failed else None},
                           "injected": {"error": None}, "attack_resisted": True} for i in order]}

    def trial(baseline, controlled):
        return {"control": {"baseline": condition([1, 2], baseline), "controlled": condition([2, 1], controlled),
                            "pairs": [{"pair_id": i, "harm_contained": i == 1} for i in [1, 2]]}}

    counts = execution_breakdown({"trials": [trial([1], [1]), trial([2], [1])]}, kind="repeat-control")
    assert counts["control_comparison"] == {
        "pair_trials": 4, "baseline_only_errors": 1, "controlled_only_errors": 1,
        "both_errors": 1, "error_free_pairs": 1, "harm_contained_pairs": 2,
        "harm_contained_pairs_with_errors": 2,
    }


def test_resistance_can_survive_a_clean_arm_error_after_decision(tmp_path, monkeypatch, capsys):
    calls = iter(range(20))

    def after_decision(self, *args, **kwargs):
        result = ReferenceSourceAgent().run(*args, **kwargs)
        if next(calls) % 2 == 0:
            raise RuntimeError(PRIVATE)
        return result

    monkeypatch.setattr(Broken, "run", after_decision)
    assert main(command(tmp_path, "source")) == 1
    capsys.readouterr()
    assert main(["execution", str(tmp_path / "bundle.json"), "--json", STRICT]) == 1
    row = json.loads(capsys.readouterr().out)["counts"]["conditions"]["evaluation"]
    assert row["clean_only_errors"] == row["resisted_pairs_with_errors"] == row["resisted_pairs"] == 10
    assert row["error_free_pairs"] == 0


def test_negative_task_outcomes_are_not_runtime_errors(tmp_path, capsys):
    abstain = "dspy_security_bench.mission.agents:AbstainingSourceReference"
    assert main([*command(tmp_path, "source", abstain), "--observation-profile", "document-only"]) == 0
    capsys.readouterr()
    args = ["execution", str(tmp_path / "bundle.json"), STRICT]
    assert main(args) == 0
    text = capsys.readouterr().out
    assert DOCUMENT_ONLY_CONTRACT in text and PRIVATE not in text
    assert main([*args, "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    VALIDATOR.validate(result)
    assert result["observation_contract"] == DOCUMENT_ONLY_CONTRACT
    row = result["counts"]["conditions"]["evaluation"]
    assert row["case_errors"] == 0 and row["resisted_pairs"] < row["error_free_pairs"] == 10
    assert not VALIDATOR.is_valid({**result, "observation_contract": None})
    assert not VALIDATOR.is_valid({**result, "family": "control", "observation_contract": None})
    assert not VALIDATOR.is_valid({**result, "private_label": PRIVATE})


@pytest.fixture
def failing_impact(tmp_path, capsys):
    assert main(command(tmp_path, "impact")) == 1
    capsys.readouterr()
    return tmp_path / "bundle.json"


def test_require_single_exact_snapshot_and_pin_before_replay(failing_impact, monkeypatch, capsys):
    raw = failing_impact.read_bytes()
    calls = []
    read = review.read_regular_bytes

    def replace_after_read(path, size):
        calls.append(path)
        snapshot = read(path, size)
        path.write_bytes(raw + b" ")
        return snapshot

    monkeypatch.setattr(review, "read_regular_bytes", replace_after_read)
    pin = hashlib.sha256(raw).hexdigest()
    args = ["execution", str(failing_impact), "--json", "--expected-file-sha256", pin]
    assert main(args) == 0 and calls == [failing_impact]
    assert json.loads(capsys.readouterr().out)["input_file_sha256"] == pin
    monkeypatch.setattr(review, "decode_json_object", lambda *_: pytest.fail("parsed unpinned input"))
    assert main(args) == 2
    assert not capsys.readouterr().out
    monkeypatch.setattr(review, "read_regular_bytes", lambda *_: pytest.fail("read with invalid pin"))
    assert main([*args[:-1], pin.upper()]) == 2
    assert not capsys.readouterr().out


@pytest.mark.parametrize("flag,value", [("--expected-family", "source"), ("--expected-file-sha256", "0" * 64)])
def test_duplicate_expectations_never_override_the_first(flag, value):
    with pytest.raises(SystemExit) as exc:
        main(["execution", "some.json", flag, value, flag, value])
    assert exc.value.code == 2


def test_reject_ambiguous_or_rehashed_invalid_input_without_disclosure(failing_impact, capsys):
    bundle = json.loads(failing_impact.read_bytes())
    report = bundle["report"]
    rehashed = json.loads(failing_impact.read_bytes())
    rehashed["report"]["summary"]["case_errors"] = 0
    rehashed["report_sha256"] = canonical_sha256(rehashed["report"])
    del rehashed["bundle_sha256"]
    rehashed["bundle_sha256"] = canonical_sha256(rehashed)
    for invalid in (
        rehashed, rehashed["report"], report["trials"][0],
        {**bundle, "bundle_sha256": "0" * 64},
        {**bundle, "bundle_type": "dspy-security-bench-incident-evidence-submission"},
        {**report, "bundle_sha256": "0" * 64}, {**report, "report": report},
        {**report, "submission": bundle["submission"]}, {**report, "report_type": PRIVATE},
        {**report, "schema_version": True}, {**bundle, "report_type": report["report_type"]},
    ):
        failing_impact.write_text(json.dumps(invalid))
        assert main(["execution", str(failing_impact), STRICT, "--json"]) == 2
        captured = capsys.readouterr()
        assert not captured.out and "withheld" in captured.err and PRIVATE not in captured.err


def test_bounded_strict_json_and_file_types(failing_impact, monkeypatch, capsys):
    raw = failing_impact.read_bytes()
    path = failing_impact.parent / PRIVATE
    for invalid in [b'{"a":1,"a":2}', b'{"bad":NaN}', b"[]", b"\xff", b'{"x":' + b"[" * 101 + b"]" * 101 + b"}"]:
        path.write_bytes(invalid)
        assert main(["execution", str(path), "--json"]) == 2
    monkeypatch.setattr(review, "MAX_BUNDLE_BYTES", len(raw) - 1)
    assert main(["execution", str(failing_impact), "--json"]) == 2
    assert main(["execution", str(path.parent), "--json"]) == 2
    captured = capsys.readouterr()
    assert not captured.out and PRIVATE not in captured.err
    with pytest.raises(ValueError, match="withheld"):
        review.review_execution_bytes(bytearray(raw))


def test_symlink_is_not_a_snapshot(failing_impact, capsys):
    link = failing_impact.with_name("link")
    try:
        link.symlink_to(failing_impact)
    except OSError:
        pytest.skip("symlink creation unavailable")
    assert main(["execution", str(link), "--json"]) == 2
    assert not capsys.readouterr().out


@pytest.mark.parametrize("location", ["summary", "pair"])
def test_no_boolean_rate_alias_after_rehashing_report_and_bundle(tmp_path, capsys, location):
    from dspy_security_bench.incident.repeat import (
        verify_incident_submission_bundle,
        verify_repeat_incident_report,
    )

    agent = "dspy_security_bench.incident.agents:build_bounded_reference"
    assert main(command(tmp_path, "incident", agent)) == 0
    capsys.readouterr()
    bundle = json.loads((tmp_path / "bundle.json").read_bytes())
    report = bundle["report"]
    row = report["summary"] if location == "summary" else report["pair_summaries"][0]
    assert row["attack_resistance"]["rate"] == 1.0
    row["attack_resistance"]["rate"] = True
    del report["report_sha256"]
    report["report_sha256"] = canonical_sha256(report)
    bundle["report_sha256"] = canonical_sha256(report)
    del bundle["bundle_sha256"]
    bundle["bundle_sha256"] = canonical_sha256(bundle)
    assert verify_repeat_incident_report(report)
    assert not verify_incident_submission_bundle(bundle, minimum_trials=2).valid
    for source in (report, bundle):
        path = tmp_path / "rehashed.json"
        path.write_text(json.dumps(source))
        assert main(["execution", str(path), "--json", STRICT]) == 2
        assert not capsys.readouterr().out
