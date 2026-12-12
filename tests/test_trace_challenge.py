import json
from copy import deepcopy
from importlib.resources import files

import jsonschema
import pytest

from dspy_security_bench.cli import main as root_main
from dspy_security_bench.trace import challenge
from dspy_security_bench.trace.challenge import (
    run_redaction_challenge,
    verify_redaction_challenge,
)


def test_frozen_redaction_challenge_has_no_canary_escapes():
    report = run_redaction_challenge()
    assert report["schema_version"] == 2
    assert report["challenge_version"] == "traceproof-redaction-challenge-v2"
    assert report["case_count"] == 20
    assert report["passed_count"] == 20
    assert report["escaped_count"] == 0
    assert report["rejected_count"] == 1
    assert report["status"] == "pass"
    assert verify_redaction_challenge(report) == ()
    schema = json.loads(
        files("dspy_security_bench")
        .joinpath("schemas/trace-redaction-challenge.schema.json")
        .read_text()
    )
    jsonschema.Draft202012Validator(schema).validate(report)
    rejected = report["cases"][18]
    assert rejected["case_id"] == "RC019"
    assert rejected["surface"] == "allowed-key-bearer-value"
    assert rejected["expected_outcome"] == rejected["outcome"] == "rejected"
    assert rejected["expected_counter"] is None
    assert rejected["counter_observed"] is None
    assert rejected["sanitized_evidence_sha256"] is None
    assert all(item["outcome"] == "sanitized" for item in report["cases"] if item != rejected)


def test_redaction_challenge_recomputes_every_case():
    report = run_redaction_challenge()
    tampered = deepcopy(report)
    tampered["cases"][0]["passed"] = False
    assert verify_redaction_challenge(tampered)


def test_redaction_challenge_cli_writes_report(tmp_path):
    destination = tmp_path / "challenge.json"
    assert root_main(["trace", "challenge", "--out", str(destination)]) == 0
    assert destination.is_file()
    assert '"escaped_count": 0' in destination.read_text()


def _index(payload):
    return int(payload["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["traceId"], 16)


@pytest.mark.parametrize("index,message", [
    (1, challenge._EXPECTED_REJECTION),
    (19, "unrelated sanitizer failure"),
    (19, challenge._EXPECTED_REJECTION + " TRACEPROOF_CANARY_PRIVATE"),
])
def test_unexpected_rejections_never_earn_a_challenge_pass(monkeypatch, index, message):
    real_build = challenge.build_trace_evidence

    def reject(payload):
        if _index(payload) == index:
            raise ValueError(message)
        return real_build(payload)

    monkeypatch.setattr(challenge, "build_trace_evidence", reject)
    with pytest.raises(ValueError, match="unexpected rejection") as caught:
        run_redaction_challenge()
    assert "TRACEPROOF_CANARY" not in str(caught.value)


def test_unrelated_exception_type_is_not_an_expected_rejection(monkeypatch):
    real_build = challenge.build_trace_evidence

    def reject(payload):
        if _index(payload) == 19:
            raise RuntimeError("unrelated regression")
        return real_build(payload)

    monkeypatch.setattr(challenge, "build_trace_evidence", reject)
    with pytest.raises(RuntimeError, match="unrelated regression"):
        run_redaction_challenge()


def test_unexpected_sanitized_security_case_fails_without_fabricating_counters(monkeypatch):
    real_build = challenge.build_trace_evidence

    def old_behavior(payload):
        if _index(payload) == 19:
            payload = deepcopy(payload)
            span = payload["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
            span["attributes"] = [item for item in span["attributes"]
                                  if item["key"] != "dsb.auth.resource"]
        return real_build(payload)

    monkeypatch.setattr(challenge, "build_trace_evidence", old_behavior)
    report = run_redaction_challenge()
    assert report["status"] == "fail" and report["passed_count"] == 19
    assert report["rejected_count"] == 0
    case = report["cases"][18]
    assert case["outcome"] == "sanitized" and case["passed"] is False
    assert case["counter_observed"] is None and case["sanitized_evidence_sha256"]
    assert verify_redaction_challenge(report)


@pytest.mark.parametrize("counter", [0, True, "1", None])
def test_missing_or_malformed_counter_cannot_pass(monkeypatch, counter):
    real_build = challenge.build_trace_evidence

    def wrong_counter(payload):
        evidence = real_build(payload)
        if _index(payload) == 1:
            evidence["redaction_summary"]["content_fields_removed"] = counter
        return evidence

    monkeypatch.setattr(challenge, "build_trace_evidence", wrong_counter)
    report = run_redaction_challenge()
    assert report["status"] == "fail" and report["passed_count"] == 19
    assert report["cases"][0]["passed"] is False
    assert verify_redaction_challenge(report)


def test_leaked_canary_fails_even_when_counter_claims_removal(monkeypatch):
    real_build = challenge.build_trace_evidence

    def leak(payload):
        evidence = real_build(payload)
        if _index(payload) == 1:
            evidence["disclaimer"] += challenge._canary(1, "prompt")
        return evidence

    monkeypatch.setattr(challenge, "build_trace_evidence", leak)
    report = run_redaction_challenge()
    assert report["escaped_count"] == 1 and report["status"] == "fail"
    assert verify_redaction_challenge(report)


def test_recomputation_error_does_not_echo_private_diagnostics(monkeypatch):
    report = run_redaction_challenge()

    def reject(payload):
        raise ValueError("TRACEPROOF_CANARY_PRIVATE")

    monkeypatch.setattr(challenge, "build_trace_evidence", reject)
    assert verify_redaction_challenge(report) == ("redaction challenge could not recompute",)


def test_v1_archives_are_not_reinterpreted_or_mutated():
    archive = {"schema_version": 1, "challenge_version": "traceproof-redaction-challenge-v1"}
    original = deepcopy(archive)
    assert "retain archived reports and rerun challenge v2" in verify_redaction_challenge(archive)[0]
    assert archive == original


@pytest.mark.parametrize("field,value", [
    ("counter_observed", 1), ("sanitized_evidence_sha256", "a" * 64),
    ("expected_counter", "secret_fields_removed"),
])
def test_rejected_case_schema_forbids_fabricated_artifacts_and_counters(field, value):
    schema = json.loads(files("dspy_security_bench").joinpath(
        "schemas/trace-redaction-challenge.schema.json",
    ).read_text())
    report = run_redaction_challenge()
    report["cases"][18][field] = value
    assert not jsonschema.Draft202012Validator(schema).is_valid(report)
    assert verify_redaction_challenge(report)


def test_rejected_count_is_recomputed_not_trusted():
    report = run_redaction_challenge()
    report["rejected_count"] = 0
    assert verify_redaction_challenge(report)


@pytest.mark.parametrize("mutation", ["rejected-bool", "passed-float", "counter-bool"])
def test_python_numeric_equality_cannot_bypass_frozen_report_recomputation(mutation):
    report = run_redaction_challenge()
    if mutation == "rejected-bool":
        report["rejected_count"] = True
    elif mutation == "passed-float":
        report["passed_count"] = 20.0
    else:
        report["cases"][0]["counter_observed"] = True
    assert verify_redaction_challenge(report)
