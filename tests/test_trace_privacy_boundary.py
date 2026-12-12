"""Self-hashed evidence must still satisfy its declared redaction boundary."""

import json
from copy import deepcopy
from importlib.resources import files

import jsonschema
import pytest
import yaml

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.trace import cli, proof
from dspy_security_bench.trace.evidence import (
    build_trace_submission_bundle,
    verify_trace_submission_bundle,
)

SECRET = "sk-synthetictracecanary12345"


def rehash(payload, field):
    payload.pop(field, None)
    payload[field] = canonical_sha256(payload)


def evidence():
    return proof.build_trace_evidence(proof.demo_otlp_payload())


@pytest.mark.parametrize("surface", ["attributes", "resource", "event"])
@pytest.mark.parametrize("key,value", [
    ("gen_ai.prompt", "PRIVATE"), ("http.authorization", "PRIVATE"),
    ("unknown.field", "PRIVATE"), ("user.id", "PRIVATE"),
    ("user.id", "sha256:INVALID"), ("gen_ai.agent.name", "Bearer " + SECRET),
    ("gen_ai.agent.name", {"content": "PRIVATE"}), ("gen_ai.agent.name", [0] * 65),
    ("gen_ai.agent.name", "x" * 513), ("gen_ai.agent.name", [["x" * 513]]),
    (" Gen_AI.Prompt ", "PRIVATE"),
], ids=["prompt", "credential-key", "unapproved", "plain-identity", "bad-pseudonym",
        "secret-value", "object", "long-array", "long-text", "nested-long-text", "case-content-key"])
def test_rehashed_attribute_violations_fail_on_every_surface(surface, key, value):
    payload = evidence()
    span = payload["spans"][0]
    if surface == "event":
        span["events"] = [{"name": "tool.synthetic", "attributes": {key: value}}]
    else:
        span[surface][key] = value
    rehash(payload, "evidence_sha256")
    errors = proof.verify_trace_evidence(payload)
    assert errors and not any("sha256 does not match" in item for item in errors)
    assert "PRIVATE" not in " ".join(errors) and SECRET not in " ".join(errors)
    with pytest.raises(ValueError):
        proof.analyze_trace_evidence(payload)


@pytest.mark.parametrize("field,value", [
    ("kind", 3), ("kind", True), ("kind", "PRIVATE"), ("kind", {}),
    ("status", 1), ("status", True), ("status", "PRIVATE"),
    ("start_time_unix_nano", True), ("start_time_unix_nano", 1.0),
    ("start_time_unix_nano", -1), ("start_time_unix_nano", 2**64),
    ("duration_ms", True), ("duration_ms", "1"), ("duration_ms", -1),
    ("duration_ms", 2**64), ("scope", None), ("scope", ["PRIVATE"]),
    ("scope", "two words"), ("scope", "x" * 129), ("scope", SECRET),
    ("name", "PRIVATE"), ("name", "Bearer " + SECRET),
    ("events", None), ("events", {}), ("events", [None]),
    ("events", [{"name": "tool.synthetic", "attributes": {}, "prompt": "PRIVATE"}]),
    ("events", [{"name": "PRIVATE", "attributes": {}}]),
    ("events", [{"name": "tool." + "x" * 128, "attributes": {}}]),
    ("events", [{"name": "tool." + SECRET, "attributes": {}}]),
    ("events", [{"name": "event", "attributes": {}}] * 65),
], ids=lambda value: str(value)[:45])
def test_rehashed_span_and_event_shapes_are_not_permissive(field, value):
    payload = evidence()
    payload["spans"][0][field] = value
    rehash(payload, "evidence_sha256")
    assert proof.verify_trace_evidence(payload)


@pytest.mark.parametrize("field", ["duration_ms", "attributes", "events"])
@pytest.mark.parametrize("invalid", [float("nan"), float("inf")])
def test_noncanonical_library_values_return_errors(field, invalid):
    payload = evidence()
    payload["spans"][0][field] = invalid if field == "duration_ms" else {"bad": invalid}
    assert proof.verify_trace_evidence(payload)


def test_cyclic_library_span_returns_errors():
    payload = evidence()
    payload["spans"][0]["events"] = [payload["spans"][0]]
    assert proof.verify_trace_evidence(payload)


@pytest.mark.parametrize("field", ["max_spans", "max_attributes_per_span"])
def test_saved_evidence_obeys_its_own_policy_counts(field):
    payload = evidence()
    if field == "max_spans":
        payload["spans"] *= 2
        payload["span_count"] = 2
    payload["policy"][field] = 1
    payload["policy_sha256"] = canonical_sha256(payload["policy"])
    rehash(payload, "evidence_sha256")
    assert proof.verify_trace_evidence(payload)


@pytest.mark.parametrize("keep_names", [False, True])
@pytest.mark.parametrize("limit", [1, 4, 512])
def test_producer_truncation_marker_fits_the_declared_limit(tmp_path, keep_names, limit):
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump({"max_value_chars": limit, "keep_span_names": keep_names}), encoding="utf-8")
    raw = {"spans": [{"traceId": "a" * 32, "spanId": "b" * 16, "name": "x" * 600,
                       "attributes": {"gen_ai.agent.name": "x" * 600}}]}
    payload = proof.build_trace_evidence(raw, policy_path=path)
    span = payload["spans"][0]
    assert span["attributes"]["gen_ai.agent.name"] == "x" * (limit - 1) + "…"
    assert span["name"] == ("x" * (limit - 1) + "…" if keep_names else "agent.operation")
    assert proof.verify_trace_evidence(payload) == ()


@pytest.mark.parametrize("limit", [1, 4, 512])
def test_secret_shaped_metadata_is_removed_before_truncation(tmp_path, limit):
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump({"keep_span_names": True, "max_value_chars": limit}), encoding="utf-8")
    raw = {"scope": {"name": SECRET}, "spans": [{"traceId": "a" * 32, "spanId": "b" * 16,
            "name": SECRET, "events": [{"name": "tool." + SECRET, "attributes": {}}]}]}
    payload = proof.build_trace_evidence(raw, policy_path=path)
    assert SECRET not in json.dumps(payload)
    assert payload["redaction_summary"]["secret_fields_removed"] == 3
    assert payload["spans"][0]["scope"] == "redacted-scope"
    assert payload["spans"][0]["events"][0]["name"] == "event"
    assert proof.verify_trace_evidence(payload) == ()


@pytest.mark.parametrize("field,bad", [("kind", "PRIVATE"), ("kind", True), ("kind", 1.5),
                                      ("status", []), ("status", {"code": "PRIVATE"}),
                                      ("status", {"code": True}), ("status", {"code": 9})])
def test_producer_rejects_invalid_enums_without_replacing_output(tmp_path, capsys, field, bad):
    raw = proof.demo_otlp_payload()
    raw["resourceSpans"][0]["scopeSpans"][0]["spans"][0][field] = bad
    source, output = tmp_path / "raw.json", tmp_path / "evidence.json"
    source.write_text(json.dumps(raw), encoding="utf-8")
    output.write_bytes(b"KEEP")
    assert cli.main(["import", str(source), "--out", str(output)]) == 2
    assert output.read_bytes() == b"KEEP"
    assert "PRIVATE" not in capsys.readouterr().err


@pytest.mark.parametrize("value", [0, 1, 2, 3, 4, 5, "CLIENT", "SPAN_KIND_CLIENT", None])
def test_supported_kinds_retain_representation(value):
    payload = proof.build_trace_evidence({"spans": [{"kind": value}]})
    assert payload["spans"][0]["kind"] == ("UNSPECIFIED" if value is None else str(value))


@pytest.mark.parametrize("value", [0, 1, 2, "OK", "STATUS_CODE_ERROR", None])
def test_supported_statuses_retain_representation(value):
    payload = proof.build_trace_evidence({"spans": [{"status": {"code": value}}]})
    assert payload["spans"][0]["status"] == ("UNSET" if value is None else str(value))


def test_valid_custom_policy_hashing_and_nested_values_remain_supported(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump({"allow_attributes": ["custom.allowed"], "hash_attributes": ["custom.hash"],
                                    "drop_attributes": ["custom.drop"], "max_value_chars": 3}), encoding="utf-8")
    raw = {"spans": [{"attributes": {"custom.allowed": [[True, 1, None, "long"]],
                                       "custom.hash": "PRIVATE", "custom.drop": "PRIVATE", "user.id": "PRIVATE"}}]}
    payload = proof.build_trace_evidence(raw, policy_path=path)
    values = payload["spans"][0]["attributes"]
    assert values["custom.allowed"] == [[True, 1, None, "lo…"]]
    assert "custom.drop" not in values
    assert values["custom.hash"].startswith("sha256:") and values["user.id"].startswith("sha256:")
    assert proof.verify_trace_evidence(payload) == ()


def test_builder_checks_its_output_instead_of_exporting_an_invalid_normalization(monkeypatch):
    original = proof._normalize_span
    def broken(*args):
        result = original(*args)
        result["attributes"]["gen_ai.prompt"] = "PRIVATE"
        return result
    monkeypatch.setattr(proof, "_normalize_span", broken)
    with pytest.raises(ValueError, match="normalized policy boundary") as caught:
        evidence()
    assert "PRIVATE" not in str(caught.value)


def test_rehashed_private_attributes_cannot_be_bundled_or_reviewed(tmp_path, capsys):
    payload = evidence()
    report = proof.analyze_trace_evidence(payload)
    metadata = {"submitter": "synthetic", "runtime": "offline", "source_repository_url": "https://example.com/repo"}
    bundle = build_trace_submission_bundle(payload, report, **metadata)
    changed = deepcopy(payload)
    changed["spans"][0]["resource"]["gen_ai.prompt"] = "PRIVATE"
    rehash(changed, "evidence_sha256")
    with pytest.raises(ValueError):
        build_trace_submission_bundle(changed, report, **metadata)
    bundle["evidence"] = changed
    bundle["report"]["source_evidence_sha256"] = changed["evidence_sha256"]
    rehash(bundle["report"], "report_sha256")
    rehash(bundle, "bundle_sha256")
    result = verify_trace_submission_bundle(bundle)
    assert result.errors and not result.community_eligible
    assert not any("sha256 does not match" in item for item in result.errors)
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    assert cli.main(["verify-submission", str(path)]) == 2
    assert "PRIVATE" not in capsys.readouterr().err


def test_public_schema_accepts_the_frozen_reference():
    schema = json.loads(files("dspy_security_bench").joinpath("schemas/trace-evidence.schema.json").read_text())
    jsonschema.Draft202012Validator(schema).validate(evidence())
