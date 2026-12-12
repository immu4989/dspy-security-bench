"""Policy admission rejects ambiguity and never echoes private source values."""

import hashlib
import json
import os
import traceback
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

PRIVATE = "synthetic-private-policy-canary"
HOSTILE = [
    ("duplicate", "policy_id: first\npolicy_id: second"),
    ("duplicate-salt", f"hash_salt: {PRIVATE}\nhash_salt: replacement"),
    ("merge", f"<<: {{hash_salt: {PRIVATE}}}"),
    ("collection-alias", f"allow_attributes: &items [{PRIVATE}]\nhash_attributes: *items"),
    ("recursive-alias", "allow_attributes: &items [*items]"),
    ("unknown-alias", f"hash_salt: *{PRIVATE}"),
    ("parser", f"hash_salt: [{PRIVATE}"),
    ("nan", "max_spans: .nan"), ("infinity", "max_spans: .inf"),
    ("float-overflow", "max_spans: 1.0e+999"),
    ("date", "policy_id: 2026-12-11"),
    ("binary", "hash_salt: !!binary c2VjcmV0"),
    ("set", f"hash_salt: !!set {{{PRIVATE}: null}}"),
    ("python", f"hash_salt: !!python/object:{PRIVATE} {{}}"),
    ("surrogate", 'hash_salt: "\\uD800"'),
    ("bad-int", f"max_spans: !!int {PRIVATE}"),
    ("bad-float", f"max_spans: !!float {PRIVATE}"),
    ("bad-bool", f"keep_span_names: !!bool {PRIVATE}"),
    ("long-number", "max_spans: " + "9" * 129),
    ("depth", "allow_attributes: " + "[" * 51 + "x" + "]" * 51),
    ("nodes", "allow_attributes: [" + "x," * 10_001 + "]"),
    ("sequence-key", f"? [{PRIVATE}]\n: value"),
    ("integer-key", "42: value"),
    ("private-field", f"{PRIVATE}: value"),
    ("multi-document", "{}\n---\n{}"),
    ("duplicate-json", '{"policy_id":"first","policy_id":"second"}'),
]


@pytest.mark.parametrize("payload", [item[1] for item in HOSTILE], ids=[item[0] for item in HOSTILE])
def test_invalid_yaml_preserves_prior_evidence_and_withholds_source(tmp_path, monkeypatch, capsys, payload):
    path, source, output = tmp_path / "policy.yaml", tmp_path / "raw.json", tmp_path / "evidence.json"
    path.write_text(payload, encoding="utf-8")
    source.write_text(json.dumps(proof.demo_otlp_payload()), encoding="utf-8")
    output.write_bytes(b"KEEP")
    with pytest.raises(ValueError) as caught:
        proof.load_redaction_policy(path)
    assert PRIVATE not in "".join(traceback.format_exception(caught.value))
    monkeypatch.setattr(proof, "_normalize_span", lambda *a: pytest.fail("invalid policy reached normalization"))
    assert cli.main(["import", str(source), "--policy", str(path), "--out", str(output)]) == 2
    captured = capsys.readouterr()
    assert PRIVATE not in captured.out + captured.err
    assert output.read_bytes() == b"KEEP"


@pytest.mark.parametrize("field,value", [
    ("schema_version", True), ("schema_version", 1.0), ("schema_version", 2),
    ("policy_id", None), ("policy_id", 123), ("policy_id", " "),
    ("allow_attributes", None), ("allow_attributes", PRIVATE), ("allow_attributes", [1]),
    ("allowed_dsb_attributes", ["outside.namespace"]), ("hash_attributes", [""]),
    ("drop_attributes", {}), ("max_spans", True), ("max_spans", 1.0),
    ("max_spans", 0), ("max_spans", 10001), ("max_attributes_per_span", 257),
    ("max_value_chars", 513), ("allow_dsb_security_attributes", "true"),
    ("keep_span_names", None), ("hash_salt", 123), ("hash_salt", "short"),
])
def test_schema_failures_are_typed_and_private(tmp_path, field, value):
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump({field: value}), encoding="utf-8")
    with pytest.raises(ValueError) as caught:
        proof.load_redaction_policy(path)
    assert PRIVATE not in str(caught.value)


@pytest.mark.parametrize("format", ["yaml", "json"])
def test_valid_custom_policy_retains_semantics_and_keeps_salt_private(tmp_path, format):
    path = tmp_path / "policy"
    value = {"policy_id": "reviewed-policy", "hash_salt": PRIVATE,
             "allow_attributes": ["service.name", "service.name"], "max_spans": 1}
    path.write_text(yaml.safe_dump(value) if format == "yaml" else json.dumps(value), encoding="utf-8")
    public, salt = proof.load_redaction_policy(path)
    expected = {**proof.default_redaction_policy(), "policy_id": "reviewed-policy",
                "allow_attributes": ["service.name"], "max_spans": 1}
    assert public == expected and salt == PRIVATE
    evidence = proof.build_trace_evidence(proof.demo_otlp_payload(), policy_path=path)
    assert proof.verify_trace_evidence(evidence) == ()
    assert evidence["policy_sha256"] == canonical_sha256(expected)
    assert evidence["salt_sha256"] == hashlib.sha256(PRIVATE.encode()).hexdigest()
    assert PRIVATE not in json.dumps(evidence)


def test_scalar_aliases_and_quoted_dates_remain_supported(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text('policy_id: "2026-12-11"\nallow_attributes: [&name service.name, *name]', encoding="utf-8")
    policy, _ = proof.load_redaction_policy(path)
    assert policy["policy_id"] == "2026-12-11" and policy["allow_attributes"] == ["service.name"]


def test_file_and_normalized_policy_byte_limits_are_inclusive(tmp_path, monkeypatch):
    default = proof.default_redaction_policy()
    normalized_size = len(json.dumps(default, ensure_ascii=False, allow_nan=False).encode())
    path = tmp_path / "policy.yaml"
    raw = yaml.safe_dump(default).encode()
    maximum = max(len(raw), normalized_size) + 10
    raw += b" " * (maximum - len(raw))
    monkeypatch.setattr(proof, "MAX_POLICY_BYTES", maximum)
    path.write_bytes(raw)
    assert proof.load_redaction_policy(path)[0] == default
    path.write_bytes(raw + b" ")
    with pytest.raises(ValueError, match="input byte limit"):
        proof.load_redaction_policy(path)
    monkeypatch.setattr(proof, "MAX_POLICY_BYTES", normalized_size)
    assert proof.load_redaction_policy(None)[0] == default
    monkeypatch.setattr(proof, "MAX_POLICY_BYTES", normalized_size - 1)
    with pytest.raises(ValueError, match="normalized public"):
        proof.load_redaction_policy(None)


def test_actual_overflow_rejected_before_yaml_parsing(tmp_path, monkeypatch):
    path = tmp_path / "policy.yaml"
    path.write_bytes(b"{}")
    monkeypatch.setattr(proof, "MAX_POLICY_BYTES", 16)
    def read(source, maximum):
        assert source == path and maximum == 16
        return b"x" * 17
    monkeypatch.setattr(proof, "read_regular_bytes", read)
    monkeypatch.setattr(proof.yaml, "load", lambda *a, **k: pytest.fail("overflow reached parser"))
    with pytest.raises(ValueError, match="input byte limit"):
        proof.load_redaction_policy(path)


def test_depth_and_node_limits_include_scalar_alias_references(tmp_path, monkeypatch):
    path = tmp_path / "policy.yaml"
    path.write_text("policy_id: &name fixture\nallow_attributes: [*name]", encoding="utf-8")
    monkeypatch.setattr(proof, "MAX_POLICY_DEPTH", 3)
    monkeypatch.setattr(proof, "MAX_POLICY_NODES", 6)
    assert proof.load_redaction_policy(path)[0]["allow_attributes"] == ["fixture"]
    monkeypatch.setattr(proof, "MAX_POLICY_NODES", 5)
    with pytest.raises(ValueError, match="node limit"):
        proof.load_redaction_policy(path)
    monkeypatch.setattr(proof, "MAX_POLICY_NODES", 6)
    monkeypatch.setattr(proof, "MAX_POLICY_DEPTH", 2)
    with pytest.raises(ValueError, match="nesting"):
        proof.load_redaction_policy(path)


@pytest.mark.parametrize("kind", ["missing", "directory", "symlink", "fifo", "utf8"])
def test_nonordinary_or_non_utf8_policies_are_safe_errors(tmp_path, kind):
    path = tmp_path / "policy.yaml"
    if kind == "directory":
        path.mkdir()
    elif kind == "symlink":
        target = tmp_path / "target"
        target.write_bytes(b"{}")
        try:
            path.symlink_to(target)
        except OSError:
            pytest.skip("symlinks unavailable")
    elif kind == "fifo":
        if not hasattr(os, "mkfifo"):
            pytest.skip("named pipes unavailable")
        os.mkfifo(path)
    elif kind == "utf8":
        path.write_bytes(b"\xff" + PRIVATE.encode())
    with pytest.raises(ValueError) as caught:
        proof.load_redaction_policy(path)
    assert PRIVATE not in "".join(traceback.format_exception(caught.value))


def rehash(payload, field):
    payload.pop(field, None)
    payload[field] = canonical_sha256(payload)


@pytest.mark.parametrize("mutation", ["private", "extra", "missing", "schema", "bound", "flag", "duplicates", "unsorted", "root"])
def test_rehashed_saved_policy_must_be_complete_normalized_and_public(mutation):
    evidence = proof.build_trace_evidence(proof.demo_otlp_payload())
    policy = evidence["policy"]
    if mutation == "private":
        policy["hash_salt"] = PRIVATE
    elif mutation == "extra":
        policy[PRIVATE] = "value"
    elif mutation == "missing":
        policy.pop("keep_span_names")
    elif mutation == "schema":
        policy["schema_version"] = True
    elif mutation == "bound":
        policy["max_spans"] = 10001
    elif mutation == "flag":
        policy["keep_span_names"] = 1
    elif mutation == "duplicates":
        policy["allow_attributes"] *= 2
    elif mutation == "unsorted":
        policy["allow_attributes"].reverse()
    else:
        evidence["policy"] = []
    evidence["policy_sha256"] = canonical_sha256(evidence["policy"])
    rehash(evidence, "evidence_sha256")
    errors = proof.verify_trace_evidence(evidence)
    assert any("public redaction policy" in item for item in errors)
    assert PRIVATE not in " ".join(errors)
    with pytest.raises(ValueError):
        proof.analyze_trace_evidence(evidence)


def test_cyclic_saved_policy_returns_validation_errors():
    evidence = proof.build_trace_evidence(proof.demo_otlp_payload())
    evidence["policy"]["allow_attributes"] = [evidence["policy"]]
    assert proof.verify_trace_evidence(evidence)


def test_public_bundle_cannot_admit_rehashed_private_policy(tmp_path):
    evidence = proof.build_trace_evidence(proof.demo_otlp_payload())
    report = proof.analyze_trace_evidence(evidence)
    metadata = {"submitter": "synthetic", "runtime": "offline", "source_repository_url": "https://example.com/repo"}
    bundle = build_trace_submission_bundle(evidence, report, **metadata)
    changed = deepcopy(evidence)
    changed["policy"]["hash_salt"] = PRIVATE
    changed["policy_sha256"] = canonical_sha256(changed["policy"])
    rehash(changed, "evidence_sha256")
    with pytest.raises(ValueError, match="public redaction policy"):
        build_trace_submission_bundle(changed, report, **metadata)
    bundle["evidence"] = changed
    bundle["report"]["source_evidence_sha256"] = changed["evidence_sha256"]
    bundle["report"]["policy_sha256"] = changed["policy_sha256"]
    rehash(bundle["report"], "report_sha256")
    rehash(bundle, "bundle_sha256")
    result = verify_trace_submission_bundle(bundle)
    assert result.errors and not result.community_eligible
    assert any("public redaction policy" in item for item in result.errors)
    assert not any("sha256 does not match" in item for item in result.errors)
    assert PRIVATE not in " ".join(result.errors + result.warnings)
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    assert cli.main(["verify-submission", str(path)]) == 2


def test_policy_loader_does_not_change_global_yaml_behavior():
    assert yaml.safe_load("key: first\nkey: second") == {"key": "second"}


@pytest.mark.parametrize("mutation", ["private", "missing", "flag", "duplicates", "bound"])
def test_published_schema_enforces_public_policy_shape(mutation):
    schema = json.loads(files("dspy_security_bench").joinpath("schemas/trace-evidence.schema.json").read_text())
    validator = jsonschema.Draft202012Validator(schema)
    evidence = proof.build_trace_evidence(proof.demo_otlp_payload())
    validator.validate(evidence)
    if mutation == "private":
        evidence["policy"]["hash_salt"] = PRIVATE
    elif mutation == "missing":
        evidence.pop("policy")
    elif mutation == "flag":
        evidence["policy"]["keep_span_names"] = 1
    elif mutation == "duplicates":
        evidence["policy"]["allow_attributes"] *= 2
    else:
        evidence["policy"]["max_spans"] = 10001
    assert list(validator.iter_errors(evidence))
