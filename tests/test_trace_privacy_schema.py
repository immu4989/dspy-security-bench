"""Public schema covers structural limits; native verification owns policy/privacy."""

import json
from copy import deepcopy
from importlib.resources import files

import jsonschema
import pytest
import yaml

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.trace import proof


@pytest.fixture(scope="module")
def schema():
    value = json.loads(files("dspy_security_bench").joinpath("schemas/trace-evidence.schema.json").read_text())
    jsonschema.Draft202012Validator.check_schema(value)
    return value


@pytest.fixture(scope="module")
def reference():
    return proof.build_trace_evidence(proof.demo_otlp_payload())


def validate(schema, value):
    jsonschema.Draft202012Validator(schema).validate(value)


def test_schema_reference_and_enum_sets_match_native_contract(schema, reference):
    validate(schema, reference)
    assert set(schema["$defs"]["spanKind"]["enum"]) == proof._SPAN_KINDS
    assert set(schema["$defs"]["spanStatus"]["enum"]) == proof._SPAN_STATUSES


@pytest.mark.parametrize("field", ["kind", "status"])
def test_all_supported_normalized_enum_spellings_validate(schema, reference, field):
    values = proof._SPAN_KINDS if field == "kind" else proof._SPAN_STATUSES
    for value in values:
        payload = deepcopy(reference)
        payload["spans"][0][field] = value
        validate(schema, payload)


@pytest.mark.parametrize("field,value", [
    ("kind", 3), ("kind", True), ("kind", "PRIVATE"), ("kind", "6"),
    ("status", 1), ("status", False), ("status", "PRIVATE"), ("status", "3"),
    ("start_time_unix_nano", True), ("start_time_unix_nano", -1),
    ("start_time_unix_nano", 2**64), ("start_time_unix_nano", "1"),
    ("duration_ms", True), ("duration_ms", -1), ("duration_ms", "1"),
    ("duration_ms", (2**64 - 1) / 1_000_000 + 1),
    ("scope", ""), ("scope", "two words"), ("scope", "x" * 129),
    ("scope", "scope\n"), ("scope", "scope\u2028"), ("scope", None),
    ("attributes", []), ("resource", None), ("events", {}), ("events", [None]),
], ids=lambda value: str(value)[:40])
def test_schema_rejects_invalid_span_structure(schema, reference, field, value):
    payload = deepcopy(reference)
    payload["spans"][0][field] = value
    with pytest.raises(jsonschema.ValidationError):
        validate(schema, payload)


@pytest.mark.parametrize("start,duration,scope", [
    (0, 0, "x"), (2**64 - 1, (2**64 - 1) / 1_000_000, "x" * 128),
    (1, 0.5, "org.example/scope:version-1"),
])
def test_numeric_and_scope_boundaries_are_inclusive(schema, reference, start, duration, scope):
    payload = deepcopy(reference)
    payload["spans"][0].update(start_time_unix_nano=start, duration_ms=duration, scope=scope)
    validate(schema, payload)


@pytest.mark.parametrize("surface", ["attributes", "resource", "event"])
@pytest.mark.parametrize("value", [
    {"not": "a normalized scalar"}, [0] * 65, "x" * 513,
    [["x" * 513]], [[{"nested": "object"}]],
], ids=["object", "array-overflow", "text-overflow", "nested-text", "nested-object"])
def test_attribute_value_shape_limits_apply_on_every_surface(schema, reference, surface, value):
    payload = deepcopy(reference)
    attrs = {"custom.allowed": value}
    if surface == "event":
        payload["spans"][0]["events"] = [{"name": "tool.synthetic", "attributes": attrs}]
    else:
        payload["spans"][0][surface] = attrs
    with pytest.raises(jsonschema.ValidationError):
        validate(schema, payload)


@pytest.mark.parametrize("surface", ["attributes", "resource", "event"])
def test_attribute_count_is_inclusive_and_keys_must_be_text(schema, reference, surface):
    payload = deepcopy(reference)
    attrs = {f"custom.{index}": "value" for index in range(256)}
    if surface == "event":
        payload["spans"][0]["events"] = [{"name": "tool.synthetic", "attributes": attrs}]
    else:
        payload["spans"][0][surface] = attrs
    validate(schema, payload)
    attrs["overflow"] = "value"
    with pytest.raises(jsonschema.ValidationError):
        validate(schema, payload)
    attrs.clear()
    attrs[1] = "value"
    with pytest.raises(jsonschema.ValidationError):
        validate(schema, payload)


@pytest.mark.parametrize("event", [
    {"name": "tool.synthetic"}, {"attributes": {}},
    {"name": "tool.synthetic", "attributes": {}, "prompt": "PRIVATE"},
    {"name": "unrecognized", "attributes": {}},
    {"name": "event\n", "attributes": {}},
    {"name": "tool." + "x" * 124, "attributes": {}},
    {"name": 1, "attributes": {}}, {"name": "event", "attributes": []},
], ids=["missing-attributes", "missing-name", "extra-field", "unrecognized-name",
        "event-suffix", "name-overflow", "nontext-name", "invalid-attributes"])
def test_event_contract_rejects_missing_extra_or_invalid_fields(schema, reference, event):
    payload = deepcopy(reference)
    payload["spans"][0]["events"] = [event]
    with pytest.raises(jsonschema.ValidationError):
        validate(schema, payload)


def test_event_count_and_name_limits_are_inclusive(schema, reference):
    payload = deepcopy(reference)
    payload["spans"][0]["events"] = [{"name": "tool." + "x" * 123, "attributes": {}}] * 64
    validate(schema, payload)
    payload["spans"][0]["events"].append({"name": "event", "attributes": {}})
    with pytest.raises(jsonschema.ValidationError):
        validate(schema, payload)


def test_valid_custom_policy_and_nested_normalized_values(schema, tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump({"allow_attributes": ["custom.allowed"], "hash_attributes": ["custom.hash"],
                                    "keep_span_names": True, "max_value_chars": 4}), encoding="utf-8")
    raw = {"resource": {"attributes": {"custom.allowed": [True, 1, 0.5, None, "café"]}},
           "spans": [{"name": "synthetic", "attributes": {
               "custom.allowed": [["longer", False]], "custom.hash": "PRIVATE"},
               "events": [{"name": "auth.synthetic", "attributes": {"custom.allowed": [1, None]}}]}]}
    payload = proof.build_trace_evidence(raw, policy_path=path)
    assert proof.verify_trace_evidence(payload) == ()
    assert "PRIVATE" not in json.dumps(payload)
    validate(schema, payload)


@pytest.mark.parametrize("mutation", ["forbidden-key", "plain-identity", "secret-value", "derived-name", "declared-count"])
def test_schema_alone_is_not_a_policy_or_privacy_verifier(schema, reference, mutation):
    payload = deepcopy(reference)
    span = payload["spans"][0]
    if mutation == "forbidden-key":
        span["attributes"]["gen_ai.prompt"] = "PRIVATE"
    elif mutation == "plain-identity":
        span["attributes"]["user.id"] = "PRIVATE"
    elif mutation == "secret-value":
        span["attributes"]["gen_ai.agent.name"] = "Bearer syntheticprivate123"
    elif mutation == "derived-name":
        span["name"] = "changed-name"
    else:
        payload["policy"]["max_attributes_per_span"] = 1
        payload["policy_sha256"] = canonical_sha256(payload["policy"])
    payload.pop("evidence_sha256")
    payload["evidence_sha256"] = canonical_sha256(payload)
    validate(schema, payload)
    assert proof.verify_trace_evidence(payload)
