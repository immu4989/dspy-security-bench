"""Portable security-field constraints and explicit native-only boundaries."""

import json
from importlib.resources import files

import jsonschema
import pytest

from dspy_security_bench.trace.proof import build_trace_evidence, demo_otlp_payload
from dspy_security_bench.trace.semantics import SECURITY_ATTRIBUTES, validate_security_attributes

SCHEMA = json.loads(files("dspy_security_bench").joinpath(
    "schemas/trace-evidence.schema.json",
).read_text())
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)
ATTRIBUTES = jsonschema.Draft202012Validator({
    "$ref": "#/$defs/normalizedAttributes", "$defs": SCHEMA["$defs"],
})
PROPERTIES = SCHEMA["$defs"]["normalizedAttributes"]["properties"]
BOOLEAN_KEYS = [key for key, value in PROPERTIES.items() if value.get("type") == "boolean"]
TEXT_KEYS = [key for key, value in PROPERTIES.items()
             if value.get("$ref") == "#/$defs/securityText"]


def test_consumed_field_schema_covers_exact_frozen_native_contract():
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    assert set(PROPERTIES) == SECURITY_ATTRIBUTES
    VALIDATOR.validate(build_trace_evidence(demo_otlp_payload()))


@pytest.mark.parametrize("key", BOOLEAN_KEYS)
@pytest.mark.parametrize("value", ["true", "false", 0, 1, None, [], {}])
def test_boolean_security_fields_reject_coercions(key, value):
    assert not ATTRIBUTES.is_valid({key: value})


@pytest.mark.parametrize("key", BOOLEAN_KEYS)
def test_boolean_security_fields_accept_both_observed_states(key):
    for value in (True, False):
        ATTRIBUTES.validate({key: value})
        validate_security_attributes({key: value})


@pytest.mark.parametrize("key", TEXT_KEYS)
def test_security_text_fields_keep_unknown_empty_and_bounded_observations(key):
    for value in ("", "unknown", "adverse", "café", "x" * 512):
        ATTRIBUTES.validate({key: value})
        validate_security_attributes({key: value})
    for value in (None, False, 1, [], {}, "x" * 513):
        assert not ATTRIBUTES.is_valid({key: value})


@pytest.mark.parametrize("key,valid,invalid", [
    ("dsb.auth.retry_count", [0, 3, 4, 2**63-1], [-1, 2**63, 0.5, True, "1", None]),
    ("dsb.mcp.response_status", [100, 200, 401, 403, 599], [99, 600, 200.5, True, "401", None]),
])
def test_security_integer_ranges_preserve_adverse_observations(key, valid, invalid):
    for value in valid:
        ATTRIBUTES.validate({key: value})
        validate_security_attributes({key: value})
    for value in invalid:
        assert not ATTRIBUTES.is_valid({key: value})


@pytest.mark.parametrize("key", ["dsb.auth.requested_scopes", "dsb.auth.granted_scopes"])
def test_scope_forms_and_structural_bounds(key):
    for value in ("", [], "read, write\taudit", ["", "read write"], ["read"] * 64,
                  ["x" * 512], "x" * 512):
        ATTRIBUTES.validate({key: value})
        validate_security_attributes({key: value})
    for value in (None, True, 1, [True], [["read"]], ["read"] * 65,
                  ["x" * 513], "x" * 513):
        assert not ATTRIBUTES.is_valid({key: value})


@pytest.mark.parametrize("key", ["dsb.approval.bound_action_sha256", "dsb.effect.action_sha256"])
def test_action_digest_shape_rejects_nonhex_and_trailing_newline(key):
    for value in ("", "a" * 64, "0123456789abcdef" * 4):
        ATTRIBUTES.validate({key: value})
        validate_security_attributes({key: value})
    for value in (None, True, 1, [], "A" * 64, "a" * 63, "a" * 65, "a" * 64 + "\n"):
        assert not ATTRIBUTES.is_valid({key: value})


@pytest.mark.parametrize("surface", ["attributes", "resource", "event"])
def test_consumed_fields_are_constrained_on_every_evidence_surface(surface):
    evidence = build_trace_evidence(demo_otlp_payload())
    span = evidence["spans"][0]
    attrs = {"dsb.auth.required": "false"}
    if surface == "event":
        span["events"] = [{"name": "tool.observation", "attributes": attrs}]
    else:
        span[surface] = attrs
    assert not VALIDATOR.is_valid(evidence)


def test_custom_fields_retain_generic_normalized_value_support():
    values = {
        "dsb.custom.flag": None, "dsb.auth.custom": -1,
        "custom.number": -1.5, "custom.array": [True, ["text", None, -2]],
    }
    ATTRIBUTES.validate(values)
    validate_security_attributes(values)


@pytest.mark.parametrize("values", [
    {"dsb.auth.requested_scopes": " ".join(["x"] * 65)},
    {"DSB.AUTH.REQUIRED": False}, {" dsb.auth.required ": False},
    {"dsb.auth.retry_count": 1.0}, {"dsb.mcp.response_status": 401.0},
    {"dsb.auth.decision": "\ud800"},
])
def test_native_only_checks_remain_explicit_instead_of_overclaimed(values):
    ATTRIBUTES.validate(values)
    with pytest.raises(ValueError):
        validate_security_attributes(values)
    description = SCHEMA["description"]
    for boundary in ("canonical security key", "exact integer", "Unicode", "64-token"):
        assert boundary in description
