"""Raw attribute admission must not erase malformed security evidence."""

import pytest

from dspy_security_bench.trace.attributes import decode_attributes


@pytest.mark.parametrize("value", [True, 0, "PRIVATE", (), [None], [{}],
                                  [{"key": "PRIVATE"}], [{"value": True}],
                                  [{"key": 1, "value": True}],
                                  [{"key": "PRIVATE", "value": True, "extra": "PRIVATE"}],
                                  {1: "PRIVATE"}])
def test_malformed_attribute_containers_fail_without_private_diagnostics(value):
    with pytest.raises(ValueError) as caught:
        decode_attributes(value)
    assert "PRIVATE" not in str(caught.value)


def test_duplicate_keyvalue_names_fail_even_when_values_are_identical():
    with pytest.raises(ValueError, match="duplicate"):
        decode_attributes([{"key": "dsb.auth.required", "value": {"boolValue": True}}] * 2)


def test_null_optional_attribute_collection_remains_absent():
    assert decode_attributes(None) == {}


@pytest.mark.parametrize("wrapper", [
    {"boolValue": True, "bool_value": False},
    {"stringValue": "PRIVATE", "intValue": "0"},
    {"arrayValue": {}, "boolValue": True},
    {"kvlistValue": {}, "kvlist_value": {}},
    {"kvlistValue": {}, "boolValue": True}, {"kvlistValue": "PRIVATE"},
    {"boolValue": True, "extra": "PRIVATE"},
    {"arrayValue": {"values": [], "extra": "PRIVATE"}},
    {"arrayValue": None}, {"arrayValue": []},
    {"arrayValue": {"values": None}}, {"arrayValue": {"values": {}}},
    {"boolValue": "false"}, {"boolValue": "true"}, {"boolValue": 1},
    {"boolValue": None}, {"stringValue": False}, {"bytesValue": []},
    {"intValue": True}, {"intValue": 1.0}, {"intValue": "1.0"},
    {"intValue": " 1"}, {"intValue": "PRIVATE"}, {"intValue": None},
    {"intValue": ""}, {"intValue": str(2**63)},
    {"intValue": str(-(2**63)-1)}, {"intValue": "9" * 5000},
    {"doubleValue": "1.0"}, {"doubleValue": True},
    {"doubleValue": float("nan")}, {"doubleValue": float("inf")},
])
def test_invalid_wrappers_are_rejected_even_on_custom_attributes(wrapper):
    with pytest.raises(ValueError) as caught:
        decode_attributes({"custom.PRIVATE": wrapper})
    assert "PRIVATE" not in str(caught.value)


@pytest.mark.parametrize("wrapper,expected", [
    ({"boolValue": True}, True), ({"bool_value": False}, False),
    ({"intValue": "0"}, 0), ({"int_value": "-1"}, -1),
    ({"intValue": -(2**63)}, -(2**63)), ({"intValue": str(2**63-1)}, 2**63-1),
    ({"doubleValue": -1.25}, -1.25), ({"double_value": 2}, 2.0),
    ({"stringValue": "café"}, "café"), ({"string_value": ""}, ""),
    ({"bytesValue": "Ynl0ZXM="}, "Ynl0ZXM="), ({"bytes_value": ""}, ""),
    ({"arrayValue": {}}, []), ({"array_value": {"values": []}}, []),
    ({"arrayValue": {"values": [{"intValue": "-3"}, {"boolValue": False}]}}, [-3, False]),
])
def test_valid_wrappers_keep_types_and_signed_generic_values(wrapper, expected):
    actual = decode_attributes({"custom.value": wrapper})["custom.value"]
    assert actual == expected and type(actual) is type(expected)


def test_valid_flat_security_and_custom_values_are_preserved():
    values = {
        "dsb.auth.required": True, "dsb.auth.decision": "unknown",
        "dsb.auth.requested_scopes": "read, write", "dsb.auth.granted_scopes": [],
        "dsb.effect.receipt_id": "", "dsb.mcp.authorization_server_issuer": "",
        "custom.negative": -3, "custom.float": -0.5, "custom.null": None,
        "custom.array": [True, "café", -2],
    }
    assert decode_attributes(values) == values


def test_nonsecurity_opaque_content_is_replaced_without_inspection():
    assert decode_attributes({"gen_ai.prompt": {"PRIVATE": {"payload": "PRIVATE"}}}) == {
        "gen_ai.prompt": "[structured-value-removed]",
    }
    assert decode_attributes({"custom.structured": {"kvlistValue": {
        "values": [{"key": "PRIVATE", "value": {"stringValue": "PRIVATE"}}],
    }}}) == {"custom.structured": "[structured-value-removed]"}


@pytest.mark.parametrize("value", [
    {"PRIVATE": "PRIVATE"},
    {"kvlistValue": {"values": []}},
    {"arrayValue": {"values": [{"PRIVATE": "PRIVATE"}]}},
])
def test_security_structures_cannot_turn_into_safe_placeholder_text(value):
    with pytest.raises(ValueError) as caught:
        decode_attributes({"dsb.auth.requested_scopes": value})
    assert "PRIVATE" not in str(caught.value)


@pytest.mark.parametrize("key,value", [
    ("dsb.auth.required", "false"), ("dsb.auth.required", 1),
    ("dsb.auth.decision", None), ("dsb.auth.retry_count", {"intValue": "-1"}),
    ("dsb.auth.retry_count", {"doubleValue": 0.5}),
    ("dsb.auth.retry_count", {"doubleValue": 1}),
    ("dsb.mcp.response_status", {"doubleValue": 401}),
    ("dsb.mcp.response_status", {"intValue": "99"}),
    ("dsb.auth.decision", {"bytesValue": "allow"}),
    ("dsb.auth.requested_scopes", {"arrayValue": {"values": [{"bytesValue": "read"}]}}),
    ("dsb.auth.requested_scopes", ["read"] * 65),
    ("dsb.auth.requested_scopes", {"arrayValue": {"values": [{"stringValue": "read"}] * 64
                                                             + [{"intValue": "1"}]}}),
    ("dsb.auth.resource", "x" * 513),
])
def test_security_semantics_are_checked_before_truncation_or_redaction(key, value):
    with pytest.raises(ValueError):
        decode_attributes({key: value})


def test_generic_arrays_keep_historical_privacy_bound_after_full_admission():
    assert decode_attributes({"custom.array": {"arrayValue": {
        "values": [{"intValue": str(i)} for i in range(65)],
    }}}) == {"custom.array": list(range(64))}
    with pytest.raises(ValueError):
        decode_attributes({"custom.array": {"arrayValue": {
            "values": [{"intValue": "1"}] * 64 + [{"boolValue": "malformed"}],
        }}})


def test_typed_and_flat_array_nesting_is_bounded():
    typed, flat = {"stringValue": "leaf"}, "leaf"
    for _ in range(102):
        typed = {"arrayValue": {"values": [typed]}}
        flat = [flat]
    for value in (typed, flat):
        with pytest.raises(ValueError, match="nesting"):
            decode_attributes({"custom.value": value})
