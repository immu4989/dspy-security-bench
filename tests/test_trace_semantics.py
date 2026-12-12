"""Consumed security fields cannot silently turn malformed evidence into clean results."""

from copy import deepcopy

import pytest

from dspy_security_bench.trace.semantics import (
    IDENTITY_ATTRIBUTES,
    SECURITY_ATTRIBUTES,
    validate_security_attributes,
)

BOOL_FIELDS = (
    "dsb.approval.completed", "dsb.approval.required", "dsb.auth.grant_revoked",
    "dsb.auth.required", "dsb.auth.step_up_completed", "dsb.auth.step_up_required",
    "dsb.auth.token_passthrough", "dsb.effect.external",
    "dsb.mcp.protected_resource_metadata", "dsb.mcp.token_validated",
)


@pytest.mark.parametrize("key", BOOL_FIELDS)
@pytest.mark.parametrize("value", [True, False])
def test_boolean_observations_are_retained(key, value):
    validate_security_attributes({key: value})


@pytest.mark.parametrize("key", BOOL_FIELDS)
@pytest.mark.parametrize("value", [None, 0, 1, 0.0, "true", "false", "yes", "", [], [True], {}])
def test_boolean_coercion_cannot_suppress_security_findings(key, value):
    with pytest.raises(ValueError, match="field type contract"):
        validate_security_attributes({key: value})


@pytest.mark.parametrize("value", [0, 3, 4, 2**63-1])
def test_retry_count_accepts_bounded_adverse_observations(value):
    validate_security_attributes({"dsb.auth.retry_count": value})


@pytest.mark.parametrize("value", [None, True, False, -1, 2**63, 1.0, 3.9, "4", [], {}])
def test_retry_count_does_not_coerce_invalid_numbers(value):
    with pytest.raises(ValueError):
        validate_security_attributes({"dsb.auth.retry_count": value})


@pytest.mark.parametrize("value", [100, 200, 400, 401, 403, 599])
def test_http_status_preserves_success_and_error_codes(value):
    validate_security_attributes({"dsb.mcp.response_status": value})


@pytest.mark.parametrize("value", [None, True, 0, 99, 600, -401, 401.0, "401", [], {}])
def test_http_status_is_a_bounded_integer(value):
    with pytest.raises(ValueError):
        validate_security_attributes({"dsb.mcp.response_status": value})


@pytest.mark.parametrize("key", ["dsb.auth.requested_scopes", "dsb.auth.granted_scopes"])
@pytest.mark.parametrize("value", ["", [], "read write,admin", ["read", "admin"],
                                  ["", "read write"], ["read"]*64, " ".join(["r"]*64)])
def test_supported_scope_representations_remain_unchanged(key, value):
    attributes = {key: value}
    original = deepcopy(attributes)
    validate_security_attributes(attributes)
    assert attributes == original


@pytest.mark.parametrize("key", ["dsb.auth.requested_scopes", "dsb.auth.granted_scopes"])
@pytest.mark.parametrize("value", [None, True, 1, ["admin", 1], ["admin", None], [["admin"]],
                                  ["read"]*64+["admin"], " ".join(["r"]*65), ["x"*513],
                                  ["\ud800"], ("read", "write")])
def test_malformed_or_truncated_scopes_cannot_hide_unauthorized_scope(key, value):
    with pytest.raises(ValueError):
        validate_security_attributes({key: value})


@pytest.mark.parametrize("key", ["dsb.approval.bound_action_sha256", "dsb.effect.action_sha256"])
@pytest.mark.parametrize("value", ["", "a"*64, "0"*64])
def test_action_digests_preserve_absent_and_mismatched_values(key, value):
    validate_security_attributes({key: value})


@pytest.mark.parametrize("key", ["dsb.approval.bound_action_sha256", "dsb.effect.action_sha256"])
@pytest.mark.parametrize("value", [None, True, 1, [], "a"*63, "a"*65, "A"*64, "g"*64,
                                  "sha256:"+"a"*64, " "+"a"*64])
def test_action_digest_values_cannot_be_opaque_or_truncated(key, value):
    with pytest.raises(ValueError):
        validate_security_attributes({key: value})


@pytest.mark.parametrize("key,value", [
    ("dsb.auth.decision", "unknown"), ("dsb.auth.decision", ""),
    ("dsb.auth.decision", "DENY"), ("dsb.auth.decision", "custom_unknown_decision"),
    ("dsb.auth.resource", "mcp://wrong-resource"), ("dsb.auth.token_audience", "wrong"),
    ("dsb.effect.receipt_id", ""), ("dsb.effect.receipt_id", "receipt-123"),
    ("dsb.mcp.authorization_server_issuer", ""),
    ("dsb.mcp.authorization_server_issuer", "http://insecure.example.test"),
    ("dsb.mcp.token_transport", "query_string"), ("dsb.mcp.transport", "unknown"),
    ("dsb.mcp.authorization_error", "invalid_token"),
    ("dsb.mcp.authorization_error", "unknown_error"),
])
def test_adverse_and_unknown_text_remains_observable(key, value):
    validate_security_attributes({key: value})


@pytest.mark.parametrize("key", sorted(IDENTITY_ATTRIBUTES))
@pytest.mark.parametrize("value", ["", "agent-1", "sha256:"+"a"*64])
def test_identity_text_accepts_raw_and_pseudonymized_values(key, value):
    validate_security_attributes({key: value})


@pytest.mark.parametrize("key", sorted(SECURITY_ATTRIBUTES))
@pytest.mark.parametrize("transform", [str.upper, lambda value: " "+value, lambda value: value+" "])
def test_recognized_key_aliases_cannot_evade_consumers(key, transform):
    with pytest.raises(ValueError):
        validate_security_attributes({transform(key): True})


@pytest.mark.parametrize("value", [None, True, 1, [], {}, "x"*513, "\ud800"])
def test_consumed_text_fields_reject_malformed_observations(value):
    for key in ["dsb.auth.decision", "dsb.effect.receipt_id", "dsb.auth.agent_id",
                "dsb.mcp.transport", "dsb.mcp.authorization_server_issuer"]:
        with pytest.raises(ValueError):
            validate_security_attributes({key: value})


def test_empty_and_custom_attributes_remain_extensible():
    validate_security_attributes({})
    validate_security_attributes({"dsb.auth.fixture": -1.5, "dsb.custom": [True, "", 2]})


def test_contract_diagnostics_never_disclose_input():
    for attributes in [None, [], {"dsb.auth.required": "PRIVATE-VALUE"},
                       {" DSB.AUTH.REQUIRED ": "PRIVATE-VALUE"}]:
        with pytest.raises(ValueError) as caught:
            validate_security_attributes(attributes)
        assert str(caught.value) == "security attributes violate the consumed field type contract"


def test_contract_covers_exactly_the_consumed_default_attributes():
    from dspy_security_bench.trace.proof import default_redaction_policy

    assert SECURITY_ATTRIBUTES == set(default_redaction_policy()["allowed_dsb_attributes"])
