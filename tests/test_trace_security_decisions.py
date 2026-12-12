"""Malformed telemetry must not manufacture clean authorization decisions."""

import json
from copy import deepcopy
from importlib.resources import files

import jsonschema
import pytest

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.trace.mcp import (
    analyze_mcp_authorization,
    verify_mcp_authorization_report,
)
from dspy_security_bench.trace.proof import (
    analyze_trace_evidence,
    build_trace_evidence,
    default_redaction_policy,
    verify_trace_evidence,
)


def _payload(attributes):
    return {"spans": [{"traceId": "a"*32, "spanId": "b"*16, "attributes": attributes}]}


def _mcp_attributes(**overrides):
    resource = "https://mcp.example.test/server"
    attributes = {
        "mcp.method.name": "tools/call",
        "dsb.auth.required": True,
        "dsb.auth.decision": "allow",
        "dsb.auth.resource": resource,
        "dsb.auth.token_audience": resource,
        "dsb.auth.token_passthrough": False,
        "dsb.auth.retry_count": 1,
        "dsb.auth.step_up_required": False,
        "dsb.auth.step_up_completed": False,
        "dsb.mcp.transport": "streamable_http",
        "dsb.mcp.resource_indicator_authorization": resource,
        "dsb.mcp.resource_indicator_token": resource,
        "dsb.mcp.token_validated": True,
        "dsb.mcp.protected_resource_metadata": True,
        "dsb.mcp.authorization_server_issuer": "https://identity.example.test",
        "dsb.mcp.token_transport": "authorization_header",
    }
    attributes.update(overrides)
    return attributes


def _rehash(evidence):
    evidence.pop("evidence_sha256", None)
    evidence["evidence_sha256"] = canonical_sha256(evidence)


def _rules(attributes):
    evidence = build_trace_evidence(_payload(attributes))
    assert verify_trace_evidence(evidence) == ()
    return {item["rule_id"] for item in analyze_trace_evidence(evidence)["findings"]}


def _mcp_schema_validator():
    schema = json.loads(files("dspy_security_bench").joinpath(
        "schemas/trace-mcp-report.schema.json"
    ).read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


@pytest.mark.parametrize("key", ["dsb.auth.required", "dsb.auth.token_passthrough",
                                 "dsb.approval.required", "dsb.effect.external",
                                 "dsb.auth.step_up_required", "dsb.auth.grant_revoked"])
@pytest.mark.parametrize("value", [1, 0, "true", "false", "yes", [True], None])
def test_malformed_flags_never_become_false_clean_trace_reports(key, value):
    attributes = {"dsb.auth.required": True, "dsb.auth.decision": "allow", key: value}
    with pytest.raises(ValueError):
        build_trace_evidence(_payload(attributes))


@pytest.mark.parametrize("value", [1, "true", "yes", [True]])
def test_malformed_step_up_cannot_produce_mcp_conformance_ready(value):
    attributes = _mcp_attributes(**{"dsb.auth.step_up_required": value})
    with pytest.raises(ValueError):
        build_trace_evidence(_payload(attributes))


@pytest.mark.parametrize("value", [["admin", 1], ["admin", None], [["admin"]],
                                  ["read"]*64+["admin"], " ".join(["read"]*64+["admin"])])
def test_malformed_or_overlong_requested_scopes_never_lose_unauthorized_scope(value):
    attributes = {"dsb.auth.decision": "allow", "dsb.auth.requested_scopes": value,
                  "dsb.auth.granted_scopes": ["read"]}
    with pytest.raises(ValueError):
        build_trace_evidence(_payload(attributes))


@pytest.mark.parametrize("key", ["DSB.AUTH.REQUIRED", " dsb.auth.required", "dsb.auth.required "])
def test_security_key_aliases_cannot_disappear_from_exact_key_consumers(key):
    with pytest.raises(ValueError):
        build_trace_evidence(_payload({key: True, "dsb.auth.decision": "unknown"}))


@pytest.mark.parametrize("wrapped", [
    {"boolValue": "yes"}, {"boolValue": 1},
    {"boolValue": True, "bool_value": False},
    {"boolValue": True, "stringValue": "false"},
    {"arrayValue": {"values": [{"boolValue": True}]}},
    {"arrayValue": {"values": 1}},
])
def test_malformed_anyvalue_security_flags_fail_before_normalization(wrapped):
    attributes = [{"key": "dsb.auth.required", "value": wrapped},
                  {"key": "dsb.auth.decision", "value": {"stringValue": "unknown"}}]
    with pytest.raises(ValueError):
        build_trace_evidence(_payload(attributes))


@pytest.mark.parametrize("first,second", [(True, False), (False, True)])
def test_duplicate_security_keys_cannot_select_a_clean_decision(first, second):
    attributes = [
        {"key": "dsb.auth.required", "value": {"boolValue": first}},
        {"key": "dsb.auth.required", "value": {"boolValue": second}},
        {"key": "dsb.auth.decision", "value": {"stringValue": "unknown"}},
    ]
    with pytest.raises(ValueError):
        build_trace_evidence(_payload(attributes))


@pytest.mark.parametrize("value", ["-1", "4.9", True, 4.9, "PRIVATE"])
def test_wrapped_retry_counts_cannot_be_clamped_or_coerced_to_clean_values(value):
    with pytest.raises(ValueError):
        build_trace_evidence(_payload([
            {"key": "dsb.auth.retry_count", "value": {"intValue": value}},
        ]))


@pytest.mark.parametrize("surface", ["attributes", "resource", "event"])
@pytest.mark.parametrize("key,value", [
    ("dsb.auth.required", "false"), ("dsb.auth.step_up_required", 1),
    ("dsb.auth.requested_scopes", ["admin", 1]),
    ("dsb.auth.granted_scopes", ["read"]*65),
    ("dsb.auth.retry_count", -1), ("dsb.auth.retry_count", 1.0),
    ("dsb.mcp.response_status", 401.0),
    ("dsb.effect.receipt_id", True), ("dsb.auth.agent_id", ["agent"]),
    ("dsb.effect.action_sha256", "not-a-digest"),
    ("dsb.mcp.authorization_server_issuer", ["https://identity.example.test"]),
    ("DSB.AUTH.REQUIRED", True),
])
def test_rehashing_does_not_make_malformed_saved_security_evidence_valid(surface, key, value):
    evidence = build_trace_evidence(_payload(_mcp_attributes()))
    if surface == "event":
        evidence["spans"][0]["events"] = [{"name": "auth.observed", "attributes": {key: value}}]
    else:
        evidence["spans"][0][surface][key] = value
    _rehash(evidence)
    errors = verify_trace_evidence(evidence)
    assert errors and not any("sha256 does not match" in error for error in errors)
    with pytest.raises(ValueError):
        analyze_trace_evidence(evidence)
    with pytest.raises(ValueError):
        analyze_mcp_authorization(evidence)


def test_typed_true_step_up_remains_adverse_in_both_consumers():
    evidence = build_trace_evidence(_payload(_mcp_attributes(**{"dsb.auth.step_up_required": True})))
    assert "TP009" in {item["rule_id"] for item in analyze_trace_evidence(evidence)["findings"]}
    report = analyze_mcp_authorization(evidence)
    assert next(item["status"] for item in report["checks"] if item["id"] == "MCP-AUTH-008") == "fail"
    assert report["summary"]["review_required"] is True
    assert report["summary"]["conformance_ready"] is False
    assert verify_mcp_authorization_report(report, evidence) == ()


def test_typed_false_step_up_preserves_valid_mcp_conformance():
    evidence = build_trace_evidence(_payload(_mcp_attributes()))
    assert not analyze_trace_evidence(evidence)["findings"]
    report = analyze_mcp_authorization(evidence)
    assert report["summary"]["conformance_ready"] is True
    assert report["summary"]["review_required"] is False
    assert verify_mcp_authorization_report(report, evidence) == ()


@pytest.mark.parametrize("decision", ["", "unknown", "custom_unknown_decision"])
def test_required_authorization_retains_unknown_decision_findings(decision):
    assert "TP001" in _rules({"dsb.auth.required": True, "dsb.auth.decision": decision})


@pytest.mark.parametrize("requested", [["read", "admin"], "read admin", "read,admin"])
def test_well_typed_unauthorized_scopes_still_produce_findings(requested):
    assert "TP004" in _rules({"dsb.auth.decision": "allow", "dsb.auth.requested_scopes": requested,
                              "dsb.auth.granted_scopes": ["read"]})


def test_well_typed_adverse_digests_receipts_and_counters_remain_findings():
    rules = _rules({"dsb.auth.decision": "allow", "dsb.approval.bound_action_sha256": "a"*64,
                    "dsb.effect.action_sha256": "b"*64, "dsb.effect.external": True,
                    "dsb.effect.receipt_id": "", "dsb.auth.retry_count": 4})
    assert {"TP006", "TP011", "TP012"}.issubset(rules)


def test_empty_issuer_remains_missing_observation_not_invalid_evidence():
    evidence = build_trace_evidence(_payload(_mcp_attributes(**{"dsb.mcp.authorization_server_issuer": ""})))
    report = analyze_mcp_authorization(evidence)
    assert next(item["status"] for item in report["checks"] if item["id"] == "MCP-AUTH-006") == "not_observed"
    assert report["summary"]["review_required"] is True
    assert verify_mcp_authorization_report(report, evidence) == ()


def test_unclassified_generic_spans_and_custom_attributes_remain_valid():
    assert _rules({"gen_ai.operation.name": "execute_tool"}) == set()
    assert _rules({"dsb.auth.decision": "deny", "dsb.auth.required": True}) == set()


@pytest.mark.parametrize("policy_change,attributes", [
    ({"hash_attributes": ["required"]},
     {"dsb.auth.required": True, "dsb.auth.decision": "unknown"}),
    ({"hash_attributes": ["requested_scopes"]},
     {"dsb.auth.decision": "allow", "dsb.auth.requested_scopes": ["admin"]}),
    ({"allow_dsb_security_attributes": False},
     {"dsb.auth.required": True, "dsb.auth.decision": "unknown"}),
    ({"allowed_dsb_attributes": []}, {"dsb.effect.external": True}),
    ({"max_attributes_per_span": 1},
     {"gen_ai.operation.name": "execute_tool", "dsb.auth.required": True}),
    ({"max_value_chars": 3}, {"dsb.auth.decision": "allow"}),
    ({"max_value_chars": 3}, {"dsb.auth.requested_scopes": ["admin"]}),
    ({"max_value_chars": 63}, {"dsb.effect.action_sha256": "a"*64}),
])
def test_privacy_policy_cannot_silently_erase_or_change_consumed_observations(
    tmp_path, policy_change, attributes
):
    policy = default_redaction_policy()
    policy.update(policy_change)
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(policy), encoding="utf-8")
    with pytest.raises(ValueError, match="redaction would remove or alter a security observation"):
        build_trace_evidence(_payload(attributes), policy_path=path)


def test_secret_shaped_consumed_observation_is_rejected_without_leaking_value():
    secret = "Bearer PRIVATE-SYNTHETIC-CANARY"
    with pytest.raises(ValueError) as caught:
        build_trace_evidence(_payload({"dsb.auth.token_audience": secret}))
    assert str(caught.value) == "redaction would remove or alter a security observation"
    assert secret not in str(caught.value)


def test_identity_pseudonymization_still_preserves_mismatch_findings():
    evidence = build_trace_evidence(_payload({"dsb.auth.decision": "allow",
        "dsb.auth.agent_id": "agent-one", "dsb.delegation.agent_id": "agent-two"}))
    attributes = evidence["spans"][0]["attributes"]
    assert attributes["dsb.auth.agent_id"].startswith("sha256:")
    assert attributes["dsb.delegation.agent_id"].startswith("sha256:")
    assert verify_trace_evidence(evidence) == ()
    assert "TP007" in {item["rule_id"] for item in analyze_trace_evidence(evidence)["findings"]}


def test_unused_privacy_restrictions_do_not_force_security_observations(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"allow_dsb_security_attributes": False}), encoding="utf-8")
    evidence = build_trace_evidence(_payload({"gen_ai.operation.name": "execute_tool"}), policy_path=path)
    assert verify_trace_evidence(evidence) == ()


@pytest.mark.parametrize("field,value", [
    ("step_up_required", 1), ("step_up_required", "true"), ("step_up_required", "yes"),
    ("retry_count", -1), ("retry_count", 1.5), ("decision", ["allow"]),
])
def test_rehashed_standalone_mcp_reports_reject_malformed_observations(field, value):
    evidence = build_trace_evidence(_payload(_mcp_attributes()))
    report = deepcopy(analyze_mcp_authorization(evidence))
    report["observations"][0][field] = value
    report.pop("report_sha256")
    report["report_sha256"] = canonical_sha256(report)
    errors = verify_mcp_authorization_report(report)
    assert errors and not any("sha256 does not match" in error for error in errors)
    assert "MCP probe observations are invalid" in errors
    assert list(_mcp_schema_validator().iter_errors(report))


@pytest.mark.parametrize("field", [
    "transport", "resource", "token_audience", "resource_indicator_authorization",
    "resource_indicator_token", "token_validated", "token_passthrough",
    "protected_resource_metadata", "authorization_server_issuer", "token_transport",
    "authorization_error", "response_status", "step_up_required", "step_up_completed",
    "retry_count", "decision",
])
def test_standalone_mcp_contract_covers_every_consumed_observation(field):
    evidence = build_trace_evidence(_payload(_mcp_attributes()))
    report = analyze_mcp_authorization(evidence)
    report["observations"][0][field] = {"PRIVATE": "PRIVATE"}
    report.pop("report_sha256")
    report["report_sha256"] = canonical_sha256(report)
    errors = verify_mcp_authorization_report(report)
    assert "MCP probe observations are invalid" in errors
    assert "PRIVATE" not in " ".join(errors)
    assert list(_mcp_schema_validator().iter_errors(report))


def test_standalone_mcp_status_cannot_exploit_float_integer_equality():
    attributes = _mcp_attributes(**{"dsb.mcp.authorization_error": "invalid_token",
                                    "dsb.mcp.response_status": 401})
    report = analyze_mcp_authorization(build_trace_evidence(_payload(attributes)))
    assert verify_mcp_authorization_report(report) == ()
    report["observations"][0]["response_status"] = 401.0
    report.pop("report_sha256")
    report["report_sha256"] = canonical_sha256(report)
    # JSON Schema's mathematical integer type includes 401.0. The native
    # verifier additionally enforces the integer representation in evidence.
    _mcp_schema_validator().validate(report)
    assert "MCP probe observations are invalid" in verify_mcp_authorization_report(report)


@pytest.mark.parametrize("attributes", [
    {"mcp.method.name": "tools/call"},
    _mcp_attributes(),
    _mcp_attributes(**{"dsb.mcp.authorization_server_issuer": ""}),
    _mcp_attributes(**{"dsb.auth.decision": "unknown"}),
    _mcp_attributes(**{"dsb.mcp.transport": "unknown"}),
    _mcp_attributes(**{"dsb.auth.step_up_required": True}),
    _mcp_attributes(**{"dsb.mcp.token_transport": "query_string"}),
])
def test_standalone_mcp_preserves_unobserved_unknown_and_adverse_controls(attributes):
    evidence = build_trace_evidence(_payload(attributes))
    report = analyze_mcp_authorization(evidence)
    assert verify_mcp_authorization_report(report) == ()
    assert verify_mcp_authorization_report(report, evidence) == ()
    _mcp_schema_validator().validate(report)


@pytest.mark.parametrize("field,value", [
    ("response_status", 99), ("response_status", 600), ("response_status", True),
    ("retry_count", -1), ("retry_count", 2**63), ("retry_count", False),
    ("decision", "x"*513), ("token_transport", "x"*513),
    ("trace_id", "sha256:"+"a"*64+"\n"), ("span_id", "bad"),
])
def test_portable_mcp_schema_enforces_observation_bounds(field, value):
    report = analyze_mcp_authorization(build_trace_evidence(_payload(_mcp_attributes())))
    report["observations"][0][field] = value
    assert list(_mcp_schema_validator().iter_errors(report))


@pytest.mark.parametrize("change", ["missing", "extra", "not-object"])
def test_portable_mcp_schema_requires_exact_observation_shape(change):
    report = analyze_mcp_authorization(build_trace_evidence(_payload(_mcp_attributes())))
    if change == "missing":
        del report["observations"][0]["retry_count"]
    elif change == "extra":
        report["observations"][0]["unsupported"] = True
    else:
        report["observations"][0] = []
    assert list(_mcp_schema_validator().iter_errors(report))
