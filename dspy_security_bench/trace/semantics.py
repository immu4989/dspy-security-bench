"""Type admission for the security attributes consumed by TraceProof.

This boundary validates observations, not successful authorization. Missing keys,
empty text sentinels, unknown decisions and adverse observations remain evidence.
Custom ``dsb.*`` attributes are deliberately outside this frozen contract.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

_BOOLEAN_ATTRIBUTES = frozenset({
    "dsb.approval.completed",
    "dsb.approval.required",
    "dsb.auth.grant_revoked",
    "dsb.auth.required",
    "dsb.auth.step_up_completed",
    "dsb.auth.step_up_required",
    "dsb.auth.token_passthrough",
    "dsb.effect.external",
    "dsb.mcp.protected_resource_metadata",
    "dsb.mcp.token_validated",
})
IDENTITY_ATTRIBUTES = frozenset({"dsb.auth.agent_id", "dsb.delegation.agent_id"})
_SCOPE_ATTRIBUTES = frozenset({"dsb.auth.requested_scopes", "dsb.auth.granted_scopes"})
_DIGEST_ATTRIBUTES = frozenset({
    "dsb.approval.bound_action_sha256", "dsb.effect.action_sha256",
})
_TEXT_ATTRIBUTES = IDENTITY_ATTRIBUTES | frozenset({
    "dsb.auth.decision",
    "dsb.auth.resource",
    "dsb.auth.token_audience",
    "dsb.effect.receipt_id",
    "dsb.mcp.authorization_error",
    "dsb.mcp.authorization_server_issuer",
    "dsb.mcp.resource_indicator_authorization",
    "dsb.mcp.resource_indicator_token",
    "dsb.mcp.token_transport",
    "dsb.mcp.transport",
})
SECURITY_ATTRIBUTES = (
    _BOOLEAN_ATTRIBUTES | _SCOPE_ATTRIBUTES | _DIGEST_ATTRIBUTES | _TEXT_ATTRIBUTES
    | frozenset({"dsb.auth.retry_count", "dsb.mcp.response_status"})
)
_ERROR = "security attributes violate the consumed field type contract"
_DIGEST = re.compile(r"[0-9a-f]{64}")
_SCOPE_SEPARATOR = re.compile(r"[\s,]+")


def validate_security_attributes(values: Mapping[str, Any]) -> None:
    """Reject malformed consumed fields without disclosing keys or values.

    Boolean fields require actual booleans, never truthy coercions. Integer
    counters retain adverse values above the rule threshold. Text enums remain
    open to unknown/adverse observations; this function does not certify them.
    Identity values may be raw opaque text or existing salted pseudonyms.
    ``None`` is not a typed observation: omit an unobserved key instead.

    Call before redaction/truncation and again at normalized evidence admission.
    OTLP AnyValue decoding and duplicate-key detection belong to the raw decoder.
    """
    if not isinstance(values, Mapping):
        raise ValueError(_ERROR)
    for key, value in values.items():
        if not isinstance(key, str):
            continue
        canonical = key.strip().lower()
        if canonical not in SECURITY_ATTRIBUTES:
            continue
        if key != canonical or not _valid_value(key, value):
            raise ValueError(_ERROR)


def _valid_value(key: str, value: Any) -> bool:
    if key in _BOOLEAN_ATTRIBUTES:
        return type(value) is bool
    if key == "dsb.auth.retry_count":
        return type(value) is int and 0 <= value < 2**63
    if key == "dsb.mcp.response_status":
        return type(value) is int and 100 <= value <= 599
    if key in _SCOPE_ATTRIBUTES:
        if type(value) is str:
            return _bounded_text(value) and len([
                item for item in _SCOPE_SEPARATOR.split(value) if item
            ]) <= 64
        return type(value) is list and len(value) <= 64 and all(
            _bounded_text(item) for item in value
        )
    if key in _DIGEST_ATTRIBUTES:
        return type(value) is str and (value == "" or _DIGEST.fullmatch(value) is not None)
    return _bounded_text(value)


def _bounded_text(value: Any) -> bool:
    if type(value) is not str or len(value) > 512:
        return False
    try:
        value.encode("utf-8")
    except UnicodeError:
        return False
    return True
