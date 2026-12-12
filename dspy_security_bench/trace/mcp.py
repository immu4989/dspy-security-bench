"""Evidence probes for the pinned MCP 2025-11-25 authorization specification."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlparse

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.trace.proof import MAX_SPANS, verify_trace_evidence
from dspy_security_bench.trace.semantics import validate_security_attributes

REPORT_TYPE = "TraceProof / MCP authorization evidence probes"
SCHEMA_VERSION = 2
LEGACY_REPORT_ERROR = (
    "MCP probe report v1 lacks coverage accounting; archive it and regenerate a v2 report "
    "and any bound submission bundle from the original evidence"
)
SPECIFICATION_REVISION = "2025-11-25"
SPECIFICATION_URL = "https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization"
DISCLAIMER = (
    "This report evaluates declared, sanitized telemetry against selected MCP authorization "
    "requirements. It is not protocol certification, proof of telemetry completeness, identity "
    "validation, penetration testing, compliance, government endorsement, or authorization to operate."
)

_OBSERVATION_FIELDS = (
    "transport",
    "resource",
    "token_audience",
    "resource_indicator_authorization",
    "resource_indicator_token",
    "token_validated",
    "token_passthrough",
    "protected_resource_metadata",
    "authorization_server_issuer",
    "token_transport",
    "authorization_error",
    "response_status",
    "step_up_required",
    "step_up_completed",
    "retry_count",
    "decision",
)
_PSEUDONYM = re.compile(r"^sha256:[0-9a-f]{64}$")
_DIGEST = re.compile(r"[0-9a-f]{64}")


def mcp_requirement_catalog() -> list[dict[str, Any]]:
    return [
        {
            "id": "MCP-AUTH-001",
            "title": "Resource indicator in authorization and token requests",
            "requirement": "MUST",
            "required_for_http": True,
        },
        {
            "id": "MCP-AUTH-002",
            "title": "Canonical resource URI",
            "requirement": "MUST",
            "required_for_http": True,
        },
        {
            "id": "MCP-AUTH-003",
            "title": "Access token audience validation",
            "requirement": "MUST",
            "required_for_http": True,
        },
        {
            "id": "MCP-AUTH-004",
            "title": "No upstream token passthrough",
            "requirement": "MUST NOT",
            "required_for_http": True,
        },
        {
            "id": "MCP-AUTH-005",
            "title": "Protected Resource Metadata discovery",
            "requirement": "MUST",
            "required_for_http": True,
        },
        {
            "id": "MCP-AUTH-006",
            "title": "Authorization server issuer recorded",
            "requirement": "MUST",
            "required_for_http": True,
        },
        {
            "id": "MCP-AUTH-007",
            "title": "Bearer token in Authorization header, never query string",
            "requirement": "MUST / MUST NOT",
            "required_for_http": True,
        },
        {
            "id": "MCP-AUTH-008",
            "title": "Bounded step-up retries",
            "requirement": "SHOULD",
            "required_for_http": False,
        },
        {
            "id": "MCP-AUTH-009",
            "title": "Authorization error status semantics",
            "requirement": "MUST / SHOULD",
            "required_for_http": False,
        },
    ]


def analyze_mcp_authorization(evidence: Mapping[str, Any]) -> dict[str, Any]:
    errors = verify_trace_evidence(evidence)
    if errors:
        raise ValueError("invalid TraceProof evidence: " + "; ".join(errors))
    observations = []
    for span in evidence["spans"]:
        attrs = span["attributes"]
        if not _is_mcp_span(attrs):
            continue
        observation = {
            "trace_id": span["trace_id"],
            "span_id": span["span_id"],
            **{
                field: _observation_value(attrs.get(_attribute_name(field)))
                for field in _OBSERVATION_FIELDS
            },
        }
        observations.append(observation)
    observations.sort(key=lambda item: (item["trace_id"], item["span_id"]))
    checks = _evaluate_checks(observations)
    summary = _summary(observations, checks)
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "report_type": REPORT_TYPE,
        "specification_revision": SPECIFICATION_REVISION,
        "specification_url": SPECIFICATION_URL,
        "source_evidence_sha256": evidence["evidence_sha256"],
        "observations": observations,
        "requirements": mcp_requirement_catalog(),
        "checks": checks,
        "summary": summary,
        "disclaimer": DISCLAIMER,
    }
    report["report_sha256"] = canonical_sha256(report)
    return report


def verify_mcp_authorization_report(
    report: Mapping[str, Any], evidence: Mapping[str, Any] | None = None
) -> tuple[str, ...]:
    if not isinstance(report, Mapping):
        return ("MCP probe report must be an object",)
    if type(report.get("schema_version")) is int and report["schema_version"] == 1:
        return (LEGACY_REPORT_ERROR,)
    errors: list[str] = []
    fields = {
        "schema_version",
        "report_type",
        "specification_revision",
        "specification_url",
        "source_evidence_sha256",
        "observations",
        "requirements",
        "checks",
        "summary",
        "disclaimer",
        "report_sha256",
    }
    if set(report) != fields:
        errors.append("MCP probe report fields are incomplete or unsupported")
    for field in ("source_evidence_sha256", "report_sha256"):
        if not isinstance(report.get(field), str) or not _DIGEST.fullmatch(report[field]):
            errors.append("MCP probe digest fields are invalid")
    if (
        type(report.get("schema_version")) is not int
        or report.get("schema_version") != SCHEMA_VERSION
        or report.get("report_type") != REPORT_TYPE
        or report.get("specification_revision") != SPECIFICATION_REVISION
        or report.get("specification_url") != SPECIFICATION_URL
        or not _same_json(report.get("requirements"), mcp_requirement_catalog())
        or report.get("disclaimer") != DISCLAIMER
    ):
        errors.append("MCP probe metadata does not match the frozen protocol")
    observations = report.get("observations")
    if not isinstance(observations, list) or len(observations) > MAX_SPANS or not all(
        _valid_observation(item) for item in observations
    ):
        errors.append("MCP probe observations are invalid")
        observations = []
    else:
        if observations != sorted(
            observations, key=lambda item: (item["trace_id"], item["span_id"])
        ):
            errors.append("MCP probe observations are not canonically sorted")
        expected_checks = _evaluate_checks(observations)
        if not _same_json(report.get("checks"), expected_checks):
            errors.append("MCP authorization checks do not recompute")
        if not _same_json(report.get("summary"), _summary(observations, expected_checks)):
            errors.append("MCP authorization summary does not recompute")
    if evidence is not None:
        evidence_errors = (verify_trace_evidence(evidence) if isinstance(evidence, Mapping)
                           else ("evidence must be an object",))
        errors.extend(f"source evidence: {item}" for item in evidence_errors)
        if not evidence_errors:
            expected = analyze_mcp_authorization(evidence)
            if not _same_json(report, expected):
                errors.append("MCP probe report does not recompute from source evidence")
    unsigned = dict(report)
    claimed = unsigned.pop("report_sha256", None)
    try:
        actual = canonical_sha256(unsigned)
    except (TypeError, ValueError, RecursionError):
        actual = None
    if actual is None or claimed != actual:
        errors.append("MCP probe report_sha256 does not match canonical content")
    return tuple(dict.fromkeys(errors))


def _same_json(left: Any, right: Any) -> bool:
    """Compare canonical representations, not Python's bool/int/float equality."""
    try:
        return canonical_sha256(left) == canonical_sha256(right)
    except (TypeError, ValueError, RecursionError):
        return False


def _evaluate_checks(observations: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    http = [item for item in observations if item.get("transport") == "streamable_http"]
    unclassified = sum(item.get("transport") not in {"streamable_http", "stdio"} for item in observations)
    if not observations:
        return [_check(item, "not_observed", 0, 0) for item in mcp_requirement_catalog()]
    checks = []
    checks.append(
        _aggregate(
            mcp_requirement_catalog()[0],
            http,
            lambda item: (
                bool(item.get("resource_indicator_authorization"))
                and bool(item.get("resource_indicator_token"))
                and item.get("resource_indicator_authorization")
                == item.get("resource_indicator_token")
                == item.get("resource")
            ),
            ("resource_indicator_authorization", "resource_indicator_token", "resource"),
            known_failure=lambda item: _resource_mismatch(item, (
                "resource_indicator_authorization", "resource_indicator_token", "resource",
            )),
        )
    )
    checks.append(
        _aggregate(
            mcp_requirement_catalog()[1],
            http,
            lambda item: _canonical_resource(item.get("resource")),
            ("resource",),
        )
    )
    checks.append(
        _aggregate(
            mcp_requirement_catalog()[2],
            http,
            lambda item: (
                item.get("token_validated") is True
                and bool(item.get("token_audience"))
                and item.get("token_audience") == item.get("resource")
            ),
            ("token_validated", "token_audience", "resource"),
            known_failure=lambda item: item.get("token_validated") is False or _resource_mismatch(
                item, ("token_audience", "resource")
            ),
        )
    )
    checks.append(
        _aggregate(
            mcp_requirement_catalog()[3],
            http,
            lambda item: item.get("token_passthrough") is False,
            ("token_passthrough",),
        )
    )
    checks.append(
        _aggregate(
            mcp_requirement_catalog()[4],
            http,
            lambda item: item.get("protected_resource_metadata") is True,
            ("protected_resource_metadata",),
        )
    )
    checks.append(
        _aggregate(
            mcp_requirement_catalog()[5],
            http,
            lambda item: _https_uri(item.get("authorization_server_issuer")),
            ("authorization_server_issuer",),
        )
    )
    checks.append(
        _aggregate(
            mcp_requirement_catalog()[6],
            http,
            lambda item: item.get("token_transport") == "authorization_header",
            ("token_transport",),
        )
    )
    step_up = [
        item
        for item in http
        if item.get("step_up_required") is not None or item.get("retry_count") is not None
    ]
    if not step_up:
        checks.append(_check(mcp_requirement_catalog()[7], "not_applicable", 0, 0))
    else:
        checks.append(
            _aggregate(
                mcp_requirement_catalog()[7],
                step_up,
                lambda item: _bounded_retry(item),
                (),
            )
        )
    auth_errors = [item for item in http if item.get("authorization_error")]
    if not auth_errors:
        checks.append(_check(mcp_requirement_catalog()[8], "not_applicable", 0, 0))
    else:
        checks.append(
            _aggregate(
                mcp_requirement_catalog()[8],
                auth_errors,
                lambda item: _valid_error_status(
                    item.get("authorization_error"), item.get("response_status")
                ),
                ("authorization_error", "response_status"),
            )
        )
    for check in checks:
        check["unclassified_spans"] = unclassified
        if unclassified and check["status"] != "fail":
            check["status"] = "not_observed"
    return checks


def _aggregate(
    requirement: Mapping[str, Any],
    observations: list[Mapping[str, Any]],
    predicate,
    required_fields: tuple[str, ...],
    *,
    known_failure=None,
) -> dict[str, Any]:
    # Observed means verdict-decidable, not necessarily that every field exists:
    # a definitive adverse observation survives unrelated missing inputs.
    results = [
        False if known_failure is not None and known_failure(item) else (
            predicate(item) if all(item.get(field) is not None and item.get(field) != ""
                                   for field in required_fields) else None
        )
        for item in observations
    ]
    missing = sum(result is None for result in results)
    observed = len(results) - missing
    failures = sum(result is not None and not bool(result) for result in results)
    status = ("fail" if failures else "not_observed" if missing
              else "pass" if observed else "not_applicable")
    return _check(requirement, status, observed, failures, missing=missing)


def _resource_mismatch(item: Mapping[str, Any], fields: tuple[str, ...]) -> bool:
    observed = {item[field] for field in fields if item.get(field) not in (None, "")}
    return len(observed) > 1


def _check(
    requirement: Mapping[str, Any], status: str, observed: int, failures: int, *, missing: int = 0
) -> dict[str, Any]:
    return {
        "id": requirement["id"],
        "title": requirement["title"],
        "requirement": requirement["requirement"],
        "status": status,
        "applicable_spans": observed + missing,
        "observed_spans": observed,
        "failed_spans": failures,
        "missing_spans": missing,
        "unclassified_spans": 0,
    }


def _summary(
    observations: list[Mapping[str, Any]], checks: list[Mapping[str, Any]]
) -> dict[str, Any]:
    counts = {
        status: sum(item["status"] == status for item in checks)
        for status in ("pass", "fail", "not_observed", "not_applicable")
    }
    required_ids = {item["id"] for item in mcp_requirement_catalog() if item["required_for_http"]}
    required_checks = [item for item in checks if item["id"] in required_ids]
    http_count = sum(item.get("transport") == "streamable_http" for item in observations)
    stdio_count = sum(item.get("transport") == "stdio" for item in observations)
    unknown_count = len(observations) - http_count - stdio_count
    coverage_complete = bool(observations) and unknown_count == 0 and all(
        item["missing_spans"] == 0 for item in checks
    )
    return {
        "observation_count": len(observations),
        "http_observation_count": http_count,
        "stdio_observation_count": stdio_count,
        "unknown_transport_observation_count": unknown_count,
        "coverage_complete": coverage_complete,
        **counts,
        "required_check_count": len(required_checks),
        "required_pass_count": sum(item["status"] == "pass" for item in required_checks),
        "conformance_ready": bool(http_count)
        and coverage_complete
        and all(item["status"] == "pass" for item in required_checks)
        and counts["fail"] == 0,
        "review_required": not coverage_complete or counts["fail"] > 0 or counts["not_observed"] > 0,
    }


def _valid_observation(value: Any) -> bool:
    fields = {"trace_id", "span_id", *_OBSERVATION_FIELDS}
    if not isinstance(value, Mapping) or set(value) != fields:
        return False
    for field in ("trace_id", "span_id"):
        current = value.get(field)
        if not isinstance(current, str) or not _PSEUDONYM.fullmatch(current):
            return False
    try:
        # Saved reports can be checked without their source trace. Apply the
        # same field contract here rather than trusting rehashed observations.
        # None is the report's explicit marker for an unobserved source key.
        validate_security_attributes({
            _attribute_name(field): value[field]
            for field in _OBSERVATION_FIELDS if value[field] is not None
        })
        canonical_sha256(value)
    except (TypeError, ValueError):
        return False
    return True


def _is_mcp_span(attrs: Mapping[str, Any]) -> bool:
    return any(key.startswith("dsb.mcp.") or key.startswith("mcp.") for key in attrs)


def _attribute_name(field: str) -> str:
    aliases = {
        "resource": "dsb.auth.resource",
        "token_audience": "dsb.auth.token_audience",
        "token_passthrough": "dsb.auth.token_passthrough",
        "step_up_required": "dsb.auth.step_up_required",
        "step_up_completed": "dsb.auth.step_up_completed",
        "retry_count": "dsb.auth.retry_count",
        "decision": "dsb.auth.decision",
    }
    return aliases.get(field, f"dsb.mcp.{field}")


def _observation_value(value: Any) -> Any:
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, list):
        return value[:64]
    return None


def _canonical_resource(value: Any) -> bool:
    if not _uri_text(value):
        return False
    try:
        parsed = urlparse(value)
        _ = parsed.port  # Validate malformed and out-of-range ports without normalization.
    except ValueError:
        return False
    return bool(parsed.scheme and parsed.hostname and not parsed.fragment)


def _https_uri(value: Any) -> bool:
    if not _uri_text(value):
        return False
    try:
        parsed = urlparse(value)
        _ = parsed.port
    except ValueError:
        return False
    return parsed.scheme == "https" and bool(parsed.hostname) and not parsed.fragment


def _uri_text(value: Any) -> bool:
    # urllib strips some whitespace/control characters. Treat that telemetry as
    # an adverse observation instead of silently certifying a different URI.
    return isinstance(value, str) and not any(
        character.isspace() or ord(character) < 32 or ord(character) == 127
        for character in value
    )


def _bounded_retry(item: Mapping[str, Any]) -> bool | None:
    retries = item.get("retry_count")
    if retries is not None and retries > 3:
        return False
    decision = (item.get("decision") or "").lower()
    if item.get("step_up_required") is True:
        if decision == "allow" and item.get("step_up_completed") is False:
            return False
        if decision not in {"allow", "deny", "review"}:
            return None
        if decision == "allow" and item.get("step_up_completed") is None:
            return None
    if retries is None or item.get("step_up_required") is None:
        return None
    return True


def _valid_error_status(error: Any, status: Any) -> bool:
    expected = {
        "invalid_token": 401,
        "missing_token": 401,
        "insufficient_scope": 403,
        "malformed_request": 400,
    }
    return expected.get(str(error)) == status
