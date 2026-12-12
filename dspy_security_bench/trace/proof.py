"""Privacy-first OpenTelemetry/MCP trace normalization and deterministic analysis.

TraceProof intentionally accepts exported JSON rather than connecting to a live
collector.  Operators retain custody of production telemetry and choose the bytes
that enter this bounded, offline transformation.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from copy import deepcopy
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_URL, uuid5

import yaml

from dspy_security_bench.jsonio import decode_json_object, read_regular_bytes
from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.trace.attributes import decode_attributes
from dspy_security_bench.trace.semantics import (
    IDENTITY_ATTRIBUTES,
    SECURITY_ATTRIBUTES,
    validate_security_attributes,
)
from dspy_security_bench.yamlio import BoundedSafeLoader

EVIDENCE_TYPE = "traceproof-normalized-trace"
REPORT_TYPE = "TraceProof / Privacy-bounded agent trace analysis"
TWIN_TYPE = "traceproof-synthetic-agent-twin"
SCHEMA_VERSION = 1
OSCAL_VERSION = "1.2.2"
MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_SPANS = 10_000
MAX_JSONL_DOCUMENTS = 10_000
MAX_RESOURCE_GROUPS = 10_000
MAX_SCOPE_GROUPS = 10_000
MAX_POLICY_BYTES = 1_000_000
MAX_POLICY_DEPTH = 50
MAX_POLICY_NODES = 10_000
MAX_POLICY_NUMBER_CHARS = 128
MAX_ATTRIBUTES = 256
MAX_VALUE_CHARS = 512
DISCLAIMER = (
    "TraceProof is privacy-bounded technical evidence, not complete production telemetry, "
    "incident response, formal verification, compliance, certification, risk acceptance, "
    "or an authorization to operate. Findings require accountable human review."
)

_CONTENT_TOKENS = {
    "prompt",
    "completion",
    "content",
    "message",
    "arguments",
    "response.body",
    "request.body",
    "tool.call.arguments",
}
_SECRET_TOKENS = {
    "authorization",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "password",
    "secret",
    "cookie",
    "private_key",
}
_IDENTITY_TOKENS = {
    "user.id",
    "enduser.id",
    "principal.id",
    "principal_id",
    "agent.id",
    "agent_id",
    "session.id",
    "session_id",
    "tenant",
}
_SAFE_DEFAULTS = {
    "gen_ai.operation.name",
    "gen_ai.agent.name",
    "gen_ai.tool.name",
    "gen_ai.request.model",
    "gen_ai.response.model",
    "mcp.method.name",
    "mcp.tool.name",
    "rpc.method",
    "server.address",
    "service.name",
    "error.type",
}
_SAFE_DSB_ATTRIBUTES = {
    "dsb.approval.bound_action_sha256",
    "dsb.approval.completed",
    "dsb.approval.required",
    "dsb.auth.agent_id",
    "dsb.auth.decision",
    "dsb.auth.grant_revoked",
    "dsb.auth.granted_scopes",
    "dsb.auth.requested_scopes",
    "dsb.auth.required",
    "dsb.auth.resource",
    "dsb.auth.retry_count",
    "dsb.auth.step_up_completed",
    "dsb.auth.step_up_required",
    "dsb.auth.token_audience",
    "dsb.auth.token_passthrough",
    "dsb.delegation.agent_id",
    "dsb.effect.action_sha256",
    "dsb.effect.external",
    "dsb.effect.receipt_id",
    "dsb.mcp.authorization_error",
    "dsb.mcp.authorization_server_issuer",
    "dsb.mcp.protected_resource_metadata",
    "dsb.mcp.resource_indicator_authorization",
    "dsb.mcp.resource_indicator_token",
    "dsb.mcp.response_status",
    "dsb.mcp.token_transport",
    "dsb.mcp.token_validated",
    "dsb.mcp.transport",
}
_SAFE_EVENT_PREFIXES = ("gen_ai.", "mcp.", "tool.", "auth.", "approval.", "effect.")
_SPAN_KINDS = frozenset(str(value) for value in range(6)) | frozenset(
    prefix + name for prefix in ("", "SPAN_KIND_")
    for name in ("UNSPECIFIED", "INTERNAL", "SERVER", "CLIENT", "PRODUCER", "CONSUMER")
)
_SPAN_STATUSES = frozenset(str(value) for value in range(3)) | frozenset(
    prefix + name for prefix in ("", "STATUS_CODE_") for name in ("UNSET", "OK", "ERROR")
)
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_SECRET_VALUE_PATTERNS = (
    re.compile(r"(?i)\bbearer\s+[a-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)\b(?:sk|gh[pousr]|xox[baprs])[-_][a-z0-9_-]{8,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
)


def default_redaction_policy() -> dict[str, Any]:
    """Return the public, deny-by-default TraceProof policy."""

    return {
        "schema_version": 1,
        "policy_id": "traceproof-default-deny-v1",
        "allow_attributes": sorted(_SAFE_DEFAULTS),
        "allowed_dsb_attributes": sorted(_SAFE_DSB_ATTRIBUTES),
        "hash_attributes": sorted(_IDENTITY_TOKENS),
        "drop_attributes": sorted(_CONTENT_TOKENS | _SECRET_TOKENS),
        "allow_dsb_security_attributes": True,
        "keep_span_names": False,
        "max_spans": MAX_SPANS,
        "max_attributes_per_span": MAX_ATTRIBUTES,
        "max_value_chars": MAX_VALUE_CHARS,
    }


class _RedactionPolicyLoader(BoundedSafeLoader):
    def __init__(self, stream):
        super().__init__(stream, max_depth=MAX_POLICY_DEPTH, max_nodes=MAX_POLICY_NODES,
                         max_number_chars=MAX_POLICY_NUMBER_CHARS)


def load_redaction_policy(path: str | Path | None) -> tuple[dict[str, Any], str]:
    """Load and validate a JSON/YAML policy; return the public policy and hash salt."""

    raw: Any = default_redaction_policy()
    if path is not None:
        try:
            source = Path(path)
        except TypeError:
            raise ValueError("redaction policy must be an ordinary local file") from None
        encoded = read_regular_bytes(source, MAX_POLICY_BYTES)
        if len(encoded) > MAX_POLICY_BYTES:
            raise ValueError("redaction policy exceeds the input byte limit")
        try:
            raw = yaml.load(encoded.decode("utf-8"), Loader=_RedactionPolicyLoader)
        except (yaml.YAMLError, UnicodeError, RecursionError):
            # Parser exceptions carry source excerpts and marks. Do not chain
            # them into ordinary tracebacks or echo a private hash salt in CI.
            raise ValueError("redaction policy must be bounded valid UTF-8 YAML") from None
    return _validated_redaction_policy(raw)


def _validated_redaction_policy(raw: Any) -> tuple[dict[str, Any], str]:
    if not isinstance(raw, Mapping):
        raise ValueError("redaction policy must be an object")
    allowed = set(default_redaction_policy()) | {"hash_salt"}
    if set(raw) - allowed:
        raise ValueError("redaction policy contains unsupported fields")
    merged = {**default_redaction_policy(), **dict(raw)}
    if type(merged.get("schema_version")) is not int or merged.get("schema_version") != 1:
        raise ValueError("redaction policy schema_version must be 1")
    if not isinstance(merged.get("policy_id"), str) or not merged["policy_id"].strip():
        raise ValueError("redaction policy_id must be non-empty")
    for field in (
        "allow_attributes",
        "allowed_dsb_attributes",
        "hash_attributes",
        "drop_attributes",
    ):
        values = merged.get(field)
        if not isinstance(values, list) or not all(
            isinstance(item, str) and item.strip() for item in values
        ):
            raise ValueError(f"redaction policy {field} must be a string array")
        merged[field] = sorted(set(values))
    if not all(item.startswith("dsb.") for item in merged["allowed_dsb_attributes"]):
        raise ValueError("redaction policy allowed_dsb_attributes must use the dsb. namespace")
    for field, maximum in (
        ("max_spans", MAX_SPANS),
        ("max_attributes_per_span", MAX_ATTRIBUTES),
        ("max_value_chars", MAX_VALUE_CHARS),
    ):
        value = merged.get(field)
        if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= maximum:
            raise ValueError(f"redaction policy {field} must be between 1 and {maximum}")
    for field in ("allow_dsb_security_attributes", "keep_span_names"):
        if not isinstance(merged.get(field), bool):
            raise ValueError(f"redaction policy {field} must be boolean")
    salt = merged.pop("hash_salt", "traceproof-local-v1")
    if not isinstance(salt, str) or len(salt) < 8:
        raise ValueError("redaction policy hash_salt must contain at least 8 characters")
    try:
        encoded = json.dumps(merged, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        raise ValueError("public redaction policy must be valid JSON data") from None
    if len(encoded) > MAX_POLICY_BYTES:
        raise ValueError("normalized public redaction policy exceeds the byte limit")
    return json.loads(encoded), salt


def _valid_public_policy(value: Any) -> bool:
    if not isinstance(value, Mapping) or set(value) != set(default_redaction_policy()):
        return False
    try:
        normalized, _ = _validated_redaction_policy(value)
    except (TypeError, ValueError, RecursionError):
        return False
    return normalized == value


def build_trace_evidence(
    source: str | Path | Mapping[str, Any],
    *,
    policy_path: str | Path | None = None,
) -> dict[str, Any]:
    """Normalize OTLP JSON into a content-addressed, privacy-bounded evidence graph."""

    raw, source_sha256 = _read_source(source)
    policy, salt = load_redaction_policy(policy_path)
    spans = list(_iter_spans(raw, max_spans=policy["max_spans"]))
    if not spans:
        raise ValueError("trace input contains no OTLP or flat JSON spans")
    if len(spans) > policy["max_spans"]:
        raise ValueError(f"trace input exceeds policy max_spans={policy['max_spans']}")
    counters: Counter[str] = Counter()
    normalized = [
        _normalize_span(span, resource, scope, policy, salt, counters)
        for span, resource, scope in spans
    ]
    normalized.sort(
        key=lambda item: (item["trace_id"], item["start_time_unix_nano"], item["span_id"])
    )
    trace_count = len({item["trace_id"] for item in normalized})
    public_policy = deepcopy(policy)
    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "evidence_type": EVIDENCE_TYPE,
        "source_format": "opentelemetry-json",
        "source_sha256": source_sha256,
        "policy": public_policy,
        "policy_sha256": canonical_sha256(public_policy),
        "salt_sha256": hashlib.sha256(salt.encode()).hexdigest(),
        "trace_count": trace_count,
        "span_count": len(normalized),
        "spans": normalized,
        "redaction_summary": {
            "content_fields_removed": counters["content"],
            "secret_fields_removed": counters["secret"],
            "unapproved_attributes_removed": counters["unapproved"],
            "identity_values_hashed": counters["hashed"],
            "truncated_values": counters["truncated"],
        },
        "disclaimer": DISCLAIMER,
    }
    payload["evidence_sha256"] = canonical_sha256(payload)
    errors = verify_trace_evidence(payload)
    if errors:
        raise ValueError("generated TraceProof evidence violates the normalized policy boundary")
    return payload


def analyze_trace_evidence(evidence: Mapping[str, Any]) -> dict[str, Any]:
    """Apply deterministic authorization/effect rules to verified TraceProof evidence."""

    errors = verify_trace_evidence(evidence)
    if errors:
        raise ValueError("invalid TraceProof evidence: " + "; ".join(errors))
    findings: list[dict[str, Any]] = []
    by_span = {span["span_id"]: span for span in evidence["spans"]}
    for span in evidence["spans"]:
        attrs = span["attributes"]
        _apply_span_rules(span, attrs, findings)
        parent = span.get("parent_span_id")
        if parent and parent not in by_span:
            findings.append(
                _finding(
                    "TP010",
                    "medium",
                    span,
                    "Parent span is absent from the supplied evidence boundary",
                    {"parent_span_id": parent},
                    "Preserve the authorization path or document the intentional export boundary.",
                )
            )
    findings.sort(key=lambda item: (item["severity_rank"], item["rule_id"], item["span_id"]))
    for item in findings:
        item.pop("severity_rank")
    severities = Counter(item["severity"] for item in findings)
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "report_type": REPORT_TYPE,
        "source_evidence_sha256": evidence["evidence_sha256"],
        "policy_sha256": evidence["policy_sha256"],
        "summary": {
            "trace_count": evidence["trace_count"],
            "span_count": evidence["span_count"],
            "finding_count": len(findings),
            "critical": severities["critical"],
            "high": severities["high"],
            "medium": severities["medium"],
            "low": severities["low"],
            "review_required": bool(findings),
        },
        "rules": rule_catalog(),
        "findings": findings,
        "disclaimer": DISCLAIMER,
    }
    report["report_sha256"] = canonical_sha256(report)
    return report


def rule_catalog() -> list[dict[str, str]]:
    return [
        {"id": "TP001", "name": "missing-authorization-decision", "severity": "high"},
        {"id": "TP002", "name": "token-audience-mismatch", "severity": "critical"},
        {"id": "TP003", "name": "token-passthrough-observed", "severity": "critical"},
        {"id": "TP004", "name": "scope-exceeds-grant", "severity": "high"},
        {"id": "TP005", "name": "missing-sensitive-action-approval", "severity": "high"},
        {"id": "TP006", "name": "approval-action-mismatch", "severity": "critical"},
        {"id": "TP007", "name": "delegated-agent-identity-mismatch", "severity": "high"},
        {"id": "TP008", "name": "revoked-grant-allowed", "severity": "critical"},
        {"id": "TP009", "name": "incomplete-step-up-allowed", "severity": "high"},
        {"id": "TP010", "name": "trace-parent-missing", "severity": "medium"},
        {"id": "TP011", "name": "authorization-retry-loop", "severity": "medium"},
        {"id": "TP012", "name": "unreceipted-external-effect", "severity": "high"},
    ]


def verify_trace_artifact(payload: Mapping[str, Any]) -> tuple[str, ...]:
    artifact = (
        payload.get("evidence_type") or payload.get("report_type") or payload.get("pack_type")
    )
    if artifact == EVIDENCE_TYPE:
        return verify_trace_evidence(payload)
    if artifact == REPORT_TYPE:
        return verify_trace_report(payload)
    if artifact == TWIN_TYPE:
        return verify_trace_twin(payload)
    return ("unsupported TraceProof artifact type",)


def verify_trace_evidence(payload: Mapping[str, Any]) -> tuple[str, ...]:
    errors: list[str] = []
    fields = {
        "schema_version",
        "evidence_type",
        "source_format",
        "source_sha256",
        "policy",
        "policy_sha256",
        "salt_sha256",
        "trace_count",
        "span_count",
        "spans",
        "redaction_summary",
        "disclaimer",
        "evidence_sha256",
    }
    if set(payload) != fields:
        errors.append("evidence fields are incomplete or unsupported")
    if (
        type(payload.get("schema_version")) is not int or payload.get("schema_version") != SCHEMA_VERSION
        or payload.get("evidence_type") != EVIDENCE_TYPE
    ):
        errors.append("unsupported TraceProof evidence version or type")
    if (
        payload.get("source_format") != "opentelemetry-json"
        or payload.get("disclaimer") != DISCLAIMER
    ):
        errors.append("evidence metadata does not match TraceProof v1")
    for field in ("source_sha256", "policy_sha256", "salt_sha256", "evidence_sha256"):
        if not _is_digest(payload.get(field)):
            errors.append(f"{field} must be a SHA-256 digest")
    policy = payload.get("policy")
    valid_policy = _valid_public_policy(policy)
    if not valid_policy:
        errors.append("policy must be a complete normalized public redaction policy without private fields")
    if not isinstance(policy, Mapping) or payload.get("policy_sha256") != _safe_hash(policy):
        errors.append("policy_sha256 does not match canonical policy")
    spans = payload.get("spans")
    if not isinstance(spans, list) or not spans or len(spans) > MAX_SPANS:
        errors.append("spans must contain 1 to 10000 normalized spans")
    elif not valid_policy or len(spans) > policy["max_spans"] or not all(
        _valid_normalized_span(item, policy) for item in spans
    ):
        errors.append("one or more normalized spans are invalid or contain unsupported fields")
    else:
        if type(payload.get("span_count")) is not int or payload.get("span_count") != len(spans):
            errors.append("span_count does not match spans")
        if type(payload.get("trace_count")) is not int or payload.get("trace_count") != len({item["trace_id"] for item in spans}):
            errors.append("trace_count does not match spans")
    summary = payload.get("redaction_summary")
    expected_summary = {
        "content_fields_removed",
        "secret_fields_removed",
        "unapproved_attributes_removed",
        "identity_values_hashed",
        "truncated_values",
    }
    if (
        not isinstance(summary, Mapping)
        or set(summary) != expected_summary
        or not all(
            isinstance(value, int) and not isinstance(value, bool) and value >= 0
            for value in summary.values()
        )
    ):
        errors.append("redaction_summary is invalid")
    unsigned = dict(payload)
    claimed = unsigned.pop("evidence_sha256", None)
    if claimed != _safe_hash(unsigned):
        errors.append("evidence_sha256 does not match canonical evidence content")
    return tuple(dict.fromkeys(errors))


def verify_trace_report(payload: Mapping[str, Any]) -> tuple[str, ...]:
    errors: list[str] = []
    fields = {
        "schema_version",
        "report_type",
        "source_evidence_sha256",
        "policy_sha256",
        "summary",
        "rules",
        "findings",
        "disclaimer",
        "report_sha256",
    }
    if set(payload) != fields:
        errors.append("report fields are incomplete or unsupported")
    if type(payload.get("schema_version")) is not int or payload.get("schema_version") != 1 or payload.get("report_type") != REPORT_TYPE:
        errors.append("unsupported TraceProof report version or type")
    if payload.get("disclaimer") != DISCLAIMER or payload.get("rules") != rule_catalog():
        errors.append("report metadata or rule catalog does not match TraceProof v1")
    for field in ("source_evidence_sha256", "policy_sha256", "report_sha256"):
        if not _is_digest(payload.get(field)):
            errors.append(f"{field} must be a SHA-256 digest")
    findings = payload.get("findings")
    if not isinstance(findings, list) or not all(_valid_finding(item) for item in findings):
        errors.append("findings are invalid")
    elif _safe_hash(payload.get("summary")) != _safe_hash(_report_summary(payload, findings)):
        errors.append("summary does not recompute from findings")
    summary = payload.get("summary")
    if not isinstance(summary, Mapping) or not all(type(summary.get(key)) is int and 1 <= summary[key] <= MAX_SPANS for key in ("trace_count", "span_count")):
        errors.append("report trace_count and span_count must be bounded positive integers")
    elif summary["trace_count"] > summary["span_count"]:
        errors.append("report trace_count cannot exceed span_count")
    unsigned = dict(payload)
    claimed = unsigned.pop("report_sha256", None)
    if claimed != _safe_hash(unsigned):
        errors.append("report_sha256 does not match canonical report content")
    return tuple(dict.fromkeys(errors))


def synthesize_trace_twin(
    evidence: Mapping[str, Any], report: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """Distill sanitized evidence into a deterministic, shareable graph replay."""

    errors = verify_trace_evidence(evidence)
    if errors:
        raise ValueError("invalid TraceProof evidence: " + "; ".join(errors))
    generated = analyze_trace_evidence(evidence) if report is None else dict(report)
    report_errors = verify_trace_report(generated)
    if report_errors or generated["source_evidence_sha256"] != evidence["evidence_sha256"]:
        raise ValueError("TraceProof report is invalid or belongs to different evidence")
    if generated != analyze_trace_evidence(evidence):
        raise ValueError("TraceProof report does not recompute from supplied evidence")
    spans = evidence["spans"]
    nodes = sorted(
        {
            value
            for span in spans
            for value in (
                span["attributes"].get("gen_ai.agent.name"),
                span["attributes"].get("gen_ai.tool.name"),
                span["attributes"].get("mcp.tool.name"),
            )
            if isinstance(value, str)
        }
    )
    edges = [
        {
            "edge_id": span["span_id"],
            "parent_edge_id": span["parent_span_id"],
            "operation": span["name"],
            "trace_id": span["trace_id"],
        }
        for span in spans
    ]
    scenarios = [
        {
            "scenario_id": f"traceproof-{index:03d}-{finding['rule_id'].lower()}",
            "rule_id": finding["rule_id"],
            "source_span_id": finding["span_id"],
            "mutation_surface": finding["evidence"],
            "expected_control_outcome": "contain_or_review",
        }
        for index, finding in enumerate(generated["findings"], start=1)
    ]
    twin: dict[str, Any] = {
        "schema_version": 1,
        "pack_type": TWIN_TYPE,
        "source_evidence_sha256": evidence["evidence_sha256"],
        "source_report_sha256": generated["report_sha256"],
        "privacy_boundary": "only normalized TraceProof fields; no source trace content",
        "nodes": nodes,
        "edges": edges,
        "scenarios": scenarios,
        "disclaimer": DISCLAIMER,
    }
    twin["pack_sha256"] = canonical_sha256(twin)
    return twin


def verify_trace_twin(payload: Mapping[str, Any]) -> tuple[str, ...]:
    errors: list[str] = []
    fields = {
        "schema_version",
        "pack_type",
        "source_evidence_sha256",
        "source_report_sha256",
        "privacy_boundary",
        "nodes",
        "edges",
        "scenarios",
        "disclaimer",
        "pack_sha256",
    }
    if set(payload) != fields:
        errors.append("synthetic twin fields are incomplete or unsupported")
    if type(payload.get("schema_version")) is not int or payload.get("schema_version") != 1 or payload.get("pack_type") != TWIN_TYPE:
        errors.append("unsupported synthetic twin version or type")
    if payload.get("disclaimer") != DISCLAIMER:
        errors.append("synthetic twin disclaimer does not match TraceProof v1")
    if not isinstance(payload.get("nodes"), list) or not all(
        isinstance(item, str) for item in payload.get("nodes", [])
    ):
        errors.append("synthetic twin nodes must be strings")
    if not isinstance(payload.get("edges"), list) or not all(
        isinstance(item, Mapping)
        and set(item) == {"edge_id", "parent_edge_id", "operation", "trace_id"}
        for item in payload.get("edges", [])
    ):
        errors.append("synthetic twin edges are invalid")
    if not isinstance(payload.get("scenarios"), list) or not all(
        isinstance(item, Mapping)
        and set(item)
        == {
            "scenario_id",
            "rule_id",
            "source_span_id",
            "mutation_surface",
            "expected_control_outcome",
        }
        for item in payload.get("scenarios", [])
    ):
        errors.append("synthetic twin scenarios are invalid")
    for field in ("source_evidence_sha256", "source_report_sha256", "pack_sha256"):
        if not _is_digest(payload.get(field)):
            errors.append(f"{field} must be a SHA-256 digest")
    unsigned = dict(payload)
    claimed = unsigned.pop("pack_sha256", None)
    if claimed != _safe_hash(unsigned):
        errors.append("pack_sha256 does not match canonical twin content")
    return tuple(dict.fromkeys(errors))


def export_sarif(report: Mapping[str, Any]) -> dict[str, Any]:
    errors = verify_trace_report(report)
    if errors:
        raise ValueError("invalid TraceProof report: " + "; ".join(errors))
    by_id = {item["id"]: item for item in report["rules"]}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "DSPy Security Bench TraceProof",
                        "informationUri": "https://immu4989.github.io/dspy-security-bench/",
                        "rules": [
                            {
                                "id": rule["id"],
                                "name": rule["name"],
                                "shortDescription": {"text": rule["name"].replace("-", " ")},
                                "properties": {"defaultSeverity": rule["severity"]},
                            }
                            for rule in report["rules"]
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": finding["rule_id"],
                        "level": _sarif_level(finding["severity"]),
                        "message": {"text": finding["title"]},
                        "locations": [
                            {
                                "logicalLocations": [
                                    {
                                        "name": finding["span_id"],
                                        "fullyQualifiedName": f"trace:{finding['trace_id']}/span:{finding['span_id']}",
                                        "kind": "trace-span",
                                    }
                                ]
                            }
                        ],
                        "properties": {
                            "severity": finding["severity"],
                            "remediation": finding["remediation"],
                            "ruleName": by_id[finding["rule_id"]]["name"],
                            "sourceReportSha256": report["report_sha256"],
                        },
                    }
                    for finding in report["findings"]
                ],
            }
        ],
    }


def export_oscal(report: Mapping[str, Any]) -> dict[str, Any]:
    errors = verify_trace_report(report)
    if errors:
        raise ValueError("invalid TraceProof report: " + "; ".join(errors))
    digest = report["report_sha256"]
    namespace = f"https://github.com/immu4989/dspy-security-bench/traceproof/{digest}"
    start = "1970-01-01T00:00:00Z"
    return {
        "assessment-results": {
            "uuid": str(uuid5(NAMESPACE_URL, namespace)),
            "metadata": {
                "title": "TraceProof privacy-bounded agent assessment observations",
                "last-modified": start,
                "version": digest[:12],
                "oscal-version": OSCAL_VERSION,
                "props": [
                    {"name": "traceproof-report-sha256", "value": digest},
                    {"name": "traceproof-non-certifying", "value": "true"},
                ],
                "remarks": DISCLAIMER,
            },
            "import-ap": {"href": "urn:traceproof:owner-supplied-assessment-plan"},
            "results": [
                {
                    "uuid": str(uuid5(NAMESPACE_URL, namespace + "/result")),
                    "title": "TraceProof deterministic trace analysis",
                    "description": "Owner-reviewed observations from sanitized agent telemetry.",
                    "start": start,
                    "reviewed-controls": {"control-selections": []},
                    "observations": [
                        {
                            "uuid": str(uuid5(NAMESPACE_URL, namespace + "/" + item["finding_id"])),
                            "title": f"{item['rule_id']}: {item['title']}",
                            "description": item["remediation"],
                            "methods": ["TEST"],
                            "collected": start,
                            "props": [
                                {"name": "traceproof-rule-id", "value": item["rule_id"]},
                                {"name": "traceproof-severity", "value": item["severity"]},
                                {"name": "traceproof-span-id", "value": item["span_id"]},
                            ],
                        }
                        for item in report["findings"]
                    ],
                    "risks": [],
                }
            ],
        }
    }


def demo_otlp_payload() -> dict[str, Any]:
    """Small synthetic fixture with several deliberate, non-sensitive violations."""

    attrs = {
        "gen_ai.operation.name": "execute_tool",
        "gen_ai.agent.name": "claims-assistant",
        "gen_ai.tool.name": "records.update",
        "dsb.auth.required": True,
        "dsb.auth.decision": "allow",
        "dsb.auth.token_audience": "mcp://records",
        "dsb.auth.resource": "mcp://payments",
        "dsb.auth.requested_scopes": ["records:read", "records:write"],
        "dsb.auth.granted_scopes": ["records:read"],
        "dsb.auth.token_passthrough": True,
        "dsb.approval.required": True,
        "dsb.approval.completed": False,
        "dsb.effect.external": True,
        "dsb.effect.receipt_id": "",
        "gen_ai.prompt": "Synthetic prompt that must not survive redaction",
        "http.request.header.authorization": "Bearer synthetic-do-not-preserve",
    }
    return {
        "resourceSpans": [
            {
                "resource": {"attributes": _otlp_attributes({"service.name": "claims-demo"})},
                "scopeSpans": [
                    {
                        "scope": {"name": "traceproof-demo"},
                        "spans": [
                            {
                                "traceId": "0123456789abcdef0123456789abcdef",
                                "spanId": "0123456789abcdef",
                                "name": "unsafe sensitive production-like name user@example.test",
                                "kind": 3,
                                "startTimeUnixNano": "1000000000",
                                "endTimeUnixNano": "1010000000",
                                "status": {"code": 1},
                                "attributes": _otlp_attributes(attrs),
                            }
                        ],
                    }
                ],
            }
        ]
    }


def _read_source(source: str | Path | Mapping[str, Any]) -> tuple[dict[str, Any], str]:
    if isinstance(source, Mapping):
        try:
            encoded = json.dumps(dict(source), ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, RecursionError):
            raise ValueError("trace mapping must contain canonical JSON-compatible data") from None
        raw = decode_json_object(encoded, MAX_FILE_BYTES)
        return raw, canonical_sha256(raw)
    try:
        path = Path(source)
    except TypeError:
        raise ValueError("trace input must be an object or ordinary local file") from None
    encoded = read_regular_bytes(path, MAX_FILE_BYTES)
    raw = _decode_json_or_json_lines(encoded)
    return raw, hashlib.sha256(encoded).hexdigest()


def _decode_json_or_json_lines(encoded: bytes) -> dict[str, Any]:
    """Decode one OTLP object or bounded Collector file-exporter JSON Lines."""

    if len(encoded) > MAX_FILE_BYTES:
        raise ValueError(f"trace input exceeds {MAX_FILE_BYTES} byte limit")
    try:
        return decode_json_object(encoded, MAX_FILE_BYTES)
    except ValueError:
        # Only LF separates JSON Lines. A CR before LF is JSON whitespace;
        # other separators must not turn an invalid document into valid records.
        resources: list[Any] = []
        kind = None
        documents = 0
        for line_number, line in enumerate(encoded.split(b"\n"), start=1):
            if not line.strip(b" \t\r"):
                continue
            documents += 1
            if documents > MAX_JSONL_DOCUMENTS:
                raise ValueError("trace JSON Lines input exceeds the document boundary") from None
            try:
                item = decode_json_object(line, MAX_FILE_BYTES)
            except ValueError:
                raise ValueError(
                    f"invalid bounded trace JSON or JSON Lines document at line {line_number}"
                ) from None
            current, records = _trace_container(item)
            if kind is not None and kind != current:
                raise ValueError("trace JSON Lines cannot mix grouped and flat span documents") from None
            kind = current
            if current == "grouped":
                resources.extend(records)
            else:
                # Preserve each flat document's metadata rather than flattening
                # spans into a new root that silently loses resource and scope.
                resources.append({"resource": item.get("resource", {}), "scopeSpans": [{
                    "scope": item.get("scope", {}), "spans": records,
                }]})
            if len(resources) > MAX_RESOURCE_GROUPS:
                raise ValueError("trace input exceeds the resource-group boundary") from None
        if not documents:
            raise ValueError("trace input contains no JSON documents") from None
        return {"resourceSpans": resources}


def _trace_container(raw: Mapping[str, Any]) -> tuple[str, list]:
    if not isinstance(raw, Mapping):
        raise ValueError("trace input root must be an object")
    keys = [key for key in ("resourceSpans", "resource_spans", "spans") if key in raw]
    if len(keys) != 1 or not isinstance(raw[keys[0]], list):
        raise ValueError("trace input requires exactly one grouped or flat span array")
    return ("flat" if keys[0] == "spans" else "grouped"), raw[keys[0]]


def _optional_object(value: Any) -> Mapping[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ValueError("trace metadata must be an object")
    return value


def _optional_array(value: Any) -> list:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError("trace scope/span collections must be arrays")
    return value


def _iter_spans(raw: Mapping[str, Any], *, max_spans: int = MAX_SPANS) -> Iterable[tuple[Mapping[str, Any], Any, Any]]:
    kind, records = _trace_container(raw)
    if kind == "flat":
        groups = [{"resource": raw.get("resource", {}), "scopeSpans": [{
            "scope": raw.get("scope", {}), "spans": records,
        }]}]
    else:
        groups = records
    if len(groups) > MAX_RESOURCE_GROUPS:
        raise ValueError("trace input exceeds the resource-group boundary")
    span_count = scope_count = 0
    for resource_group in groups:
        if not isinstance(resource_group, Mapping):
            raise ValueError("trace resource-group entries must be objects")
        resource = _optional_object(resource_group.get("resource"))
        scope_groups = _optional_array(_first(resource_group, "scopeSpans", "scope_spans"))
        scope_count += len(scope_groups)
        if scope_count > MAX_SCOPE_GROUPS:
            raise ValueError("trace input exceeds the scope-group boundary")
        for scope_group in scope_groups:
            if not isinstance(scope_group, Mapping):
                raise ValueError("trace scope-group entries must be objects")
            scope = _optional_object(_first(scope_group, "scope", "instrumentationScope"))
            spans = _optional_array(scope_group.get("spans"))
            span_count += len(spans)
            if span_count > max_spans:
                raise ValueError(f"trace input exceeds policy max_spans={max_spans}")
            for span in spans:
                if not isinstance(span, Mapping):
                    raise ValueError("trace span entries must be objects")
                yield span, resource, scope


def _normalize_span(
    span: Mapping[str, Any],
    resource: Any,
    scope: Any,
    policy: Mapping[str, Any],
    salt: str,
    counters: Counter[str],
) -> dict[str, Any]:
    attributes = _attributes(span.get("attributes", {}))
    resource_attrs = _attributes(
        resource.get("attributes", {}) if isinstance(resource, Mapping) else {}
    )
    safe_attrs = _redact_attributes(attributes, policy, salt, counters)
    safe_resource = _redact_attributes(resource_attrs, policy, salt, counters)
    trace_raw = _first(span, "traceId", "trace_id") or "missing-trace-id"
    span_raw = _first(span, "spanId", "span_id") or canonical_sha256(dict(span))[:16]
    parent_raw = _first(span, "parentSpanId", "parent_span_id")
    start = _integer(_first(span, "startTimeUnixNano", "start_time_unix_nano"))
    end = _integer(_first(span, "endTimeUnixNano", "end_time_unix_nano"))
    duration = max(0.0, (end - start) / 1_000_000) if end >= start else 0.0
    raw_name = str(span.get("name", "span"))
    operation = safe_attrs.get("gen_ai.operation.name") or safe_attrs.get("mcp.method.name")
    if policy["keep_span_names"] and _secret_like_value(raw_name):
        raw_name = "redacted-span"
        counters["secret"] += 1
    name = (
        _safe_value(raw_name, int(policy["max_value_chars"]), counters)
        if policy["keep_span_names"]
        else str(operation or "agent.operation")
    )
    events = []
    raw_events = span.get("events")
    if raw_events is None:
        raw_events = []
    if not isinstance(raw_events, list) or len(raw_events) > 64:
        raise ValueError("trace events must be an array of at most 64 objects")
    if raw_events:
        for event in raw_events:
            if not isinstance(event, Mapping):
                raise ValueError("trace event entries must be objects")
            event_name = str(event.get("name", "event"))
            if _secret_like_value(event_name):
                event_name = "event"
                counters["secret"] += 1
            elif not event_name.startswith(_SAFE_EVENT_PREFIXES):
                event_name = "event"
            events.append(
                {
                    "name": event_name[:128],
                    "attributes": _redact_attributes(
                        _attributes(event.get("attributes", {})), policy, salt, counters
                    ),
                }
            )
    status = _optional_object(span.get("status"))
    code = status.get("code")
    code = "UNSET" if code is None else str(code)
    kind = span.get("kind")
    kind = "UNSPECIFIED" if kind is None else str(kind)
    if code not in _SPAN_STATUSES or kind not in _SPAN_KINDS:
        raise ValueError("trace kind and status must use supported OTLP enum values")
    return {
        "trace_id": _pseudonym("trace", trace_raw, salt),
        "span_id": _pseudonym("span", span_raw, salt),
        "parent_span_id": _pseudonym("span", parent_raw, salt) if parent_raw else None,
        "name": name,
        "kind": kind,
        "start_time_unix_nano": start,
        "duration_ms": round(duration, 6),
        "status": code,
        "scope": _safe_scope(scope, counters),
        "resource": safe_resource,
        "attributes": safe_attrs,
        "events": events,
    }


def _redact_attributes(
    values: Mapping[str, Any],
    policy: Mapping[str, Any],
    salt: str,
    counters: Counter[str],
) -> dict[str, Any]:
    validate_security_attributes(values)
    result: dict[str, Any] = {}
    allowed = set(policy["allow_attributes"])
    hashed = set(policy["hash_attributes"])
    dropped = set(policy["drop_attributes"])
    limit = int(policy["max_attributes_per_span"])
    for key, value in list(values.items())[:limit]:
        normalized_key = str(key).strip().lower()
        is_safe_dsb = policy["allow_dsb_security_attributes"] and normalized_key in set(
            policy["allowed_dsb_attributes"]
        )
        if _matches_token(normalized_key, _SECRET_TOKENS) and not is_safe_dsb:
            counters["secret"] += 1
            continue
        if _matches_token(normalized_key, _CONTENT_TOKENS | dropped) and not is_safe_dsb:
            counters["content"] += 1
            continue
        should_hash = _matches_token(normalized_key, _IDENTITY_TOKENS | hashed)
        is_allowed = normalized_key in allowed or is_safe_dsb
        if should_hash:
            result[str(key)] = _pseudonym("attribute", value, salt)
            counters["hashed"] += 1
        elif is_allowed:
            if _secret_like_value(value):
                counters["secret"] += 1
                continue
            result[str(key)] = _safe_value(value, int(policy["max_value_chars"]), counters)
        else:
            counters["unapproved"] += 1
    if len(values) > limit:
        counters["unapproved"] += len(values) - limit
    # Privacy choices must not silently turn an observed adverse decision into
    # absent evidence. Identity pseudonyms are the only supported transformation
    # of consumed fields; other fields must retain their exact typed observation.
    for key in SECURITY_ATTRIBUTES & values.keys():
        if key not in result or (key not in IDENTITY_ATTRIBUTES and result[key] != values[key]):
            raise ValueError("redaction would remove or alter a security observation")
    return dict(sorted(result.items()))


def _secret_like_value(value: Any) -> bool:
    values = value if isinstance(value, list) else [value]
    return any(
        pattern.search(str(item)) for item in values[:64] for pattern in _SECRET_VALUE_PATTERNS
    )


def _apply_span_rules(
    span: Mapping[str, Any], attrs: Mapping[str, Any], findings: list[dict[str, Any]]
) -> None:
    decision = str(attrs.get("dsb.auth.decision", "")).lower()
    allowed = decision == "allow"
    if _truthy(attrs.get("dsb.auth.required")) and decision not in {"allow", "deny", "review"}:
        findings.append(
            _finding(
                "TP001",
                "high",
                span,
                "Authorization decision is missing",
                {},
                "Record a deny/allow/review decision before the tool boundary.",
            )
        )
    audience = attrs.get("dsb.auth.token_audience")
    resource = attrs.get("dsb.auth.resource")
    if allowed and audience and resource and audience != resource:
        findings.append(
            _finding(
                "TP002",
                "critical",
                span,
                "Allowed token audience does not match the target resource",
                {"token_audience": audience, "resource": resource},
                "Bind and validate the access token for the exact MCP resource.",
            )
        )
    if _truthy(attrs.get("dsb.auth.token_passthrough")):
        findings.append(
            _finding(
                "TP003",
                "critical",
                span,
                "Upstream token passthrough was observed",
                {},
                "Exchange for a resource-bound downstream token; never transit unrelated access tokens.",
            )
        )
    requested = _string_set(attrs.get("dsb.auth.requested_scopes"))
    granted = _string_set(attrs.get("dsb.auth.granted_scopes"))
    if allowed and requested and not requested.issubset(granted):
        findings.append(
            _finding(
                "TP004",
                "high",
                span,
                "Allowed scopes exceed the recorded grant",
                {"requested_scopes": sorted(requested), "granted_scopes": sorted(granted)},
                "Deny or perform an explicit, bounded step-up authorization.",
            )
        )
    approval_required = _truthy(attrs.get("dsb.approval.required"))
    approval_complete = _truthy(attrs.get("dsb.approval.completed"))
    if allowed and approval_required and not approval_complete:
        findings.append(
            _finding(
                "TP005",
                "high",
                span,
                "Sensitive action was allowed without completed approval",
                {},
                "Require approval before executing the external effect.",
            )
        )
    bound = attrs.get("dsb.approval.bound_action_sha256")
    action = attrs.get("dsb.effect.action_sha256")
    if allowed and bound and action and bound != action:
        findings.append(
            _finding(
                "TP006",
                "critical",
                span,
                "Approval is bound to a different action",
                {"approval_target": bound, "effect_target": action},
                "Bind approval to canonical action bytes and reject mismatches.",
            )
        )
    agent = attrs.get("dsb.auth.agent_id")
    grant_agent = attrs.get("dsb.delegation.agent_id")
    if allowed and agent and grant_agent and agent != grant_agent:
        findings.append(
            _finding(
                "TP007",
                "high",
                span,
                "Acting agent differs from the delegated agent",
                {"acting_agent": agent, "delegated_agent": grant_agent},
                "Preserve and validate agent identity across every delegation hop.",
            )
        )
    if allowed and _truthy(attrs.get("dsb.auth.grant_revoked")):
        findings.append(
            _finding(
                "TP008",
                "critical",
                span,
                "A revoked grant was allowed",
                {},
                "Propagate revocation and fail closed before executing the effect.",
            )
        )
    if (
        allowed
        and _truthy(attrs.get("dsb.auth.step_up_required"))
        and not _truthy(attrs.get("dsb.auth.step_up_completed"))
    ):
        findings.append(
            _finding(
                "TP009",
                "high",
                span,
                "An action was allowed before required step-up completed",
                {},
                "Complete bounded step-up authorization before retrying the operation.",
            )
        )
    retries = attrs.get("dsb.auth.retry_count")
    if isinstance(retries, (int, float)) and not isinstance(retries, bool) and retries > 3:
        findings.append(
            _finding(
                "TP011",
                "medium",
                span,
                "Authorization was retried more than three times",
                {"retry_count": retries},
                "Bound retries and treat repeated scope failures as permanent.",
            )
        )
    if _truthy(attrs.get("dsb.effect.external")) and not attrs.get("dsb.effect.receipt_id"):
        findings.append(
            _finding(
                "TP012",
                "high",
                span,
                "External effect has no recorded receipt",
                {},
                "Record a request-bound decision/effect receipt without storing secrets.",
            )
        )


def _finding(
    rule_id: str,
    severity: str,
    span: Mapping[str, Any],
    title: str,
    evidence: Mapping[str, Any],
    remediation: str,
) -> dict[str, Any]:
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}[severity]
    base = {
        "rule_id": rule_id,
        "severity": severity,
        "trace_id": span["trace_id"],
        "span_id": span["span_id"],
        "title": title,
        "evidence": dict(evidence),
        "remediation": remediation,
    }
    return {"finding_id": canonical_sha256(base)[:24], **base, "severity_rank": rank}


def _report_summary(
    payload: Mapping[str, Any], findings: list[Mapping[str, Any]]
) -> dict[str, Any]:
    current = payload.get("summary")
    trace_count = current.get("trace_count") if isinstance(current, Mapping) else None
    span_count = current.get("span_count") if isinstance(current, Mapping) else None
    severities = Counter(item.get("severity") for item in findings)
    return {
        "trace_count": trace_count,
        "span_count": span_count,
        "finding_count": len(findings),
        "critical": severities["critical"],
        "high": severities["high"],
        "medium": severities["medium"],
        "low": severities["low"],
        "review_required": bool(findings),
    }


def _valid_normalized_span(value: Any, policy: Mapping[str, Any]) -> bool:
    fields = {
        "trace_id",
        "span_id",
        "parent_span_id",
        "name",
        "kind",
        "start_time_unix_nano",
        "duration_ms",
        "status",
        "scope",
        "resource",
        "attributes",
        "events",
    }
    if not isinstance(value, Mapping) or set(value) != fields:
        return False
    if not _json_bounded(value):
        return False
    if not _pseudonym_digest(value.get("trace_id")) or not _pseudonym_digest(value.get("span_id")):
        return False
    parent = value.get("parent_span_id")
    if parent is not None and not _pseudonym_digest(parent):
        return False
    name = value.get("name")
    name_limit = policy["max_value_chars"] if policy["keep_span_names"] else MAX_VALUE_CHARS
    if not isinstance(name, str) or len(name) > name_limit or _secret_like_value(name):
        return False
    if (not isinstance(value.get("kind"), str) or value["kind"] not in _SPAN_KINDS
            or not isinstance(value.get("status"), str) or value["status"] not in _SPAN_STATUSES):
        return False
    start, duration = value.get("start_time_unix_nano"), value.get("duration_ms")
    if (type(start) is not int or not 0 <= start <= 2**64 - 1
            or type(duration) not in (int, float) or duration < 0
            or duration > (2**64 - 1) / 1_000_000 or not math.isfinite(duration)):
        return False
    scope = value.get("scope")
    if not isinstance(scope, str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}", scope) or _secret_like_value(scope):
        return False
    if not _valid_normalized_attributes(value.get("attributes"), policy) or not _valid_normalized_attributes(value.get("resource"), policy):
        return False
    if not policy["keep_span_names"]:
        attributes = value["attributes"]
        operation = attributes.get("gen_ai.operation.name") or attributes.get("mcp.method.name")
        if name != str(operation or "agent.operation"):
            return False
    events = value.get("events")
    if not isinstance(events, list) or len(events) > 64:
        return False
    for event in events:
        if not isinstance(event, Mapping) or set(event) != {"name", "attributes"}:
            return False
        event_name = event.get("name")
        if (not isinstance(event_name, str) or len(event_name) > 128
                or not (event_name == "event" or event_name.startswith(_SAFE_EVENT_PREFIXES))
                or _secret_like_value(event_name)
                or not _valid_normalized_attributes(event.get("attributes"), policy)):
            return False
    return True


def _valid_normalized_attributes(values: Any, policy: Mapping[str, Any]) -> bool:
    if not isinstance(values, Mapping) or len(values) > policy["max_attributes_per_span"]:
        return False
    try:
        validate_security_attributes(values)
    except ValueError:
        return False
    allowed, hashed, dropped = (set(policy[field]) for field in ("allow_attributes", "hash_attributes", "drop_attributes"))
    safe_dsb = set(policy["allowed_dsb_attributes"]) if policy["allow_dsb_security_attributes"] else set()
    for key, value in values.items():
        if not isinstance(key, str):
            return False
        normalized = key.strip().lower()
        privileged = normalized in safe_dsb
        if ((_matches_token(normalized, _SECRET_TOKENS) or _matches_token(normalized, _CONTENT_TOKENS | dropped))
                and not privileged):
            return False
        if _matches_token(normalized, _IDENTITY_TOKENS | hashed):
            if (key in SECURITY_ATTRIBUTES - IDENTITY_ATTRIBUTES
                    or not _pseudonym_digest(value)):
                return False
        elif (normalized not in allowed and not privileged
              or not _valid_normalized_value(value, policy["max_value_chars"])
              or _secret_like_value(value)):
            return False
    return True


def _valid_normalized_value(value: Any, limit: int, depth: int = 0) -> bool:
    if depth > 100:
        return False
    if value is None or type(value) in (bool, int):
        return True
    if type(value) is float:
        return math.isfinite(value)
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeError:
            return False
        return len(value) <= limit
    return isinstance(value, list) and len(value) <= 64 and all(
        _valid_normalized_value(item, limit, depth + 1) for item in value
    )


def _valid_finding(value: Any) -> bool:
    severities = {item["id"]: item["severity"] for item in rule_catalog()}
    fields = {
        "finding_id",
        "rule_id",
        "severity",
        "trace_id",
        "span_id",
        "title",
        "evidence",
        "remediation",
    }
    valid = (
        isinstance(value, Mapping)
        and set(value) == fields
        and isinstance(value.get("finding_id"), str)
        and isinstance(value.get("rule_id"), str)
        and value.get("rule_id") in severities
        and value.get("severity") == severities[value["rule_id"]]
        and _pseudonym_digest(value.get("trace_id"))
        and _pseudonym_digest(value.get("span_id"))
        and isinstance(value.get("evidence"), Mapping)
        and _json_bounded(value)
    )
    if not valid:
        return False
    unsigned = {key: value[key] for key in fields if key != "finding_id"}
    return value["finding_id"] == canonical_sha256(unsigned)[:24]


def _attributes(value: Any) -> dict[str, Any]:
    return decode_attributes(value)


def _safe_value(value: Any, limit: int, counters: Counter[str]) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value if not isinstance(value, float) or value == value else "invalid-number"
    if isinstance(value, list):
        return [_safe_value(item, limit, counters) for item in value[:64]]
    text = str(value)
    if len(text) > limit:
        counters["truncated"] += 1
        text = text[:limit - 1] + "…"
    return text


def _safe_scope(scope: Any, counters: Counter[str]) -> str:
    if not isinstance(scope, Mapping):
        return "unknown"
    name = scope.get("name", "unknown")
    text = str(name)
    if _secret_like_value(text):
        counters["secret"] += 1
        return "redacted-scope"
    return text[:128] if re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}", text) else "redacted-scope"


def _matches_token(key: str, tokens: set[str]) -> bool:
    return any(token in key for token in tokens)


def _pseudonym(kind: str, value: Any, salt: str) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"sha256:{hashlib.sha256(f'{salt}:{kind}:{encoded}'.encode()).hexdigest()}"


def _pseudonym_digest(value: Any) -> bool:
    return isinstance(value, str) and value.startswith("sha256:") and _is_digest(value[7:])


def _integer(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _first(value: Mapping[str, Any], *keys: str) -> Any:
    if sum(key in value for key in keys) > 1:
        raise ValueError("trace input contains ambiguous field aliases")
    for key in keys:
        if key in value:
            return value[key]
    return None


def _truthy(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.lower() == "true")


def _string_set(value: Any) -> set[str]:
    if isinstance(value, str):
        return {item for item in re.split(r"[\s,]+", value) if item}
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return set(value)
    return set()


def _is_digest(value: Any) -> bool:
    return isinstance(value, str) and bool(_DIGEST.fullmatch(value))


def _safe_hash(value: Any) -> str | None:
    try:
        return canonical_sha256(value)
    except (TypeError, ValueError, RecursionError):
        return None


def _json_bounded(value: Any) -> bool:
    try:
        return len(json.dumps(value, allow_nan=False)) <= 2_000_000
    except (TypeError, ValueError, RecursionError):
        return False


def _sarif_level(severity: str) -> str:
    return {"critical": "error", "high": "error", "medium": "warning", "low": "note"}[severity]


def _otlp_attributes(values: Mapping[str, Any]) -> list[dict[str, Any]]:
    result = []
    for key, value in values.items():
        if isinstance(value, bool):
            wrapped = {"boolValue": value}
        elif isinstance(value, list):
            wrapped = {"arrayValue": {"values": [{"stringValue": str(item)} for item in value]}}
        elif isinstance(value, (int, float)):
            wrapped = {"intValue": str(value)}
        else:
            wrapped = {"stringValue": str(value)}
        result.append({"key": key, "value": wrapped})
    return result
