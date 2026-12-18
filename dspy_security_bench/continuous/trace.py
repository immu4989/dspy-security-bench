"""Typed, source-redacted monitoring of bound TraceProof assessment evidence.

This profile requires zero recorded trace findings and a supplied HTTP-ready MCP
assessment. It is not a universal judgment about STDIO, deployment approval, or
proof that a declared runtime/repository identifies the observed system.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.trace.evidence import BUNDLE_TYPE, verify_trace_submission_bundle
from dspy_security_bench.trace.mcp import (
    SPECIFICATION_REVISION,
    analyze_mcp_authorization,
    mcp_requirement_catalog,
)
from dspy_security_bench.trace.proof import MAX_SPANS, analyze_trace_evidence, rule_catalog

TRACE_BUNDLE_KIND = "trace-bundle"
NORMALIZATION_PROTOCOL = "continuous-trace-assessment-v1"
PREFIX = "summary.trace_assessment."
_SOURCE_ERROR = "TraceProof monitoring requires a valid bound evidence bundle; source details withheld"
_SNAPSHOT_ERROR = "TraceProof monitoring identity or metrics do not match the typed assessment profile"
CHECK_IDS = tuple(item["id"] for item in mcp_requirement_catalog())
REQUIRED_IDS = tuple(item["id"] for item in mcp_requirement_catalog() if item["required_for_http"])
CHECK_FIELDS = ("applicable_spans", "observed_spans", "missing_spans", "failed_spans", "unclassified_spans")
TRACE_FIELDS = ("trace_count", "span_count", "finding_count", "critical", "high", "medium", "low", "review_required")
MCP_FIELDS = (
    "report_included", "observation_count", "http_observation_count", "stdio_observation_count",
    "unknown_transport_observation_count", "coverage_complete", "conformance_ready", "review_required",
    "pass", "fail", "not_observed", "not_applicable", "required_check_count", "required_pass_count",
)
IDENTITY_CONSTANTS = {
    "normalization_protocol": NORMALIZATION_PROTOCOL,
    "trace_evidence_schema_version": 1,
    "trace_report_schema_version": 1,
    "mcp_report_schema_version": 2,
    "mcp_specification_revision": SPECIFICATION_REVISION,
    "mcp_requirement_catalog_sha256": canonical_sha256(mcp_requirement_catalog()),
    "trace_rule_catalog_sha256": canonical_sha256(rule_catalog()),
}
IDENTITY_DIGESTS = (
    "redaction_policy_sha256", "pseudonym_salt_sha256", "declared_source_scope_sha256", "measurement_design_sha256",
)
IDENTITY_FIELDS = frozenset((*IDENTITY_CONSTANTS, *IDENTITY_DIGESTS))
_FLAGS = frozenset(("trace.review_required", "mcp.report_included", "mcp.coverage_complete",
                    "mcp.conformance_ready", "mcp.review_required"))
_POPULATIONS = frozenset(("trace.trace_count", "trace.span_count", "mcp.observation_count",
                          "mcp.http_observation_count", "mcp.stdio_observation_count",
                          "mcp.unknown_transport_observation_count"))
_CHECK_COUNTS = frozenset(("pass", "fail", "not_observed", "not_applicable", "required_check_count", "required_pass_count"))
METRIC_BOUNDS = {
    **{PREFIX + "trace." + name: (1 if name in {"trace_count", "span_count"} else 0,
                                  1 if name == "review_required" else MAX_SPANS if name in {"trace_count", "span_count"}
                                  else MAX_SPANS * len(rule_catalog())) for name in TRACE_FIELDS},
    **{PREFIX + "mcp." + name: (0, 1 if "mcp." + name in _FLAGS else
                                len(REQUIRED_IDS) if name.startswith("required_") else
                                len(CHECK_IDS) if name in _CHECK_COUNTS else MAX_SPANS) for name in MCP_FIELDS},
    **{PREFIX + "checks." + identifier + "." + field: (0, MAX_SPANS)
       for identifier in CHECK_IDS for field in CHECK_FIELDS},
}


def verify_trace_bundle(payload: Any) -> tuple[str, tuple[str, ...]]:
    """Admit native-valid evidence, including adverse and reference bundles."""
    try:
        if (not isinstance(payload, Mapping) or payload.get("bundle_type") != BUNDLE_TYPE
                or verify_trace_submission_bundle(payload).errors):
            return TRACE_BUNDLE_KIND, (_SOURCE_ERROR,)
    except (TypeError, ValueError, KeyError, AttributeError, OverflowError, RecursionError):
        return TRACE_BUNDLE_KIND, (_SOURCE_ERROR,)
    return TRACE_BUNDLE_KIND, ()


def trace_projection(payload: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Recompute the fixed numeric projection without copying source strings.

    Callers must keep supplied local JSON objects stable during this operation.
    The declared source scope is a content fingerprint, not authenticated identity.
    Missing MCP has report_included=0 and zero placeholders, never a passing state.
    """
    if verify_trace_bundle(payload)[1]:
        raise ValueError(_SOURCE_ERROR)
    try:
        evidence = payload["evidence"]
        trace = analyze_trace_evidence(evidence)["summary"]
        trace_values = {name: int(trace[name]) for name in TRACE_FIELDS}
        mcp_values = dict.fromkeys(MCP_FIELDS, 0)
        check_values = {identifier: dict.fromkeys(CHECK_FIELDS, 0) for identifier in CHECK_IDS}
        if payload["mcp_report"] is not None:
            report = analyze_mcp_authorization(evidence)
            mcp_values = {"report_included": 1, **{
                name: int(report["summary"][name]) for name in MCP_FIELDS if name != "report_included"
            }}
            check_values = {check["id"]: {field: check[field] for field in CHECK_FIELDS}
                            for check in report["checks"]}
        summary = {"trace_assessment": {"trace": trace_values, "mcp": mcp_values, "checks": check_values}}
        flat = _flat_metrics(summary)
        identity = {
            **IDENTITY_CONSTANTS,
            "redaction_policy_sha256": evidence["policy_sha256"],
            "pseudonym_salt_sha256": evidence["salt_sha256"],
            "declared_source_scope_sha256": canonical_sha256({
                "runtime": payload["submission"]["runtime"],
                "source_repository_url": payload["submission"]["source_repository_url"],
            }),
            "measurement_design_sha256": _measurement_design_sha256(flat),
        }
        if validate_trace_snapshot(identity, flat):
            raise ValueError(_SOURCE_ERROR)
        return identity, summary
    except (TypeError, ValueError, KeyError, AttributeError, OverflowError, RecursionError):
        raise ValueError(_SOURCE_ERROR) from None


def validate_trace_snapshot(identity: Any, flat_metrics: Any) -> tuple[str, ...]:
    """Validate exact fields and arithmetic, not authenticity of a saved snapshot."""
    try:
        valid = _valid_snapshot(identity, flat_metrics)
    except (TypeError, ValueError, KeyError, AttributeError, OverflowError, RecursionError):
        valid = False
    return () if valid else (_SNAPSHOT_ERROR,)


def _valid_snapshot(identity, metrics):
    if (not isinstance(identity, Mapping) or set(identity) != IDENTITY_FIELDS
            or not isinstance(metrics, Mapping) or set(metrics) != set(METRIC_BOUNDS)):
        return False
    if any(type(identity[name]) is not type(expected) or identity[name] != expected
           for name, expected in IDENTITY_CONSTANTS.items()):
        return False
    if any(not _digest(identity[name]) for name in IDENTITY_DIGESTS):
        return False
    if any(not _bounded_integer(metrics[name], minimum, maximum)
           for name, (minimum, maximum) in METRIC_BOUNDS.items()):
        return False
    trace = {name: int(metrics[PREFIX + "trace." + name]) for name in TRACE_FIELDS}
    mcp = {name: int(metrics[PREFIX + "mcp." + name]) for name in MCP_FIELDS}
    checks = {identifier: {field: int(metrics[PREFIX + "checks." + identifier + "." + field])
                           for field in CHECK_FIELDS} for identifier in CHECK_IDS}
    if (trace["trace_count"] > trace["span_count"]
            or trace["finding_count"] > trace["span_count"] * len(rule_catalog())
            or trace["finding_count"] != sum(trace[name] for name in ("critical", "high", "medium", "low"))
            or trace["review_required"] != int(trace["finding_count"] > 0)):
        return False
    if identity["measurement_design_sha256"] != _measurement_design_sha256(metrics):
        return False
    if not mcp["report_included"]:
        return not any(mcp.values()) and not any(value for check in checks.values() for value in check.values())
    if (mcp["observation_count"] > trace["span_count"]
            or mcp["observation_count"] != sum(mcp[name] for name in (
                "http_observation_count", "stdio_observation_count", "unknown_transport_observation_count"))
            or mcp["required_check_count"] != len(REQUIRED_IDS)):
        return False
    statuses = {}
    for identifier, check in checks.items():
        if (check["applicable_spans"] != check["observed_spans"] + check["missing_spans"]
                or check["failed_spans"] > check["observed_spans"]
                or check["applicable_spans"] > mcp["http_observation_count"]
                or identifier in REQUIRED_IDS and check["applicable_spans"] != mcp["http_observation_count"]
                or check["unclassified_spans"] != mcp["unknown_transport_observation_count"]):
            return False
        statuses[identifier] = (
            "not_observed" if not mcp["observation_count"] else "fail" if check["failed_spans"] else
            "not_observed" if check["unclassified_spans"] or check["missing_spans"] else
            "pass" if check["observed_spans"] else "not_applicable"
        )
    if (any(mcp[status] != sum(value == status for value in statuses.values())
            for status in ("pass", "fail", "not_observed", "not_applicable"))
            or mcp["required_pass_count"] != sum(statuses[identifier] == "pass" for identifier in REQUIRED_IDS)):
        return False
    coverage = bool(mcp["observation_count"]) and not mcp["unknown_transport_observation_count"] and not any(
        check["missing_spans"] for check in checks.values())
    ready = (bool(mcp["http_observation_count"]) and coverage
             and mcp["required_pass_count"] == len(REQUIRED_IDS) and not mcp["fail"])
    review = not coverage or bool(mcp["fail"]) or bool(mcp["not_observed"])
    return (mcp["coverage_complete"] == int(coverage) and mcp["conformance_ready"] == int(ready)
            and mcp["review_required"] == int(review))


def trace_review_required(flat_metrics: Mapping[str, Any]) -> bool:
    """Missing, malformed, or unmet declared profile always requires review."""
    try:
        if (not isinstance(flat_metrics, Mapping) or set(flat_metrics) != set(METRIC_BOUNDS)
                or any(not _bounded_integer(flat_metrics[name], minimum, maximum)
                       for name, (minimum, maximum) in METRIC_BOUNDS.items())):
            return True
        # Validate the arithmetic without pretending to authenticate an identity.
        # Identity-independent constants/digests are synthetic placeholders here.
        arithmetic_identity = {**IDENTITY_CONSTANTS, **dict.fromkeys(IDENTITY_DIGESTS, "0" * 64),
                               "measurement_design_sha256": _measurement_design_sha256(flat_metrics)}
        if validate_trace_snapshot(arithmetic_identity, flat_metrics):
            return True
        return (flat_metrics[PREFIX + "trace.finding_count"] != 0
                or flat_metrics[PREFIX + "mcp.report_included"] != 1
                or flat_metrics[PREFIX + "mcp.conformance_ready"] != 1)
    except (TypeError, ValueError, KeyError, AttributeError, OverflowError):
        return True


def trace_metric_direction(metric: str) -> str | None:
    """Explicit meanings only; changed populations cannot consume a tolerance."""
    if metric not in METRIC_BOUNDS:
        return None
    name = metric.removeprefix(PREFIX)
    if name in _POPULATIONS or name == "mcp.report_included" or name.endswith(".applicable_spans"):
        return "change_requires_review"
    if name.startswith("trace.") or name in {
        "mcp.review_required", "mcp.fail", "mcp.not_observed",
    } or name.endswith((".missing_spans", ".failed_spans", ".unclassified_spans")):
        return "lower_is_better"
    if name in {"mcp.coverage_complete", "mcp.conformance_ready"} or name.endswith(".observed_spans"):
        return "higher_is_better"
    return "change_requires_review"


def _measurement_design_sha256(metrics):
    names = {*_POPULATIONS, "mcp.report_included", *(
        "checks." + identifier + ".applicable_spans" for identifier in CHECK_IDS
    )}
    return canonical_sha256({name: int(metrics[PREFIX + name]) for name in sorted(names)})


def _flat_metrics(summary):
    values = summary["trace_assessment"]
    return {
        **{PREFIX + family + "." + name: value for family in ("trace", "mcp") for name, value in values[family].items()},
        **{PREFIX + "checks." + identifier + "." + name: value
           for identifier, check in values["checks"].items() for name, value in check.items()},
    }


def _bounded_integer(value, minimum, maximum):
    return type(value) in (int, float) and minimum <= value <= maximum and int(value) == value


def _digest(value):
    return type(value) is str and len(value) == 64 and all(char in "0123456789abcdef" for char in value)
