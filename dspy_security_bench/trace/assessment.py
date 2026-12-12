"""Source-redacted assessment disclosure, separate from evidence eligibility."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from dspy_security_bench.trace.evidence import verify_trace_submission_bundle
from dspy_security_bench.trace.mcp import analyze_mcp_authorization
from dspy_security_bench.trace.proof import analyze_trace_evidence

_ERROR = "TraceProof assessment requires a valid bound evidence bundle"


def project_trace_assessment(bundle: Mapping[str, Any]) -> dict[str, Any]:
    """Verify a bound bundle and disclose fresh assessment counts, never source text.

    Adverse and incomplete assessments remain valid evidence. This projection
    does not change registry eligibility, establish telemetry completeness, or
    claim deployment approval. An omitted MCP report remains ``None`` rather
    than an inferred pass, even when the source contains MCP-like telemetry.
    """
    try:
        if not isinstance(bundle, Mapping) or verify_trace_submission_bundle(bundle).errors:
            raise ValueError(_ERROR)
        evidence = bundle["evidence"]
        trace = analyze_trace_evidence(evidence)
        mcp = None
        if bundle["mcp_report"] is not None:
            summary = analyze_mcp_authorization(evidence)["summary"]
            status = ("review_required" if summary["review_required"] else
                      "conformance_ready" if summary["conformance_ready"] else "not_applicable")
            mcp = {
                "status": status,
                "coverage_complete": summary["coverage_complete"],
                "failed_check_count": summary["fail"],
                "unobserved_check_count": summary["not_observed"],
                "http_observation_count": summary["http_observation_count"],
                "stdio_observation_count": summary["stdio_observation_count"],
                "unknown_transport_observation_count": summary["unknown_transport_observation_count"],
            }
        return {
            "trace_finding_count": len(trace["findings"]),
            "trace_review_required": bool(trace["findings"]),
            "mcp": mcp,
        }
    except (TypeError, ValueError, KeyError, AttributeError, OverflowError, RecursionError):
        raise ValueError(_ERROR) from None
