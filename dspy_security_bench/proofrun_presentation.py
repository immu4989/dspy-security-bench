"""Shared fixed language for presentations of freshly computed review decisions."""

BOUNDARY = "Evidence-verification success is not deployment approval, assessment success, proof of complete requirements, or independent execution reproduction."


def assessment_projection(value):
    """Only fixed typed assessment fields enter fresh review presentations.

    This is a renderer boundary, not verification of a saved assessment.
    Unexpected fields are omitted and malformed known values are not displayed.
    """
    if not isinstance(value, dict):
        return None
    count, review = value.get("trace_finding_count"), value.get("trace_review_required")
    if (type(count) is not int or not 0 <= count <= 120000
            or type(review) is not bool or review != (count > 0)):
        return None
    result = {"trace_finding_count": count, "trace_review_required": review, "mcp": None}
    mcp = value.get("mcp")
    if mcp is None:
        return result
    if not isinstance(mcp, dict):
        return None
    count_fields = ("failed_check_count", "unobserved_check_count", "http_observation_count",
                    "stdio_observation_count", "unknown_transport_observation_count")
    if (mcp.get("status") not in ("conformance_ready", "review_required", "not_applicable")
            or type(mcp.get("coverage_complete")) is not bool
            or any(type(mcp.get(key)) is not int or not 0 <= mcp[key] <= (
                9 if key.endswith("check_count") else 10000
            ) for key in count_fields)):
        return None
    clear = (mcp["coverage_complete"] and mcp["failed_check_count"] == 0
             and mcp["unobserved_check_count"] == 0 and mcp["unknown_transport_observation_count"] == 0)
    if (mcp["status"] == "conformance_ready" and not (clear and mcp["http_observation_count"] > 0)
            or mcp["status"] == "not_applicable" and not (
                clear and mcp["http_observation_count"] == 0 and mcp["stdio_observation_count"] > 0
            )):
        return None
    result["mcp"] = {key: mcp[key] for key in ("status", "coverage_complete", *count_fields)}
    return result

ENTRY_REASONS = {
    "invalid_input": "Required input could not be read as bounded strict JSON from an ordinary local file.",
    "pin_mismatch": "Required artifact bytes do not match the owner's exact file pin.",
    "bundle_type_mismatch": "The pinned artifact has a different bundle type than the required evidence slot.",
    "byte_budget_exceeded": "Required evidence was not reviewed within the input byte budget; it is an error, not a skipped requirement.",
}

ADVICE = {
    "invalid_input": "Check the retained file and local path without publishing its contents.",
    "invalid_plan": "Correct the owner-controlled plan; keep every required evidence slot visible.",
    "invalid_policy": "Correct the explicitly selected policy before retrying.",
    "policy_not_applicable": "Select the appropriate structural or repeated-trial review policy.",
    "pin_mismatch": "Restore the expected artifact or obtain an independently approved pin change.",
    "plan_pin_mismatch": "Restore the expected plan or obtain an independently approved requirement change.",
    "bundle_type_mismatch": "Supply the artifact type required by the owner-controlled plan.",
    "not_eligible": "Review native limitations and eligibility rules; do not omit unfavorable evidence.",
    "attestation_unverified": "Establish the required provenance; offline consistency is not a substitute for authentication.",
    "byte_budget_exceeded": "Reduce artifact size within the protocol and rerun the complete plan; do not drop requirements.",
}
