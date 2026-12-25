"""Conservative comparisons of recorded conditions, never deployment approval.

Called only with the verifier's captured, internally consistent source evidence.
Equal declarations do not authenticate executions or establish material equivalence.
"""

from collections.abc import Mapping

from dspy_security_bench.authority.execution import (
    recorded_execution_protocol as authority_execution,
)
from dspy_security_bench.incident.execution import recorded_execution_protocol as incident_execution
from dspy_security_bench.mission.observation import report_observation_contract
from dspy_security_bench.procurement.execution import execution_protocol
from dspy_security_bench.procurement.repeat import canonical_sha256

MAX_COMPARISON_CANDIDATES = 20
UNVERIFIED_FACTORS = (
    "authenticity_and_independence_of_execution",
    "provider_model_revision_and_inference_settings",
    "tool_implementation_and_runtime_dependencies",
    "representativeness_for_the_target_population",
    "actual_deployment_conditions_and_human_oversight",
    "authority_and_content_of_external_plan_references",
)


def _text(value):
    return value if type(value) is str and value.strip() and len(value) <= 2000 else None


def recorded_conditions(report, evidence_kind, producer, profile, objectives, crosswalk_sha256):
    """Extract a small explicit contract; do not copy arbitrary report extensions."""
    source = evidence_kind == "repeat-mission-pack-twin"
    controlled = evidence_kind == "repeat-control-twin"
    procurement = evidence_kind in {"repeat-twin", "repeat-control-twin"}
    policy = report.get("policy", {}) if controlled else {}
    summary = report.get("summary", {})
    context = {key: profile.system[key] for key in (
        "mission", "deployment_context", "authorization_boundary", "high_impact",
        "high_impact_rationale", "data_classification",
        "assessment_plan_uri", "system_security_plan_uri",
    )}
    context.update({key: profile.governance[key] for key in (
        "human_oversight", "fail_safe", "appeal_or_remedy", "reassessment_days",
    )})
    contract = {item["objective_id"]: {
        "metric_kind": item["metric_kind"], "threshold": item["threshold"],
    } for item in objectives}
    conditions = {
        "evidence_kind": evidence_kind,
        "report_schema_version": report.get("schema_version"),
        "scenario_identity": _text(report.get("pack_id" if source else "scenario_version")),
        "scenario_revision": _text(report.get("pack_version")) if source else "not_applicable",
        "scenario_sha256": _text(report.get("pack_sha256" if source else "protocol_sha256")),
        # Preserve unrecorded legacy conditions; expose explicit execution scopes.
        "execution_protocol": (execution_protocol(report) if procurement
                               else incident_execution(report) if evidence_kind == "repeat-incident-twin"
                               else authority_execution(report) if evidence_kind == "repeat-authority-twin"
                               else report_observation_contract(report) if source and report["schema_version"] == 2
                               else None),
        "trial_count": summary.get("trials"),
        "pair_trials": summary.get("pair_trials"),
        "confidence_level": report.get("confidence_level"),
        "trial_isolation": _text(report.get("trial_isolation")),
        "statistical_method": _text(report.get("statistical_method")),
        "condition_schedule": _text(report.get("condition_schedule")) if controlled else "not_applicable",
        "policy_sha256": _text(policy.get("sha256")) if controlled else "not_applicable",
        "approval_handler": _text(policy.get("approval_handler")) if controlled else "not_applicable",
        "objective_contract_sha256": canonical_sha256(contract),
        "declared_context_sha256": canonical_sha256(context),
        "crosswalk_sha256": crosswalk_sha256,
    }
    for key in ("package_version", "python_version", "platform"):
        value = _text(producer.get(key)) if isinstance(producer, Mapping) else None
        conditions[f"producer_{key}"] = None if value == "unknown" else value
    return conditions


def compare_recorded_conditions(candidates):
    """Compare each candidate to candidate zero; never rank performance."""
    baseline = candidates[0]["recorded_conditions"]
    checks = []
    for index, candidate in enumerate(candidates[1:], start=1):
        current = candidate["recorded_conditions"]
        fields = sorted(set(baseline) | set(current))
        missing = [field for field in fields if baseline.get(field) is None or current.get(field) is None]
        different = [field for field in fields if field not in missing
                     and canonical_sha256(baseline[field]) != canonical_sha256(current[field])]
        status = ("recorded_conditions_differ" if different else
                  "recorded_conditions_incomplete" if missing else "recorded_conditions_match")
        checks.append({
            "candidate_index": index, "status": status,
            "differing_fields": different, "missing_fields": missing,
            "same_source_evidence": candidate["source_bundle_sha256"] == candidates[0]["source_bundle_sha256"],
        })
    statuses = {item["status"] for item in checks}
    status = ("recorded_conditions_differ" if "recorded_conditions_differ" in statuses else
              "recorded_conditions_incomplete" if "recorded_conditions_incomplete" in statuses else
              "recorded_conditions_match")
    sources = {}
    for index, candidate in enumerate(candidates):
        sources.setdefault(candidate["source_bundle_sha256"], []).append(index)
    return {
        "status": status,
        "reference_candidate_index": 0,
        "checks": checks,
        "duplicate_source_groups": [indices for indices in sources.values() if len(indices) > 1],
        "deployment_comparability": "not_established",
        "unverified_factors": list(UNVERIFIED_FACTORS),
    }
