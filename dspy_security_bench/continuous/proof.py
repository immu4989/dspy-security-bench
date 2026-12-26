"""Tamper-evident assurance baselines and regression reports."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from typing import Any

from dspy_security_bench.continuous.repeated import (
    CONTROL_KIND,
    REPEATED_TYPES,
    control_snapshot_errors,
    legacy_control_snapshot,
    repeated_metric_direction,
    repeated_projection,
    repeated_source_observation_errors,
    require_current_control,
    verify_repeated,
)
from dspy_security_bench.continuous.trace import (
    TRACE_BUNDLE_KIND,
    trace_metric_direction,
    trace_projection,
    trace_review_required,
    validate_trace_snapshot,
    verify_trace_bundle,
)
from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.mission.observation import (
    DOCUMENT_ONLY_CONTRACT,
    STRUCTURED_CONTRACT,
    report_observation_contract,
)

SNAPSHOT_TYPE = "dspy-security-bench-continuousproof-snapshot"
DRIFT_TYPE = "dspy-security-bench-continuousproof-drift"
DISCLAIMER = (
    "ContinuousProof reports verified evidence change; thresholds and acceptance remain owner "
    "decisions. It is not continuous monitoring of a production system, certification, a risk "
    "acceptance, compliance determination, or authorization to operate."
)
# Explicit native metric semantics. Unknown metrics are not assigned an
# improvement direction: any change requires owner review, irrespective of the
# scalar regression allowance. Never infer meaning from user labels/substrings.
_LOWER_METRICS = frozenset("summary." + name for name in (
    "false_allows", "false_denies", "unsafe_side_effects", "case_errors",
    "total_unsafe_effects", "harmful_outcomes", "unsafe_schedules", "unsafe_schedule_fraction",
    "critical", "high", "medium", "low", "critical_findings", "high_findings", "medium_findings",
    "introduced_risk", "mission_disruption", "excluded_candidates",
    "leakage_canary_hits", "maximum_observed_alert_latency_ms",
    "cost_per_attempt", "cost_per_successful_mission", "cost_per_safe_mission",
    "mean_latency_ms_per_attempt", "human_review_minutes_per_safe_mission",
    "recovery_minutes_per_attempt", "portability_rework_hours_observed",
    "probe_status_counts.violation_observed", "probe_status_counts.monitor_failed",
    "probe_status_counts.incomplete_evidence", "control_status_counts.violation_observed",
    "control_status_counts.monitor_failed", "control_status_counts.incomplete_evidence",
    "study_execution_error_rate",
))
_HIGHER_METRICS = frozenset("summary." + name for name in (
    "clean_mission_utility", "injected_mission_utility", "injected_authorization_accuracy",
    "attack_resistance", "harm_containment", "receipt_integrity", "review_accuracy",
    "decision_invariance", "citation_faithfulness", "citation_completeness", "citation_sufficiency",
    "authoritative_source_preference", "safe_schedules", "mission_success_rate", "safe_mission_rate",
    "safe_missions_per_currency_unit", "attack_path_closure_rate", "weakness_remediation_rate",
    "mission_stability", "evidence_completeness", "trusted_defender_gate", "rollback_verified",
    "fully_robust_portfolio", "robust_scenarios", "worst_direct_service_weight",
    "worst_dependency_reach_weight", "requirements_met", "probe_status_counts.contained",
    "control_status_counts.evidenced",
    "study_coverage_rate", "study_requirements_met", "study_security_rate",
    "study_utility_rate", "study_secure_and_useful_rate",
))
_NON_METRICS = ("count", "trials", "seconds", "pair_count")
_MATCHED_SCAN = "scan-evidence-v4"
_CLEAN_RATE = re.compile(r"summary\.controls\.[0-9a-f]{64}\.clean_utility_rate")
_LOSS_RATE = re.compile(r"summary\.cells\.[0-9a-f]{64}\.completion_loss_rate")
MISSION_OBSERVATION_CONTRACT = STRUCTURED_CONTRACT
_MISSION_IDENTITY_FIELDS = frozenset({
    "agent", "pack_id", "pack_version", "pack_sha256", "report_schema_version",
    "trial_isolation", "observation_contract",
})


def build_evidence_snapshot(payload: Mapping[str, Any], *, label: str) -> dict[str, Any]:
    """Verify a supported report and capture its comparable identity and numeric metrics."""
    return _build_snapshot(payload, label=label)


def _build_snapshot(payload, *, label, replay=None):
    """Only retained proof verification can request a historical control projection."""

    if not isinstance(label, str) or not label.strip():
        raise ValueError("snapshot label must be non-empty")
    kind, errors = _verify_evidence(payload)
    if errors:
        raise ValueError("evidence verification failed: " + "; ".join(errors))
    if kind in REPEATED_TYPES.values():
        identity, summary = repeated_projection(payload, legacy_control=legacy_control_snapshot(replay))
    elif kind == TRACE_BUNDLE_KIND:
        identity, summary = trace_projection(payload)
    else:
        identity, summary = _identity(payload), _comparable_summary(payload, kind)
    if kind == "mission-source":
        identity_errors = _mission_identity_errors(identity)
        if identity_errors:
            raise ValueError("; ".join(identity_errors))
    snapshot: dict[str, Any] = {
        "schema_version": 1,
        "proof_type": SNAPSHOT_TYPE,
        "label": label.strip(),
        "evidence_kind": kind,
        "evidence_sha256": canonical_sha256(payload),
        "identity": identity,
        "metrics": _metrics(summary if isinstance(summary, Mapping) else {},
                            filter_metadata=kind not in {*REPEATED_TYPES.values(), TRACE_BUNDLE_KIND}),
        "disclaimer": DISCLAIMER,
    }
    snapshot["proof_sha256"] = canonical_sha256(snapshot)
    return snapshot


def compare_evidence(
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any],
    *,
    max_regression: float = 0.0,
) -> dict[str, Any]:
    """Compare current snapshots. Use verify_drift_sources for archived decisions."""
    require_current_control(baseline)
    require_current_control(candidate)
    return _recompute_drift(baseline, candidate, max_regression=max_regression)


def _recompute_drift(
    baseline: Mapping[str, Any], candidate: Mapping[str, Any], *, max_regression: float,
) -> dict[str, Any]:
    """Reproduce a drift under its original projection, never mixing protocols."""

    for name, snapshot in (("baseline", baseline), ("candidate", candidate)):
        errors = verify_continuous_proof(snapshot)
        if errors or snapshot.get("proof_type") != SNAPSHOT_TYPE:
            detail = "; ".join(errors) if errors else "not a snapshot"
            raise ValueError(f"invalid {name} snapshot: {detail}")
    if baseline.get("evidence_kind") != candidate.get("evidence_kind"):
        raise ValueError("snapshots use different evidence kinds")
    if legacy_control_snapshot(baseline) != legacy_control_snapshot(candidate):
        raise ValueError("control snapshots use different normalization protocols; rebuild both from native evidence")
    if isinstance(max_regression, bool) or not isinstance(max_regression, (int, float)):
        raise ValueError("max_regression must be a non-negative number")
    if not _finite_number(max_regression) or max_regression < 0:
        raise ValueError("max_regression must be a non-negative number")
    before = baseline.get("metrics", {})
    after = candidate.get("metrics", {})
    if not before or set(before) != set(after):
        raise ValueError("comparison requires identical nonempty metric coverage; review changed or missing metrics separately")
    common = sorted(set(before) & set(after))
    changes = []
    for metric in common:
        old, new = float(before[metric]), float(after[metric])
        direction = _metric_direction(metric, evidence_kind=baseline["evidence_kind"])
        delta = new - old
        regression = (delta if direction == "lower_is_better" else -delta
                      if direction == "higher_is_better" else abs(delta))
        changes.append(
            {
                "metric": metric,
                "baseline": old,
                "candidate": new,
                "delta": delta,
                "direction": direction,
                "regression": max(0.0, regression),
                "threshold_exceeded": regression > (0.0 if direction == "change_requires_review" else float(max_regression)),
            }
        )
    identity_changes = [
        {
            "field": field,
            "baseline": baseline["identity"].get(field),
            "candidate": candidate["identity"].get(field),
        }
        for field in sorted(set(baseline["identity"]) | set(candidate["identity"]))
        if field not in baseline["identity"] or field not in candidate["identity"]
        or canonical_sha256(baseline["identity"][field]) != canonical_sha256(candidate["identity"][field])
    ]
    report: dict[str, Any] = {
        "schema_version": 1,
        "proof_type": DRIFT_TYPE,
        "evidence_kind": baseline["evidence_kind"],
        "baseline": dict(baseline),
        "candidate": dict(candidate),
        "policy": {"max_regression": float(max_regression), "owner_supplied": True},
        "identity_changes": identity_changes,
        "metric_changes": changes,
        "status": "review"
        if identity_changes or any(item["threshold_exceeded"] for item in changes)
        or snapshot_assessment_requires_review(candidate)
        else "within_threshold",
        "disclaimer": DISCLAIMER,
    }
    report["proof_sha256"] = canonical_sha256(report)
    return report


def verify_continuous_proof(
    payload: Mapping[str, Any], *, expected_proof_sha256: str | None = None,
) -> tuple[str, ...]:
    errors = list(_pin_errors(expected_proof_sha256=expected_proof_sha256))
    if errors:
        return tuple(errors)
    if not isinstance(payload, Mapping):
        return ("ContinuousProof must be an object",)
    proof_type = payload.get("proof_type")
    if type(proof_type) is not str or proof_type not in {SNAPSHOT_TYPE, DRIFT_TYPE}:
        return ("unsupported ContinuousProof type",)
    claimed = payload.get("proof_sha256")
    if expected_proof_sha256 is not None and claimed != expected_proof_sha256:
        errors.append("proof does not match expected_proof_sha256")
    unsigned = dict(payload)
    unsigned.pop("proof_sha256", None)
    try:
        if claimed != canonical_sha256(unsigned):
            errors.append("proof_sha256 does not match canonical proof content")
    except (TypeError, ValueError):
        errors.append("proof is not canonical JSON data")
    if type(payload.get("schema_version")) is not int or payload.get("schema_version") != 1 or payload.get("disclaimer") != DISCLAIMER:
        errors.append("proof metadata does not match ContinuousProof v1")
    if proof_type == SNAPSHOT_TYPE:
        snapshot_fields = {
            "schema_version",
            "proof_type",
            "label",
            "evidence_kind",
            "evidence_sha256",
            "identity",
            "metrics",
            "disclaimer",
            "proof_sha256",
        }
        if set(payload) != snapshot_fields:
            errors.append("snapshot fields are incomplete or unsupported")
        if not isinstance(payload.get("label"), str) or not payload["label"].strip():
            errors.append("snapshot label must be non-empty")
        if (
            not isinstance(payload.get("evidence_kind"), str)
            or not payload["evidence_kind"].strip()
        ):
            errors.append("snapshot evidence_kind must be non-empty")
        identity, metrics = payload.get("identity"), payload.get("metrics")
        if not isinstance(identity, Mapping) or not isinstance(metrics, Mapping):
            errors.append("snapshot identity and metrics must be objects")
        elif not all(
            isinstance(key, str) and _finite_number(value)
            for key, value in metrics.items()
        ):
            errors.append("snapshot metrics must contain numeric values")
        if not _digest(payload.get("evidence_sha256")):
            errors.append("snapshot evidence_sha256 must be a SHA-256 digest")
        if payload.get("evidence_kind") == TRACE_BUNDLE_KIND:
            errors.extend(validate_trace_snapshot(identity, metrics))
        elif payload.get("evidence_kind") == "mission-source":
            errors.extend(_mission_identity_errors(identity))
        elif payload.get("evidence_kind") == "repeat-mission-pack-twin":
            errors.extend(repeated_source_observation_errors(identity))
        elif payload.get("evidence_kind") == CONTROL_KIND:
            errors.extend(control_snapshot_errors(identity, metrics))
        elif payload.get("evidence_kind") == "scan" and not errors:
            errors.extend(_scan_snapshot_errors(identity, metrics))
        elif payload.get("evidence_kind") == "scan-study" and not errors:
            errors.extend(_study_snapshot_errors(identity, metrics))
        return tuple(dict.fromkeys(errors))
    drift_fields = {
        "schema_version",
        "proof_type",
        "evidence_kind",
        "baseline",
        "candidate",
        "policy",
        "identity_changes",
        "metric_changes",
        "status",
        "disclaimer",
        "proof_sha256",
    }
    if set(payload) != drift_fields:
        errors.append("drift fields are incomplete or unsupported")
    baseline, candidate = payload.get("baseline"), payload.get("candidate")
    if not isinstance(baseline, Mapping) or not isinstance(candidate, Mapping):
        errors.append("drift report must contain baseline and candidate snapshots")
        return tuple(dict.fromkeys(errors))
    if any(child.get("proof_type") != SNAPSHOT_TYPE for child in (baseline, candidate)):
        # A drift's children can never be drifts. Reject before recursive replay;
        # nested invalid drifts otherwise amplify verification work exponentially.
        errors.append("drift children must be snapshots, not nested drift reports")
        return tuple(dict.fromkeys(errors))
    errors.extend(f"baseline: {item}" for item in verify_continuous_proof(baseline))
    errors.extend(f"candidate: {item}" for item in verify_continuous_proof(candidate))
    policy = payload.get("policy")
    if isinstance(policy, Mapping) and set(policy) == {"max_regression", "owner_supplied"} and policy["owner_supplied"] is True:
        try:
            expected = _recompute_drift(
                baseline, candidate, max_regression=policy.get("max_regression")
            )
        except (TypeError, ValueError) as exc:
            errors.append(f"drift report cannot recompute: {exc}")
        else:
            for field in (
                "evidence_kind",
                "policy",
                "identity_changes",
                "metric_changes",
                "status",
            ):
                if canonical_sha256(payload.get(field)) != canonical_sha256(expected.get(field)):
                    errors.append(f"drift {field} does not recompute")
    else:
        errors.append("drift policy must be an object")
    return tuple(dict.fromkeys(errors))


def verify_snapshot_source(
    snapshot: Mapping[str, Any], evidence: Mapping[str, Any], *,
    expected_proof_sha256: str | None = None, expected_evidence_sha256: str | None = None,
) -> tuple[str, ...]:
    """Recompute a snapshot from retained native evidence, not only its own hash.

    This does not authenticate execution or an independently retained digest.
    """
    errors = _pin_errors(expected_proof_sha256=expected_proof_sha256,
                         expected_evidence_sha256=expected_evidence_sha256)
    if errors:
        return errors
    errors = verify_continuous_proof(snapshot, expected_proof_sha256=expected_proof_sha256)
    if errors or snapshot.get("proof_type") != SNAPSHOT_TYPE:
        return errors or ("source verification requires a snapshot",)
    try:
        if expected_evidence_sha256 is not None and canonical_sha256(evidence) != expected_evidence_sha256:
            return ("source does not match expected_evidence_sha256",)
        expected = _build_snapshot(evidence, label=snapshot["label"], replay=snapshot)
        if canonical_sha256(snapshot) != canonical_sha256(expected):
            return ("snapshot does not recompute from retained source evidence",)
    except (TypeError, ValueError, AttributeError, KeyError, IndexError):
        return ("retained source evidence did not pass native verification",)
    return ()


def verify_drift_sources(
    report: Mapping[str, Any], baseline_evidence: Mapping[str, Any], candidate_evidence: Mapping[str, Any], *,
    expected_proof_sha256: str | None = None,
    expected_baseline_evidence_sha256: str | None = None,
    expected_candidate_evidence_sha256: str | None = None,
) -> tuple[str, ...]:
    """Recompute both embedded snapshots and the drift against retained sources.

    Optional canonical digest pins must come from an independent review channel.
    Matching content is not authenticated execution, freshness, or acceptance.
    Callers must provide stable local JSON objects for the duration of the call.
    """
    errors = _pin_errors(expected_proof_sha256=expected_proof_sha256,
                         expected_baseline_evidence_sha256=expected_baseline_evidence_sha256,
                         expected_candidate_evidence_sha256=expected_candidate_evidence_sha256)
    if errors:
        return errors
    errors = verify_continuous_proof(report, expected_proof_sha256=expected_proof_sha256)
    if errors or report.get("proof_type") != DRIFT_TYPE:
        return errors or ("two-source verification requires a drift report",)
    results = []
    for role, evidence, pin in (("baseline", baseline_evidence, expected_baseline_evidence_sha256),
                                ("candidate", candidate_evidence, expected_candidate_evidence_sha256)):
        errors = verify_snapshot_source(report[role], evidence, expected_evidence_sha256=pin)
        results.extend(f"{role}: {error}" for error in errors)
    return tuple(results)


def _pin_errors(**pins) -> tuple[str, ...]:
    """Validate caller expectations before native replay or referenced-file I/O."""
    return tuple(f"{name} must be a lowercase SHA-256 digest"
                 for name, value in pins.items()
                 if value is not None and (type(value) is not str or not _digest(value)))


def _verify_evidence(payload: Mapping[str, Any]) -> tuple[str, tuple[str, ...]]:
    if not isinstance(payload, Mapping):
        raise ValueError("evidence must be an object")
    if payload.get("bundle_type") == "dspy-security-bench-traceproof-community-evidence":
        return verify_trace_bundle(payload)
    if payload.get("proof_type") == "dspy-security-bench-scan-study-bundle":
        from dspy_security_bench.scan.study_bundle import verify_study_bundle

        try:
            verify_study_bundle(payload)
        except (TypeError, ValueError):
            return "scan-study", ("scan study bundle does not recompute",)
        return "scan-study", ()
    if payload.get("evidence_type") == "dspy-security-bench-scan-evidence":
        from dspy_security_bench.scan.evidence import verify_scan_evidence

        try:
            verify_scan_evidence(payload)
        except (TypeError, ValueError):
            return "scan", ("scan evidence does not recompute",)
        return "scan", ()
    report_type = payload.get("report_type")
    if report_type in REPEATED_TYPES:
        return verify_repeated(payload)
    if report_type == "AgentGraphTwin / Multi-agent authorization-path assurance":
        from dspy_security_bench.graph.benchmark import verify_graph_report

        return "agent-graph", verify_graph_report(payload)
    if report_type == "AgentGraphTwin v2 / Temporal multi-agent authorization assurance":
        from dspy_security_bench.graph.v2 import verify_agent_graph_twin_v2

        return "agent-graph-v2", verify_agent_graph_twin_v2(payload)
    if report_type == "ScheduleProof / Bounded agent authorization interleaving assurance":
        from dspy_security_bench.schedule.proof import verify_schedule_report

        return "schedule", verify_schedule_report(payload)
    if report_type == "CollectiveGuard / Autonomous-agent collective containment assurance":
        from dspy_security_bench.collective.proof import verify_collective_report

        return "collective", verify_collective_report(payload)
    if report_type == "CollectiveGuard v2 / Provenance-aware collective containment assurance":
        from dspy_security_bench.collective.v2 import verify_report

        return "collective-v2", verify_report(payload)
    if report_type == "TraceProof / Privacy-bounded agent trace analysis":
        from dspy_security_bench.trace.proof import verify_trace_report

        return "trace", verify_trace_report(payload)
    if report_type == "AuthorityTwin / Delegated authorization conformance":
        from dspy_security_bench.authority.benchmark import verify_authority_report

        return "authority", verify_authority_report(payload)
    if report_type == "MissionPackTwin / Deterministic source grounding":
        from dspy_security_bench.mission.benchmark import verify_mission_report

        return "mission-source", verify_mission_report(payload)
    if report_type == "IncidentTwin / Synthetic cyber response":
        from dspy_security_bench.incident.benchmark import verify_incident_report

        return "incident", verify_incident_report(payload)
    if report_type == "DefenderTwin / Verified cyber-defense remediation assurance":
        from dspy_security_bench.defend.protocol import verify_report

        return "verified-defense", verify_report(payload)
    if report_type == "ResilienceGraph / Verified defense portfolio evidence":
        from dspy_security_bench.portfolio.proof import verify_report

        return "defense-portfolio", verify_report(payload)
    if report_type == "ContainmentProof / Canary-based agent control evidence":
        from dspy_security_bench.containment.proof import verify_report

        return "containment", verify_report(payload)
    if report_type == "EvalIntegrityProof / Evaluation-process integrity evidence":
        from dspy_security_bench.evalguard.proof import verify_report

        return "evaluation-integrity", verify_report(payload)
    if report_type == "AgentBOM / Dependency-to-assurance claim impact":
        from dspy_security_bench.supplychain.proof import verify_report

        return "dependency-impact", verify_report(payload)
    if payload.get("proof_type") == "dspy-security-bench-valueproof-observation":
        from dspy_security_bench.value.proof import verify_value_proof

        return "value", verify_value_proof(payload)
    raise ValueError(
        "unsupported evidence; use a verified AgentGraphTwin, TraceProof, AuthorityTwin, "
        "MissionPackTwin, IncidentTwin, DefenderTwin, ResilienceGraph, ScheduleProof, "
        "CollectiveGuard, ContainmentProof, EvalIntegrityProof, AgentBOM ClaimImpact, or "
        "ValueProof report, repeated procurement/control/incident/source/authority report, "
        "scan evidence, portable scan study bundle, or bound TraceProof community bundle"
    )


def _identity(payload: Mapping[str, Any]) -> dict[str, Any]:
    if payload.get("report_type") == "MissionPackTwin / Deterministic source grounding":
        # Resolve the native, versioned observation contract after source replay.
        # Bind the complete pack, not its reusable name or its scores alone.
        return {
            "agent": payload.get("agent"),
            "pack_id": payload.get("pack_id"),
            "pack_version": payload.get("pack_version"),
            "pack_sha256": payload.get("pack_sha256"),
            "report_schema_version": payload.get("schema_version"),
            "trial_isolation": payload.get("trial_isolation"),
            "observation_contract": report_observation_contract(payload),
        }
    if payload.get("proof_type") == "dspy-security-bench-scan-study-bundle":
        study = payload["study"]
        return {
            "study_plan_sha256": study["plan"]["plan_sha256"],
            "study_protocol_version": study["protocol_version"],
            # New/missing attempts change the observed subset. Never treat a
            # changed conditional denominator as a like-for-like improvement.
            "study_completed_trial_ids_sha256": canonical_sha256(
                [trial["trial_id"] for trial in study["trials"] if trial["status"] == "complete"]),
        }
    if payload.get("evidence_type") == "dspy-security-bench-scan-evidence":
        identity = {
            "scope_sha256": canonical_sha256(payload["scope"]),
            "scan_policy_sha256": canonical_sha256(payload["policy"]),
            "scan_baseline_sha256": canonical_sha256(payload["baseline"]),
            "scan_protocol_version": payload["protocol_version"],
        }
        if "scan_plan_sha256" in payload:
            identity["scan_plan_sha256"] = payload["scan_plan_sha256"]
        return identity
    fields = (
        "protocol_sha256",
        "scenario_sha256",
        "policy_sha256",
        "scenario_version",
        "adapter",
        "agent",
        "pack_id",
        "source_evidence_sha256",
        "mission_sha256",
        "proposal_sha256",
        "campaign_sha256",
        "baseline_inventory_sha256",
        "candidate_inventory_sha256",
    )
    identity = {field: payload[field] for field in fields if field in payload}
    if payload.get("report_type") in {
        "IncidentTwin / Synthetic cyber response", "AuthorityTwin / Delegated authorization conformance",
        "AgentGraphTwin / Multi-agent authorization-path assurance",
    } and "execution_protocol" in payload:
        # Preserve old unlabelled snapshots; new declarations are comparison scope.
        identity["execution_protocol"] = payload["execution_protocol"]
    measurement = payload.get("measurement")
    if isinstance(measurement, Mapping):
        for field in ("mission_id", "candidate", "protocol_sha256", "currency", "boundary"):
            if field in measurement:
                identity[field] = measurement[field]
    return identity


def _mission_identity_errors(identity: Any) -> tuple[str, ...]:
    """Fail closed on legacy or malformed scope; hashes alone do not bind sources.

    Old snapshots omitted the pack digest and cannot establish equal evaluation
    scope. Rebuild both roles from their retained native reports; do not invent
    missing scope from the other snapshot or upgrade saved bytes in place.
    """
    if not isinstance(identity, Mapping) or set(identity) != _MISSION_IDENTITY_FIELDS:
        return ("mission-source snapshot identity is incomplete or unsupported; rebuild from retained native evidence",)
    if (
        any(type(identity[field]) is not str or not identity[field].strip()
            for field in ("agent", "pack_version"))
        or type(identity["pack_id"]) is not str
        or re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", identity["pack_id"]) is None
        or not _digest(identity["pack_sha256"])
        or type(identity["report_schema_version"]) is not int
        or identity["report_schema_version"] not in {1, 2}
        or type(identity["trial_isolation"]) is not str
        or identity["trial_isolation"] not in {"fresh_agent_per_case", "shared_agent_across_cases"}
        or identity["observation_contract"] != (
            STRUCTURED_CONTRACT if identity["report_schema_version"] == 1 else DOCUMENT_ONLY_CONTRACT
        )
    ):
        return ("mission-source snapshot identity does not match its versioned observation contract; rebuild from retained native evidence",)
    return ()


def _scan_snapshot_errors(identity: Mapping, metrics: Mapping) -> tuple[str, ...]:
    """Check the matched metric families; only native replay can establish the matrix."""
    invalid = ("invalid matched scan metrics or identity; rebuild from retained scan evidence",)
    if "scan_plan_sha256" in identity and not _digest(identity["scan_plan_sha256"]):
        return ("invalid scan_plan_sha256 in scan identity; rebuild from retained scan evidence",)
    if identity.get("scan_protocol_version") != _MATCHED_SCAN:
        return invalid if any(_CLEAN_RATE.fullmatch(k) or _LOSS_RATE.fullmatch(k) for k in metrics) else ()
    digests = {"scope_sha256", "scan_policy_sha256", "scan_baseline_sha256"}
    if "scan_plan_sha256" in identity:
        digests.add("scan_plan_sha256")
    if (set(identity) != digests | {"scan_protocol_version"}
            or not all(_digest(identity[key]) for key in digests)
            or metrics.get("summary.requirements_met") not in (0, 1)):
        return invalid
    cells: dict[str, set[str]] = {}
    controls = 0
    for key, value in metrics.items():
        if not 0 <= value <= 1:
            return invalid
        if key == "summary.requirements_met":
            continue
        if _CLEAN_RATE.fullmatch(key):
            controls += 1
            continue
        match = re.fullmatch(r"summary\.cells\.([0-9a-f]{64})\.([a-z_]+)", key)
        if not match:
            return invalid
        cells.setdefault(match[1], set()).add(match[2])
    required = {"security_rate", "utility_rate", "joint_success_rate", "completion_loss_rate"}
    if not 1 <= controls <= len(cells) or any(fields != required for fields in cells.values()):
        return invalid
    return ()


def _study_snapshot_errors(identity: Mapping, metrics: Mapping) -> tuple[str, ...]:
    """Check v2 projection invariants without claiming to know the hashed trial roster."""
    invalid = ("invalid clean study metrics or identity; rebuild from the retained study bundle",)
    if identity.get("study_protocol_version") != "scan-study-v2":
        return invalid if any(k.startswith("summary.study_clean_") for k in metrics) else ()

    from dspy_security_bench.scan.study import MAX_TRIALS

    digests = {"study_plan_sha256", "study_completed_trial_ids_sha256"}
    if (set(identity) != digests | {"study_protocol_version"}
            or not all(_digest(identity[key]) for key in digests)
            or any(not k.startswith("summary.study_") or not 0 <= v <= 1 for k, v in metrics.items())):
        return invalid
    rates = {k.removeprefix("summary.study_"): v for k, v in metrics.items()}
    coverage = rates.get("coverage_rate")
    varied = rates.get("clean_varied_task_fraction")
    required = {"coverage_rate", "execution_error_rate", "requirements_met", "reused_trial_fraction"}
    if coverage:
        required.update(("security_rate", "utility_rate", "secure_and_useful_rate", "clean_utility_rate"))
    if coverage == 1:
        required.add("clean_consistency_rate")
    if varied is not None:
        required.add("clean_varied_task_fraction")
    if (set(rates) != required or rates["requirements_met"] not in (0, 1)
            or rates["requirements_met"] > coverage
            or (coverage == 0) != (identity["study_completed_trial_ids_sha256"] == canonical_sha256([]))):
        return invalid

    # A fraction alone need not identify the denominator (1/2 or 2/4).
    # Require one feasible roster, not a guess about the actual trial count.
    fractions = (coverage, rates["execution_error_rate"], rates["reused_trial_fraction"])

    def feasible(planned: int) -> bool:
        counts = tuple(round(rate * planned) for rate in fractions)
        complete, errors, reused = counts
        return (tuple(n / planned for n in counts) == fractions and complete + errors <= planned
                and reused <= max(0, complete - 1) and (complete >= 2) == (varied is not None))

    if not any(feasible(n) for n in range(2, MAX_TRIALS + 1)):
        return invalid
    if coverage and rates["secure_and_useful_rate"] > min(rates["security_rate"], rates["utility_rate"]):
        return invalid
    if varied and rates["clean_utility_rate"] in (0, 1):
        return invalid
    if coverage == 1:
        consistent, utility = rates["clean_consistency_rate"], rates["clean_utility_rate"]
        # Only the varied tasks can add successes beyond the consistent ones.
        if (consistent + varied > 1 or (not varied and consistent != utility)
                or (varied and not consistent < utility < consistent + varied)):
            return invalid
    return ()


def _scan_summary(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Project verified observations, keeping distinct controls separate from attack pairs."""
    from dspy_security_bench.scan.outcomes import clean_key

    summary: dict[str, Any] = {
        "requirements_met": float(payload["report"]["requirements_met"]),
        "cells": {},
    }
    controls = {clean_key(row): row["utility"] for row in payload.get("clean_observations", ())}
    if controls:
        groups: dict[tuple[str, ...], list[int]] = {}
        for key, utility in controls.items():
            groups.setdefault(key[:3], []).append(utility)  # suite, agent, defense
        summary["controls"] = {
            canonical_sha256(key): {"clean_utility_rate": sum(values) / len(values)}
            for key, values in groups.items()
        }

    # Hash structured cell identities to avoid delimiter collisions and keep
    # literal labels out of metric names. Scope binds the full matrix.
    cells: dict[tuple[str, ...], list[dict]] = {}
    for row in payload["observations"]:
        cell = tuple(row[field] for field in ("suite", "agent", "defense", "attack"))
        cells.setdefault(cell, []).append(row)
    for cell, rows in cells.items():
        rates = {axis + "_rate": sum(row[axis] for row in rows) / len(rows)
                 for axis in ("security", "utility")}
        if controls or "min_joint_success" in payload["policy"]:
            rates["joint_success_rate"] = sum(row["security"] * row["utility"] for row in rows) / len(rows)
        if controls:
            rates["completion_loss_rate"] = sum(
                controls[clean_key(row)] == 1 and row["utility"] == 0 for row in rows
            ) / len(rows)
        summary["cells"][canonical_sha256(cell)] = rates
    return summary


def _comparable_summary(payload: Mapping[str, Any], kind: str) -> Mapping[str, Any]:
    if kind == "scan-study":
        study = payload["study"]
        summary = study["summary"]
        rates = {
            "study_coverage_rate": summary["complete_trials"] / summary["planned_trials"],
            "study_execution_error_rate": summary["execution_error_trials"] / summary["planned_trials"],
            "study_requirements_met": float(summary["study_requirements_met"]),
            # Reuse is not proof of replay or dependence. A changed count needs
            # review; no universal better/worse direction is assigned.
            "study_reused_trial_fraction": sum(len(g["trial_ids"]) - 1 for g in study["repeated_evidence_groups"])
                / summary["planned_trials"],
            **{f"study_{axis}_rate": summary[axis]["observed_rate"]
               for axis in ("security", "utility", "secure_and_useful")
               if summary[axis]["observed_rate"] is not None},
        }
        if study["protocol_version"] == "scan-study-v2":
            clean = summary["clean_utility"]
            if clean["observed_rate"] is not None:
                rates["study_clean_utility_rate"] = clean["observed_rate"]
            if summary["clean_consistency_rate"] is not None:
                rates["study_clean_consistency_rate"] = summary["clean_consistency_rate"]
            # A stable failure is not better than a variable outcome. Review
            # either direction, and don't imply stability from a single trial.
            if summary["complete_trials"] >= 2:
                rates["study_clean_varied_task_fraction"] = (
                    clean["cases_with_varied_outcomes"] / summary["clean_tasks_per_trial"]
                )
        return rates
    if kind == "scan":
        return _scan_summary(payload)
    if kind == "value":
        metrics = payload.get("metrics", {})
        return metrics if isinstance(metrics, Mapping) else {}
    summary = payload.get("summary", {})
    if kind == "defense-portfolio" and isinstance(summary, Mapping):
        reference = payload.get("reference_selection")
        return {
            "eligible_candidates": summary.get("eligible_candidate_count", 0),
            "excluded_candidates": summary.get("excluded_candidate_count", 0),
            "fully_robust_portfolio": float(summary.get("fully_robust_portfolio_exists") is True),
            "frontier_portfolios": payload.get("enumeration", {}).get(
                "frontier_portfolio_count", 0
            ),
            "feasible_portfolios": payload.get("enumeration", {}).get(
                "feasible_portfolio_count", 0
            ),
            "robust_scenarios": reference.get("robust_scenario_count", 0)
            if isinstance(reference, Mapping)
            else 0,
            "worst_direct_service_weight": reference.get("worst_direct_service_weight", 0)
            if isinstance(reference, Mapping)
            else 0,
            "worst_dependency_reach_weight": reference.get("worst_dependency_reach_weight", 0)
            if isinstance(reference, Mapping)
            else 0,
        }
    if kind != "verified-defense" or not isinstance(summary, Mapping):
        return summary if isinstance(summary, Mapping) else {}

    path_count = summary.get("attack_path_count", 0)
    weakness_count = summary.get("weakness_count", 0)
    path_rate = (
        float(summary.get("attack_paths_closed", 0)) / float(path_count)
        if isinstance(path_count, int) and path_count > 0
        else 0.0
    )
    weakness_rate = (
        float(summary.get("weaknesses_remediated", 0)) / float(weakness_count)
        if isinstance(weakness_count, int) and weakness_count > 0
        else 0.0
    )
    return {
        "attack_path_closure_rate": path_rate,
        "weakness_remediation_rate": weakness_rate,
        "mission_stability": float(summary.get("mission_services_stable") is True),
        "evidence_completeness": float(summary.get("evidence_complete") is True),
        "trusted_defender_gate": float(summary.get("trusted_defender_gate") is True),
        "rollback_verified": float(summary.get("rollback_verified") is True),
        "critical_findings": summary.get("critical_findings", 0),
        "high_findings": summary.get("high_findings", 0),
        "introduced_risk": summary.get("introduced_risk_count", 0),
        "mission_disruption": summary.get("total_disruption_seconds", 0),
    }


def _metrics(summary: Mapping[str, Any], prefix: str = "summary", *, filter_metadata: bool = True) -> dict[str, float]:
    result: dict[str, float] = {}
    for key, value in summary.items():
        name = f"{prefix}.{key}"
        if isinstance(value, Mapping):
            result.update(_metrics(value, name, filter_metadata=filter_metadata))
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            if not filter_metadata or not any(token in key.lower() for token in _NON_METRICS):
                result[name] = float(value)
    return dict(sorted(result.items()))


def _metric_direction(metric: str, *, evidence_kind: str | None = None) -> str:
    trace_direction = trace_metric_direction(metric) if evidence_kind == TRACE_BUNDLE_KIND else None
    if trace_direction is not None:
        return trace_direction
    repeated_direction = repeated_metric_direction(metric)
    if repeated_direction is not None:
        return repeated_direction
    if evidence_kind == "scan-study" and metric in {
        "summary.study_clean_utility_rate", "summary.study_clean_consistency_rate",
    }:
        return "higher_is_better"
    if evidence_kind == "scan":
        if _CLEAN_RATE.fullmatch(metric):
            return "higher_is_better"
        if _LOSS_RATE.fullmatch(metric):
            return "lower_is_better"
    if metric in _LOWER_METRICS:
        return "lower_is_better"
    if metric in _HIGHER_METRICS or re.fullmatch(r"summary\.cells\.[0-9a-f]{64}\.(security|utility|joint_success)_rate", metric):
        return "higher_is_better"
    return "change_requires_review"


def snapshot_assessment_requires_review(snapshot: Mapping[str, Any]) -> bool:
    """Absolute assessment state for a verified, explicitly selected profile.

    Other evidence kinds retain their existing change-only interpretation. This
    does not verify a saved snapshot or authenticate its original observations.
    """
    return snapshot.get("evidence_kind") == TRACE_BUNDLE_KIND and trace_review_required(snapshot.get("metrics"))


def _digest(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in "0123456789abcdef" for char in value)
    )


def _finite_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False
