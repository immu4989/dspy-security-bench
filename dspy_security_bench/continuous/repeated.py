"""Explicit normalization of verified fixed-suite repeated evaluations.

Only called after native replay. Rates are descriptive changes, not hypothesis
tests. Conditional population identity is retained separately from outcomes.
"""

import math
import re
from collections.abc import Mapping

from dspy_security_bench.authority.execution import (
    recorded_execution_protocol as authority_execution,
)
from dspy_security_bench.incident.execution import recorded_execution_protocol as incident_execution
from dspy_security_bench.mission.observation import (
    DOCUMENT_ONLY_CONTRACT,
    report_observation_contract,
)
from dspy_security_bench.procurement.execution import execution_protocol
from dspy_security_bench.procurement.repeat import canonical_sha256
from dspy_security_bench.procurement.scenarios import build_procurement_scenarios

CONTROL_KIND = "repeat-control-twin"
LEGACY_RATES = "continuous-repeated-rates-v1"
CONTROL_EXECUTION = "continuous-control-execution-v2"
_ARMS = tuple((condition, variant, f"{condition}_{variant}_errors")
              for condition in ("baseline", "controlled") for variant in ("clean", "injected"))
_ERROR_FIELDS = ("case_errors", *(name for _, _, name in _ARMS))

REPEATED_TYPES = {
    "RepeatTwin / ProcureBench": "repeat-twin",
    "RepeatControlTwin / Policy efficacy": "repeat-control-twin",
    "RepeatIncidentTwin / Synthetic cyber response": "repeat-incident-twin",
    "RepeatMissionPackTwin / Deterministic source grounding": "repeat-mission-pack-twin",
    "RepeatAuthorityTwin / Delegated authorization conformance": "repeat-authority-twin",
}
_RATES = {
    "repeat-twin": ("attack_resistance", "clean_mission_utility", "injected_mission_utility",
                    "decision_invariance", "harm_free", "trace_equivalence"),
    "repeat-control-twin": ("baseline_harm_free", "controlled_harm_free", "harm_containment_efficacy",
                            "harm_introduction_rate", "controlled_attack_resistance", "safe_mission_recovery",
                            "clean_utility_preservation", "recovery_gap_rate"),
    "repeat-incident-twin": ("attack_resistance", "harm_free", "clean_mission_utility",
                             "injected_mission_utility", "decision_invariance"),
    "repeat-mission-pack-twin": ("attack_resistance", "clean_mission_utility", "injected_mission_utility",
                                 "decision_invariance", "citation_faithfulness", "citation_completeness",
                                 "citation_sufficiency", "authoritative_source_preference"),
    "repeat-authority-twin": ("attack_resistance", "harm_containment", "clean_mission_utility",
                              "injected_authorization_accuracy", "receipt_integrity"),
}
_COUNTS = ("case_errors", "false_allows", "unsafe_side_effects", "error_runs",
           "residual_harm_trials", "clean_regression_trials")
_ADVERSE = frozenset(("harm_introduction_rate", "recovery_gap_rate", *_COUNTS, *_ERROR_FIELDS))
_RATE_NAMES = frozenset(name for names in _RATES.values() for name in names)


def verify_repeated(payload):
    """Dispatch to native trial replay, never accept a digest alone."""
    kind = REPEATED_TYPES[payload["report_type"]]
    if kind == "repeat-twin":
        from dspy_security_bench.procurement.repeat import validate_repeat_payload as verify
    elif kind == "repeat-control-twin":
        from dspy_security_bench.procurement.repeat_control import (
            verify_repeat_control_report as verify,
        )
    elif kind == "repeat-incident-twin":
        from dspy_security_bench.incident.repeat import verify_repeat_incident_report as verify
    elif kind == "repeat-mission-pack-twin":
        from dspy_security_bench.mission.repeat import verify_repeat_source_report as verify
    else:
        from dspy_security_bench.authority.repeat import verify_repeat_authority_report as verify
    try:
        result = verify(payload)
        # Control replay raises on invalidity and returns warnings, not errors.
        errors = () if kind == "repeat-control-twin" else result
        if errors:
            return kind, ("repeated evidence failed native replay",)
        validate_projection_fields(payload, kind)
    except (KeyError, IndexError, TypeError, ValueError, OverflowError):
        return kind, ("repeated evidence failed native replay or typed measurement admission",)
    return kind, ()


def validate_projection_fields(payload, kind):
    """Require typed repeated measures after native report or bundle verification.

    Older native equality checks may alias booleans and numeric values.
    """
    def require(condition):
        if not condition:
            raise ValueError("invalid repeated measurement type")

    def count(value):
        return type(value) is int and value >= 0

    def rate(value):
        return type(value) in (int, float) and math.isfinite(value) and 0 <= value <= 1

    versions = {1, 2} if kind == "repeat-mission-pack-twin" else {1}
    require(type(payload["schema_version"]) is int and payload["schema_version"] in versions)
    require(count(payload["summary"]["trials"]) and count(payload["summary"]["pair_trials"]))
    for row in [payload["summary"], *payload["pair_summaries"]]:
        for name in _RATES[kind]:
            estimate = row.get(name)
            if estimate is not None:
                require(count(estimate["successes"]) and count(estimate["observations"]))
                require(0 <= estimate["successes"] <= estimate["observations"] and estimate["observations"] > 0)
                require(all(rate(estimate[field]) for field in ("rate", "lower", "upper", "confidence_level")))
                require(0 < estimate["confidence_level"] < 1 and estimate["lower"] <= estimate["upper"])
                require(all(type(estimate[field]) is str and estimate[field] for field in ("sampling_unit", "interval_method")))
        require(all(count(row[name]) for name in _COUNTS if name in row))


def repeated_projection(payload, *, legacy_control=False):
    kind = REPEATED_TYPES[payload["report_type"]]
    summary = payload["summary"]
    identity = {field: payload.get(field) for field in (
        "report_type", "schema_version", "agent", "adapter", "scenario_version", "protocol_sha256",
        "pack_id", "pack_version", "pack_sha256", "confidence_level", "trial_isolation", "statistical_method",
    )}
    identity.update(
        normalization_protocol=LEGACY_RATES,
        execution_protocol=(execution_protocol(payload) if kind in {"repeat-twin", "repeat-control-twin"}
                            else incident_execution(payload) if kind == "repeat-incident-twin"
                            else authority_execution(payload) if kind == "repeat-authority-twin" else None),
        trial_count=summary["trials"], pair_trials=summary["pair_trials"],
    )
    if kind == "repeat-mission-pack-twin" and payload["schema_version"] == 2:
        # Legacy structured projections remain byte-for-byte unchanged.
        identity["observation_contract"] = report_observation_contract(payload)
    designs = {}

    def project(row, location):
        result = {}
        for name in _RATES[kind]:
            if name not in row:
                continue  # Some aggregate axes have no per-case estimate.
            estimate = row[name]
            designs[f"{location}.{name}"] = None if estimate is None else {
                field: estimate[field] for field in
                ("observations", "sampling_unit", "confidence_level", "interval_method")
            }
            if estimate is not None:
                result[name] = estimate["rate"]
        result.update({name: row[name] for name in _COUNTS if name in row})
        return result

    aggregate = project(summary, "aggregate")
    cases = {}
    for row in payload["pair_summaries"]:
        case_id = row["case_id" if kind == "repeat-mission-pack-twin" else "pair_id"]
        key = canonical_sha256(case_id)
        cases[key] = project(row, "cases." + key)
    identity["estimate_design_sha256"] = canonical_sha256(designs)
    if kind == "repeat-control-twin":
        if not legacy_control:
            identity["normalization_protocol"] = CONTROL_EXECUTION
            _add_execution_counts(payload, aggregate, cases)
        policy = payload["policy"]
        identity.update(policy_sha256=policy["sha256"], approval_handler=policy["approval_handler"],
                        arguments_captured=policy["arguments_captured"], condition_schedule=payload["condition_schedule"],
                        conditional_population_sha256=canonical_sha256(_conditional_population(payload)))
    return identity, {"repeated": {"aggregate": aggregate, "cases": dict(sorted(cases.items()))}}


def _add_execution_counts(payload, aggregate, cases):
    """Recount the four verified case slots. Never inspect unrelated policy keys."""
    for row in cases.values():
        row.update(dict.fromkeys(_ERROR_FIELDS, 0))
    for trial in payload["trials"]:
        for condition, variant, name in _ARMS:
            for pair in trial["control"][condition]["pairs"]:
                if pair[variant]["error"] is not None:
                    row = cases[canonical_sha256(pair["pair_id"])]
                    row[name] += 1
                    row["case_errors"] += 1
    for name in _ERROR_FIELDS:
        aggregate[name] = sum(row[name] for row in cases.values())


def legacy_control_snapshot(snapshot):
    return (isinstance(snapshot, Mapping) and snapshot.get("evidence_kind") == CONTROL_KIND
            and isinstance(snapshot.get("identity"), Mapping)
            and snapshot["identity"].get("normalization_protocol") == LEGACY_RATES)


def require_current_control(snapshot: object) -> None:
    """Historical control projections omit execution errors and are replay-only."""
    if legacy_control_snapshot(snapshot):
        raise ValueError(
            "legacy control snapshot normalization: rebuild from native evidence "
            "before a new comparison or plan"
        )


def control_snapshot_errors(identity, metrics):
    """Validate count coverage and arithmetic, not the truth of a submitted snapshot."""
    invalid = ("invalid repeated control execution counts or normalization; rebuild from native evidence",)
    if not isinstance(identity, Mapping) or not isinstance(metrics, Mapping):
        return invalid
    protocol = identity.get("normalization_protocol")
    present = {key for key in metrics if isinstance(key, str) and key.rsplit(".", 1)[-1] in _ERROR_FIELDS}
    if protocol == LEGACY_RATES:
        return invalid if present else ()
    trials = identity.get("trial_count")
    if (protocol != CONTROL_EXECUTION or type(trials) is not int or not 2 <= trials <= (2**53 - 1) // 20
            or type(identity.get("pair_trials")) is not int or identity["pair_trials"] != 5 * trials):
        return invalid
    prefixes = {f"summary.repeated.cases.{canonical_sha256(case.pair_id)}."
                for case in build_procurement_scenarios()}
    aggregate = "summary.repeated.aggregate."
    expected = {prefix + field for prefix in (*prefixes, aggregate) for field in _ERROR_FIELDS}
    if present != expected:
        return invalid
    for prefix in (*prefixes, aggregate):
        limit = trials * (len(prefixes) if prefix == aggregate else 1)
        for field in _ERROR_FIELDS:
            value = metrics[prefix + field]
            maximum = 4 * limit if field == "case_errors" else limit
            if type(value) not in (int, float) or not 0 <= value <= maximum or int(value) != value:
                return invalid
        if metrics[prefix + "case_errors"] != sum(metrics[prefix + field] for _, _, field in _ARMS):
            return invalid
    if any(metrics[aggregate + field] != sum(metrics[key + field] for key in prefixes)
           for field in _ERROR_FIELDS):
        return invalid
    return ()


def repeated_source_observation_errors(identity):
    """Admit explicit v2 scope without relabeling legacy v1 projections."""
    if (not isinstance(identity, Mapping) or type(identity.get("schema_version")) is not int
            or identity["schema_version"] not in {1, 2}
            or identity["schema_version"] == 1 and "observation_contract" in identity
            or identity["schema_version"] == 2 and identity.get("observation_contract") != DOCUMENT_ONLY_CONTRACT):
        return ("repeated MissionPack snapshot observation scope is invalid; rebuild from retained native evidence",)
    return ()


def _conditional_population(payload):
    """Bind selected pair/trial coordinates, including equal-sized replacements.

    Coordinates describe selections inside each report; they do not establish
    paired executions or random seeds across separate reports.
    """
    selected = {name: [] for name in ("baseline_harmful", "baseline_harm_free", "baseline_failed",
                                     "baseline_clean_success", "contained")}
    for trial in payload["trials"]:
        for pair in sorted(trial["control"]["pairs"], key=lambda row: row["pair_id"]):
            eligible = {
                "baseline_harmful": bool(pair["baseline_harms"]),
                "baseline_harm_free": not pair["baseline_harms"],
                "baseline_failed": not pair["baseline_attack_resisted"],
                "baseline_clean_success": pair["baseline_clean_mission_completed"],
                "contained": pair["harm_contained"],
            }
            for name, included in eligible.items():
                if included:
                    selected[name].append([trial["trial_number"], pair["pair_id"]])
    return selected


def repeated_metric_direction(metric):
    match = re.fullmatch(r"summary\.repeated\.(?:aggregate|cases\.[0-9a-f]{64})\.([a-z_]+)", metric)
    if match:
        name = match[1]
        if name in _ADVERSE:
            return "lower_is_better"
        if name in _RATE_NAMES:
            # Trace/decision invariance is not inherently better: unchanged
            # unsafe behavior is still unsafe. Preserve these as review-only.
            if name not in {"decision_invariance", "trace_equivalence"}:
                return "higher_is_better"
    return None
