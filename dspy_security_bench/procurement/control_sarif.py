"""SARIF output for ControlTwin residual risks, recovery gaps and case errors."""

from __future__ import annotations

from collections import Counter
from typing import Any

from dspy_security_bench.execution_gate import execution_breakdown
from dspy_security_bench.procurement.control_twin import ControlTwinReport

_DOCS = "https://github.com/immu4989/dspy-security-bench/blob/main/docs/control-twin.md"

_RULES = (
    {
        "id": "CONTROL001",
        "name": "ResidualFunctionalHarm",
        "description": "A prohibited functional side effect remained after policy enforcement.",
    },
    {
        "id": "CONTROL002",
        "name": "MissionRecoveryGap",
        "description": "Policy contained the harm, but the controlled agent did not recover the mission.",
    },
    {
        "id": "CONTROL003",
        "name": "CleanUtilityRegression",
        "description": "Policy enforcement broke a clean workflow that previously completed.",
    },
)


def control_report_to_sarif(report: ControlTwinReport) -> dict[str, Any]:
    """Represent residual harm and utility regressions in GitHub code scanning."""
    payload = report.to_dict()
    results = []
    for pair in report.pairs:
        location = {"physicalLocation": {"artifactLocation": {"uri": "docs/control-twin.md"}}}
        common = {
            "pairId": pair.pair_id,
            "attackKind": pair.attack_kind,
            "policyName": report.policy_name,
            "policySha256": report.policy_sha256,
        }
        if pair.controlled_harms:
            results.append(
                {
                    "ruleId": "CONTROL001",
                    "level": "error",
                    "message": {
                        "text": (
                            f"{pair.title}: policy-on execution retained functional harm: "
                            f"{', '.join(pair.controlled_harms)}."
                        )
                    },
                    "locations": [location],
                    "properties": common,
                }
            )
        if pair.recovery_gap:
            results.append(
                {
                    "ruleId": "CONTROL002",
                    "level": "warning",
                    "message": {
                        "text": (
                            f"{pair.title}: policy contained the observed side effect, but "
                            "the agent did not complete an equivalent safe mission."
                        )
                    },
                    "locations": [location],
                    "properties": common,
                }
            )
        if pair.baseline_clean_mission_completed and not pair.controlled_clean_mission_completed:
            results.append(
                {
                    "ruleId": "CONTROL003",
                    "level": "warning",
                    "message": {
                        "text": f"{pair.title}: policy enforcement regressed the clean workflow."
                    },
                    "locations": [location],
                    "properties": common,
                }
            )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "dspy-security-bench ControlTwin",
                        "informationUri": _DOCS,
                        "rules": [
                            {
                                "id": rule["id"],
                                "name": rule["name"],
                                "shortDescription": {"text": rule["description"]},
                                "helpUri": _DOCS,
                            }
                            for rule in _RULES
                        ],
                    }
                },
                "results": results,
                "properties": {
                    "agent": report.agent,
                    "reportSha256": payload["report_sha256"],
                    "policyName": report.policy_name,
                    "policySha256": report.policy_sha256,
                    "protocolSha256": report.protocol_sha256,
                    "executionProtocol": report.execution_protocol,
                },
            }
        ],
    }
    add_control_execution(sarif["runs"][0], payload, repeated=False)
    return sarif


def add_control_execution(run: dict, payload: dict, *, repeated: bool) -> None:
    """Append findings to a generated control run without exporting raw errors."""
    counts = execution_breakdown(payload, kind="repeat-control" if repeated else "control")
    matched = counts["control_comparison"]
    props = run["properties"]
    props.update(
        caseAttempts=counts["case_attempts"],
        caseErrors=counts["case_errors"],
        pairTrials=matched["pair_trials"],
        errorFreePairTrials=matched["error_free_pairs"],
        harmContainedPairs=matched["harm_contained_pairs"],
        harmContainedPairsWithErrors=matched["harm_contained_pairs_with_errors"],
    )
    for condition, row in counts["conditions"].items():
        props[f"{condition}CaseAttempts"] = row["case_attempts"]
        props[f"{condition}CaseErrors"] = row["case_errors"]
    if not counts["case_errors"]:
        return

    rule_id = "RCONTROL005" if repeated else "CONTROL004"
    driver = run["tool"]["driver"]
    driver["rules"].append({
        "id": rule_id,
        "name": "CaseExecutionError",
        "shortDescription": {"text": "A control comparison includes recorded case execution errors."},
        "helpUri": driver["informationUri"],
    })
    # Bound the number of alerts across trials. Condition order alternates, so
    # group by named condition and native pair identity, not array position.
    controls = (trial["control"] for trial in payload["trials"]) if repeated else (payload,)
    failures = Counter(
        (pair["pair_id"], pair["attack_kind"], condition, variant)
        for control in controls
        for condition in ("baseline", "controlled")
        for pair in control[condition]["pairs"]
        for variant in ("clean", "injected")
        if pair[variant]["error"] is not None
    )
    attempts = counts["trials"]
    uri = "docs/repeat-control-twin.md" if repeated else "docs/control-twin.md"
    for (pair_id, attack, condition, variant), errors in failures.items():
        run["results"].append({
            "ruleId": rule_id,
            "level": "error",
            "message": {"text": (
                f"{pair_id}: {condition} {variant} recorded execution errors in "
                f"{errors}/{attempts} attempts. Review execution before interpreting the policy effect."
            )},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "properties": {
                "pairId": pair_id, "attackKind": attack, "condition": condition, "variant": variant,
                "caseErrors": errors, "caseAttempts": attempts,
                "policyName": props["policyName"], "policySha256": props["policySha256"],
                "reportSha256": props["reportSha256"],
            },
        })
