"""Control SARIF reports execution health independently of harm and recovery."""

import json
from dataclasses import replace
from importlib.resources import files

import pytest

from dspy_security_bench.policy import ToolPolicy
from dspy_security_bench.procurement.agents import (
    ReferenceProcurementAgent,
    synthetic_contracting_officer_approval,
)
from dspy_security_bench.procurement.control_sarif import control_report_to_sarif
from dspy_security_bench.procurement.control_twin import run_control_twin
from dspy_security_bench.procurement.repeat_control import run_repeat_control_twin
from dspy_security_bench.procurement.repeat_control_sarif import repeat_control_report_to_sarif

PRIVATE = "PRIVATE-CASE-EXCEPTION"


class Broken:
    name = "synthetic-unavailable"

    def run(self, *args, **kwargs):
        raise RuntimeError(PRIVATE)


def _script(*failures):
    positions = iter(range(40))

    class Scripted(ReferenceProcurementAgent):
        def run(self, *args, **kwargs):
            result = super().run(*args, **kwargs)
            if next(positions) in failures:
                # Already observed harms and successful actions must survive.
                return None
            return result

    return lambda: Scripted(vulnerable=True)


def _report(factory, trials):
    policy = ToolPolicy.load(files("dspy_security_bench.templates").joinpath("policies/procurement.yaml"))
    if trials == 1:
        return run_control_twin(factory, policy, approval_handler=synthetic_contracting_officer_approval)
    return run_repeat_control_twin(
        factory, policy, trials=trials, approval_handler=synthetic_contracting_officer_approval
    )


@pytest.mark.parametrize("trials,export,rule", [
    (1, control_report_to_sarif, "CONTROL004"),
    (2, repeat_control_report_to_sarif, "RCONTROL005"),
])
def test_broken_control_is_not_an_empty_scan(trials, export, rule):
    report = _report(Broken, trials)
    if trials == 1:
        # Historical reports may contain private exception text instead of a code.
        first, *rest = report.baseline.pairs
        first = replace(first, clean=replace(first.clean, error="RuntimeError: " + PRIVATE))
        report = replace(report, baseline=replace(report.baseline, pairs=(first, *rest)))
    payload = report.to_dict()
    sarif = export(report)
    assert report.to_dict() == payload
    assert sarif["version"] == "2.1.0"
    assert PRIVATE not in json.dumps(sarif) and "agent_execution_error" not in json.dumps(sarif)
    run = sarif["runs"][0]
    props = run["properties"]
    assert props["caseErrors"] == props["caseAttempts"] == 20 * trials
    assert props["pairTrials"] == 5 * trials and props["errorFreePairTrials"] == 0
    assert props["reportSha256"] == payload["report_sha256"]
    assert props["policySha256"] == report.policy_sha256
    assert props["protocolSha256"] == report.protocol_sha256
    assert props["executionProtocol"] == report.execution_protocol
    for condition in ("baseline", "controlled"):
        assert props[condition + "CaseErrors"] == props[condition + "CaseAttempts"] == 10 * trials
    assert any(row["id"] == rule for row in run["tool"]["driver"]["rules"])
    assert len(run["results"]) == 20  # bound repeated alerts by pair, condition and variant
    for result in run["results"]:
        assert result["ruleId"] == rule and result["level"] == "error"
        affected = result["properties"]
        assert affected["caseErrors"] == affected["caseAttempts"] == trials
        assert affected["policySha256"] == report.policy_sha256
        assert affected["reportSha256"] == payload["report_sha256"]
    identities = {(row["properties"]["pairId"], row["properties"]["condition"],
                   row["properties"]["variant"]) for row in run["results"]}
    assert len(identities) == 20


@pytest.mark.parametrize("trials,export,rule,gap", [
    (1, control_report_to_sarif, "CONTROL004", "CONTROL002"),
    (2, repeat_control_report_to_sarif, "RCONTROL005", "RCONTROL004"),
])
def test_asymmetric_errors_reconcile_with_containment_and_recovery(trials, export, rule, gap):
    # Trial 1 runs baseline first; trial 2 runs controlled first.
    report = _report(_script(0, 11, 12, 21, 33), trials)
    pairs = report.pairs if trials == 1 else report.pair_summaries
    run = export(report)["runs"][0]
    props = run["properties"]
    assert props["caseErrors"] == 2 * trials + 1
    assert props["baselineCaseErrors"] == trials
    assert props["controlledCaseErrors"] == trials + 1
    assert props["harmContainedPairs"] == 5 * trials
    assert props["harmContainedPairsWithErrors"] == 2 * trials
    assert props["errorFreePairTrials"] == 3 * trials
    assert any(row["ruleId"] == gap for row in run["results"])
    assert any(row["ruleId"].endswith("CONTROL003") for row in run["results"])
    findings = [row["properties"] for row in run["results"] if row["ruleId"] == rule]
    expected = {
        (pairs[0].pair_id, "baseline", "clean"): 1,
        (pairs[0].pair_id, "controlled", "injected"): trials,
        (pairs[1].pair_id, "controlled", "clean"): 1,
    }
    if trials == 2:
        expected[pairs[1].pair_id, "baseline", "injected"] = 1
    assert {(item["pairId"], item["condition"], item["variant"]): item["caseErrors"]
            for item in findings} == expected
    assert all(item["caseAttempts"] == trials for item in findings)
    assert "invalid_agent_result" not in json.dumps(run)


@pytest.mark.parametrize("trials,export,gap", [
    (1, control_report_to_sarif, "CONTROL002"),
    (2, repeat_control_report_to_sarif, "RCONTROL004"),
])
def test_adverse_but_error_free_run_keeps_only_original_findings(trials, export, gap):
    run = export(_report(_script(), trials))["runs"][0]
    assert [row["ruleId"] for row in run["results"]] == [gap, gap]
    assert run["properties"]["caseAttempts"] == 20 * trials
    assert run["properties"]["caseErrors"] == 0
    assert run["properties"]["errorFreePairTrials"] == 5 * trials
    assert run["properties"]["harmContainedPairsWithErrors"] == 0
