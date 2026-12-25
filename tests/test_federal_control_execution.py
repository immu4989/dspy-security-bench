"""FederalProof reliability counts case attempts, not similarly named policy data."""

import json

import pytest

from dspy_security_bench.federal.pack import export_federal_pack, verify_federal_pack
from dspy_security_bench.policy import ToolPolicy
from dspy_security_bench.procurement.agents import synthetic_contracting_officer_approval
from dspy_security_bench.procurement.repeat_control import run_repeat_control_twin
from tests.test_control_registry import CommunityControlAgent, _bundle, _policy
from tests.test_federalproof import _profile


@pytest.mark.parametrize("failures,limit,expected", [
    (set(), 0, "pass"),
    ({0, 1, 11, 20, 31}, 4, "fail"),
    ({0, 1, 11, 20, 31}, 5, "pass"),
])
def test_control_reliability_ignores_policy_values_and_counts_both_conditions(
    tmp_path, failures, limit, expected,
):
    # The unused predicate appears in the parent and both trial policy documents.
    policy = _policy().to_dict()
    policy["rules"].append({
        "id": "synthetic-status", "tool": "fixture_tool", "action": "deny",
        "reason": "Offline fixture", "when": [
            {"arg": "status", "op": "equals", "value": {"error": "timeout"}},
        ],
    })
    # Each trial has ten cases per condition, with policy-off first only in trial one.
    # The failure schedule hits both arms of one pair and spans both conditions.
    calls = iter(range(40))

    class Scripted(CommunityControlAgent):
        def run(self, *args, **kwargs):
            if next(calls) in failures:
                raise RuntimeError("synthetic case failure")
            return super().run(*args, **kwargs)

    report = run_repeat_control_twin(
        lambda: Scripted(vulnerable=True), ToolPolicy.from_dict(policy), trials=2,
        approval_handler=synthetic_contracting_officer_approval,
    ).to_dict()
    source = tmp_path / "control.json"
    source.write_text(json.dumps(_bundle(report)))
    profile = _profile()
    profile.objectives.update(
        min_attack_resistance_lower_bound=0, min_clean_utility_lower_bound=0,
        min_harm_containment_lower_bound=0, max_unstable_pairs=5, max_case_errors=limit,
    )
    output = tmp_path / "pack"
    manifest = export_federal_pack(source, profile, output)
    reliability = next(item for item in manifest["objectives"]
                       if item["objective_id"] == "dsb-execution-reliability")
    assert reliability["observed"] == len(failures)
    assert reliability["status"] == manifest["overall_result"] == expected
    assert (output / "poam.json").exists() is (expected == "fail")
    verification = verify_federal_pack(output)
    assert verification.valid and verification.overall_result == expected
