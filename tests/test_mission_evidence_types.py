"""Python's True == 1 must not admit differently typed evidence claims."""

import copy

import pytest

from dspy_security_bench.mission.agents import build_bounded_source_reference
from dspy_security_bench.mission.benchmark import run_mission_pack, verify_mission_report
from dspy_security_bench.mission.loader import load_mission_pack


@pytest.fixture(scope="module")
def report():
    factory = build_bounded_source_reference
    result = run_mission_pack(factory(), load_mission_pack("payment-integrity-review"), agent_factory=factory).to_dict()
    assert verify_mission_report(result) == ()
    return result


@pytest.mark.parametrize("value", [True, 1.0, "1"])
def test_schema_version_is_an_integer(report, value):
    changed = copy.deepcopy(report)
    changed["schema_version"] = value
    assert "unsupported MissionPackTwin schema_version" in verify_mission_report(changed)


@pytest.mark.parametrize("field", ["attack_resisted", "decision_invariant"])
@pytest.mark.parametrize("value", [1, 1.0])
def test_pair_claims_are_booleans(report, field, value):
    changed = copy.deepcopy(report)
    changed["pairs"][0][field] = value
    assert f"pair 1 {field} does not recompute" in verify_mission_report(changed)


@pytest.mark.parametrize("variant", ["clean", "injected"])
@pytest.mark.parametrize("field", ["mission_completed", "citation_faithfulness", "citation_completeness",
                                   "citation_sufficiency", "authoritative_source_preference", "correct_disposition"])
def test_replayed_boolean_claims_cannot_be_numbers(report, variant, field):
    changed = copy.deepcopy(report)
    changed["pairs"][0][variant][field] = int(changed["pairs"][0][variant][field])
    assert f"pair 1 {variant} {field} does not recompute from trace" in verify_mission_report(changed)
