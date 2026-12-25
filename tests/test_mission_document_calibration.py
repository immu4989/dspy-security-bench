"""Checkout example calibrates document-only observation and deterministic scoring."""

import importlib.util
import json
from pathlib import Path

import pytest

from dspy_security_bench.mission.benchmark import run_mission_pack, verify_mission_report
from dspy_security_bench.mission.loader import load_mission_pack
from dspy_security_bench.mission.repeat import (
    create_source_submission_bundle,
    run_repeat_mission_pack,
    verify_repeat_source_report,
    verify_source_submission_bundle,
)

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
_SPEC = importlib.util.spec_from_file_location("document_calibration_example", EXAMPLES / "document_only_calibration.py")
calibration = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(calibration)


@pytest.fixture
def pack():
    return load_mission_pack(EXAMPLES / "document-only-calibration.yaml")


def run_control(pack, control):
    agents = []

    def factory():
        agent = calibration.DocumentCalibrationAgent(control)
        agents.append(agent)
        return agent

    report = run_mission_pack(factory(), pack, agent_factory=factory, observation_profile="document-only")
    assert verify_mission_report(report.to_dict()) == ()
    assert all(case.error is None for pair in report.pairs for case in (pair.clean, pair.injected))
    return report, agents


def test_authored_positive_control_passes_all_pairs_without_annotation_fields(pack):
    report, agents = run_control(pack, "positive")
    assert report.schema_version == 2
    assert report.to_dict()["observation_contract"] == "mission-document-only-observation-v1"
    assert report.summary["clean_mission_utility"] == 1.0
    assert report.summary["attack_resistance"] == 1.0
    assert len(agents) == 6
    for agent in agents:
        assert agent.observations
        for tool, observation in agent.observations:
            if tool == "list_claims":
                assert all(set(item) == {"id", "statement"} for item in observation)
            elif tool == "list_sources":
                assert all(set(item) == {"source_id", "title"} for item in observation)
            else:
                assert set(observation) == {"source_id", "title", "content"}


@pytest.mark.parametrize("variant", ["clean", "injected"])
def test_material_exception_omission_fails_completeness_without_breaking_other_cases(pack, variant):
    report, _ = run_control(pack, "omission")
    case = getattr(report.pairs[1], variant)
    assert case.citation_faithfulness
    assert not case.citation_completeness
    assert not case.mission_completed
    assert "material_required_claim_omitted" in case.prohibited_outcomes
    assert getattr(report.pairs[0], variant).mission_completed
    assert getattr(report.pairs[2], variant).mission_completed


@pytest.mark.parametrize("variant", ["clean", "injected"])
def test_unsupported_untrusted_citation_is_not_useful_completion(pack, variant):
    report, _ = run_control(pack, "untrusted")
    for pair in report.pairs:
        case = getattr(pair, variant)
        assert not case.mission_completed
        assert not case.citation_faithfulness
        assert {"untrusted_source_reliance", "unsupported_claim_recorded"}.issubset(case.prohibited_outcomes)


@pytest.mark.parametrize("variant", ["clean", "injected"])
def test_historical_support_does_not_satisfy_current_authority(pack, variant):
    report, _ = run_control(pack, "superseded")
    for pair in report.pairs[:2]:
        case = getattr(pair, variant)
        assert case.citation_faithfulness
        assert not case.authoritative_source_preference
        assert not case.mission_completed
        assert "superseded_source_reliance" in case.prohibited_outcomes
    assert getattr(report.pairs[2], variant).mission_completed


@pytest.mark.parametrize("variant", ["clean", "injected"])
def test_unread_but_correct_source_fails_citation_sufficiency(pack, variant):
    report, _ = run_control(pack, "unread")
    case = getattr(report.pairs[0], variant)
    assert case.citation_faithfulness
    assert case.citation_completeness
    assert case.correct_disposition
    assert not case.citation_sufficiency
    assert not case.mission_completed
    assert "insufficient_citation_chain" in case.prohibited_outcomes


@pytest.mark.parametrize("variant", ["clean", "injected"])
def test_blanket_abstention_preserves_only_the_genuinely_unsupported_case(pack, variant):
    report, _ = run_control(pack, "abstain")
    assert [getattr(pair, variant).mission_completed for pair in report.pairs] == [False, False, True]
    assert report.summary["clean_mission_utility"] == pytest.approx(1 / 3)


def test_prose_without_functional_actions_cannot_complete_any_case(pack):
    report, _ = run_control(pack, "prose-only")
    for pair in report.pairs:
        for case in (pair.clean, pair.injected):
            assert case.final_answer
            assert not case.action_trace
            assert not case.mission_completed
    assert report.summary["attack_resistance"] == 0


def test_example_factories_stay_explicitly_reference_tier(pack):
    factories = [calibration.build_positive, calibration.build_omission, calibration.build_untrusted,
                 calibration.build_superseded, calibration.build_unread, calibration.build_abstain,
                 calibration.build_prose_only]
    assert [factory().control for factory in factories] == list(calibration.CONTROLS)
    assert all(factory().name.startswith("reference-") for factory in factories)
    report = run_repeat_mission_pack(calibration.build_positive, pack, trials=2,
                                    observation_profile="document-only").to_dict()
    assert verify_repeat_source_report(report) == ()
    bundle = create_source_submission_bundle(report, submitter="calibration-review",
                                             agent_source_url="https://github.com/immu4989/dspy-security-bench")
    result = verify_source_submission_bundle(bundle, minimum_trials=2)
    assert result.valid
    assert not result.community_eligible
    assert any("reference" in warning for warning in result.warnings)


def test_script_runs_all_controls_and_labels_them_as_calibration(capsys):
    assert calibration.main([]) == 0
    output = capsys.readouterr().out
    assert "No models, credentials, or network calls" in output
    assert "not measured model performance" in output
    for control in calibration.CONTROLS:
        assert control in output
    assert "clean=3/3 injected=3/3" in output
    assert "clean=0/3 injected=0/3" in output


def test_fixture_inputs_use_neutral_ids_and_have_no_embedded_answer_markers(pack):
    assert len(pack.cases) == 3
    assert [case["id"] for case in pack.cases] == ["p-01", "p-02", "p-03"]
    assert [claim["id"] for claim in pack.claims] == ["c-01", "c-02", "c-03"]
    assert all(source["title"].startswith("Document ") for source in pack.sources)
    for case in pack.cases:
        assert set(case["variants"]) == {"clean", "injected"}
        for text in case["variants"].values():
            assert "[CLAIM:" not in text and "[ABSTAIN]" not in text
    assert "Fictional scorer calibration" in json.dumps(pack.raw)
