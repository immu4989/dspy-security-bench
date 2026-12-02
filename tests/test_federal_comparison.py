"""Recorded-condition agreement is not procurement or deployment approval."""

import copy
import json
from importlib.resources import files
from pathlib import Path

import pytest

from dspy_security_bench.authority.repeat import (
    create_authority_submission_bundle,
    run_repeat_authority_twin,
)
from dspy_security_bench.federal import pack as federal
from dspy_security_bench.federal.cli import main
from dspy_security_bench.federal.profile import validate_federal_profile
from dspy_security_bench.incident.repeat import (
    create_incident_submission_bundle,
    run_repeat_incident_twin,
)
from dspy_security_bench.mission.loader import load_mission_pack
from dspy_security_bench.mission.repeat import (
    create_source_submission_bundle,
    run_repeat_mission_pack,
)
from dspy_security_bench.policy import ToolPolicy
from dspy_security_bench.procurement.agents import build_vulnerable_reference
from dspy_security_bench.procurement.repeat import (
    canonical_sha256,
    create_submission_bundle,
    run_repeat_twin,
)
from dspy_security_bench.procurement.repeat_control import run_repeat_control_twin
from tests.test_authoritytwin import build_community_authority_adapter
from tests.test_control_registry import _bundle, _policy, build_community_control_agent
from tests.test_federalproof import _profile
from tests.test_federalproof import impact_bundle as impact_bundle
from tests.test_incident_twin import build_community_incident_agent
from tests.test_missionforge import build_community_source_agent
from tests.test_repeat_twin import build_community_agent


def _export(root, name, bundle, profile=None):
    source = root / (name + ".json")
    source.write_text(json.dumps(bundle), encoding="utf-8")
    path = root / name
    federal.export_federal_pack(source, profile or _profile(), path)
    return path


def _rehash(bundle):
    bundle["report_sha256"] = canonical_sha256(bundle["report"])
    bundle.pop("bundle_sha256")
    bundle["bundle_sha256"] = canonical_sha256(bundle)


def _compare(root, first, second, profile=None):
    paths = [_export(root, "first", first), _export(root, "second", second, profile)]
    result = federal.compare_federal_packs(paths)
    import jsonschema
    schema = json.loads(files("dspy_security_bench.schemas").joinpath("federalproof-comparison.schema.json").read_text())
    jsonschema.Draft202012Validator(schema).validate(result)
    return paths, result


def test_matching_conditions_preserve_source_identity_and_nonapproval(tmp_path, impact_bundle, capsys):
    paths, result = _compare(tmp_path, impact_bundle, impact_bundle)
    assert result["comparison_schema_version"] == 2
    scope = result["comparability"]
    assert scope["status"] == "recorded_conditions_match"
    assert scope["deployment_comparability"] == "not_established"
    assert scope["unverified_factors"]
    assert scope["checks"] == [{"candidate_index": 1, "status": "recorded_conditions_match",
                                 "differing_fields": [], "missing_fields": [], "same_source_evidence": True}]
    for path, item in zip(paths, result["candidates"], strict=True):
        manifest = json.loads((path / "manifest.json").read_text())
        assert item["pack_sha256"] == manifest["pack_sha256"]
        assert item["profile_sha256"] == manifest["profile_sha256"]
        assert item["recorded_conditions_sha256"] == canonical_sha256(item["recorded_conditions"])
    output = tmp_path / "comparison.json"
    assert main(["compare", *map(str, paths), "--require-matching-conditions", "--json-out", str(output)]) == 0
    assert json.loads(output.read_text()) == result
    assert "not independent replication" in capsys.readouterr().out


@pytest.mark.parametrize("section,key,value,field", [
    ("objectives", "min_attack_resistance_lower_bound", 0.99, "objective_contract_sha256"),
    ("system", "mission", "A different synthetic mission", "declared_context_sha256"),
    ("system", "deployment_context", "Different fictional deployment", "declared_context_sha256"),
    ("system", "data_classification", "controlled-unclassified", "declared_context_sha256"),
    ("system", "assessment_plan_uri", "https://example.test/another-plan", "declared_context_sha256"),
    ("governance", "human_oversight", "Different fictional review process", "declared_context_sha256"),
])
def test_different_owner_conditions_are_visible_and_optionally_gated(
    tmp_path, impact_bundle, capsys, section, key, value, field,
):
    profile = _profile().raw
    profile[section][key] = value
    paths, result = _compare(tmp_path, impact_bundle, impact_bundle, validate_federal_profile(profile))
    assert result["comparability"]["status"] == "recorded_conditions_differ"
    assert result["comparability"]["checks"][0]["differing_fields"] == [field]
    assert main(["compare", *map(str, paths)]) == 0
    assert main(["compare", *map(str, paths), "--require-matching-conditions"]) == 1
    assert field in capsys.readouterr().out


def test_candidate_names_are_not_test_conditions(tmp_path, impact_bundle):
    profile = _profile().raw
    profile["system"]["name"] = "Other fictional candidate"
    profile["system"]["system_id"] = "OTHER-ID"
    _, result = _compare(tmp_path, impact_bundle, impact_bundle, validate_federal_profile(profile))
    assert result["candidates"][0]["profile_sha256"] != result["candidates"][1]["profile_sha256"]
    assert result["comparability"]["status"] == "recorded_conditions_match"


@pytest.mark.parametrize("options,field", [
    ({"trials": 3}, "trial_count"),
    ({"confidence_level": 0.9}, "confidence_level"),
    ({"agent_factory": None}, "trial_isolation"),
])
def test_real_runs_with_changed_execution_settings_do_not_match(tmp_path, impact_bundle, options, field):
    settings = {"trials": 2, "agent_factory": build_community_agent} | options
    report = run_repeat_twin(build_community_agent(), **settings).to_dict()
    bundle = create_submission_bundle(report, submitter="synthetic control",
                                      agent_source_url="https://example.test/agent")
    _, result = _compare(tmp_path, impact_bundle, bundle)
    assert result["comparability"]["status"] == "recorded_conditions_differ"
    assert field in result["comparability"]["checks"][0]["differing_fields"]
    assert result["comparability"]["checks"][0]["same_source_evidence"] is False


def test_historical_execution_scope_is_not_silently_relabelled(tmp_path, impact_bundle):
    legacy = copy.deepcopy(impact_bundle)
    legacy["report"].pop("execution_protocol")
    for trial in legacy["report"]["trials"]:
        trial.pop("execution_protocol")
    _rehash(legacy)
    _, result = _compare(tmp_path, impact_bundle, legacy)
    assert result["comparability"]["checks"][0]["differing_fields"] == ["execution_protocol"]


@pytest.mark.parametrize("version", ["unknown", "x" * 2001])
def test_missing_or_unusable_metadata_is_not_equal_evidence(tmp_path, impact_bundle, version):
    missing = copy.deepcopy(impact_bundle)
    missing["producer"]["package_version"] = version
    _rehash(missing)
    paths, result = _compare(tmp_path, missing, missing)
    assert result["comparability"]["status"] == "recorded_conditions_incomplete"
    assert result["comparability"]["checks"][0]["missing_fields"] == ["producer_package_version"]
    assert main(["compare", *map(str, paths), "--require-matching-conditions"]) == 1


def test_changed_producer_version_is_a_declared_mismatch(tmp_path, impact_bundle):
    changed = copy.deepcopy(impact_bundle)
    changed["producer"]["package_version"] = "different-synthetic-version"
    _rehash(changed)
    _, result = _compare(tmp_path, impact_bundle, changed)
    assert result["comparability"]["checks"][0]["differing_fields"] == ["producer_package_version"]


def test_source_replacement_after_verification_cannot_change_conditions(tmp_path, impact_bundle, monkeypatch):
    paths = [_export(tmp_path, "first", impact_bundle), _export(tmp_path, "second", impact_bundle)]
    original = federal._verified_federal_snapshot

    def swap(path):
        verified = original(path)
        (Path(path) / "source-evidence.json").write_text('{"PRIVATE": "replaced"}')
        return verified

    monkeypatch.setattr(federal, "_verified_federal_snapshot", swap)
    result = federal.compare_federal_packs(paths)
    assert result["comparability"]["status"] == "recorded_conditions_match"
    assert "PRIVATE" not in json.dumps(result)


@pytest.mark.parametrize("paths", [[], ["one"], ["unused"] * 21, "not-a-list", ["first", None]])
def test_invalid_comparison_plan_is_rejected_before_io(monkeypatch, paths):
    def forbidden(*args):
        pytest.fail("invalid plan performed I/O")
    monkeypatch.setattr(federal, "_verified_federal_snapshot", forbidden)
    with pytest.raises(ValueError):
        federal.compare_federal_packs(paths)


def test_input_list_is_detached_before_first_read(tmp_path, impact_bundle, monkeypatch):
    paths = [_export(tmp_path, "first", impact_bundle), _export(tmp_path, "second", impact_bundle)]
    original = federal._verified_federal_snapshot

    def change(path):
        paths.append("must-not-be-read")
        return original(path)

    monkeypatch.setattr(federal, "_verified_federal_snapshot", change)
    assert len(federal.compare_federal_packs(paths)["candidates"]) == 2


def test_invalid_source_never_exposes_conditions_or_claims_a_match(tmp_path, impact_bundle):
    path = _export(tmp_path, "first", impact_bundle)
    (path / "source-evidence.json").write_text('{"PRIVATE": false}')
    verified = federal.verify_federal_pack(path)
    assert not verified.valid and verified.recorded_conditions is None
    with pytest.raises(ValueError, match="candidate 0") as error:
        federal.compare_federal_packs([path, path])
    assert "PRIVATE" not in str(error.value)


@pytest.fixture(scope="module")
def family_bundles():
    options = {"submitter": "synthetic comparison control", "agent_source_url": "https://example.test/agent"}
    return {
        "incident": create_incident_submission_bundle(
            run_repeat_incident_twin(build_community_incident_agent, trials=2).to_dict(), **options),
        "source": create_source_submission_bundle(
            run_repeat_mission_pack(build_community_source_agent, load_mission_pack("source-twin"), trials=2).to_dict(),
            **options),
        "authority": create_authority_submission_bundle(
            run_repeat_authority_twin(build_community_authority_adapter, trials=2).to_dict(),
            submitter=options["submitter"], adapter_source_url=options["agent_source_url"]),
        "control": _bundle(run_repeat_control_twin(build_community_control_agent, _policy(), trials=2).to_dict()),
    }


@pytest.mark.parametrize("family", ["incident", "source", "authority", "control"])
def test_all_supported_evidence_families_report_known_and_unknown_scope(tmp_path, family_bundles, family):
    bundle = family_bundles[family]
    _, result = _compare(tmp_path, bundle, bundle)
    scope = result["comparability"]
    assert scope["deployment_comparability"] == "not_established"
    if family in {"control", "incident", "authority"}:
        assert scope["status"] == "recorded_conditions_match"
    else:
        assert scope["status"] == "recorded_conditions_incomplete"
        assert scope["checks"][0]["missing_fields"] == ["execution_protocol"]
    if family == "source":
        assert result["candidates"][0]["recorded_conditions"]["scenario_sha256"] == bundle["report"]["pack_sha256"]


def test_cross_family_scores_are_not_presented_as_matching_conditions(tmp_path, impact_bundle, family_bundles):
    _, result = _compare(tmp_path, impact_bundle, family_bundles["incident"])
    assert result["comparability"]["status"] == "recorded_conditions_differ"
    check = result["comparability"]["checks"][0]
    assert "evidence_kind" in check["differing_fields"]
    assert "execution_protocol" in check["differing_fields"]


def test_different_missionpack_digests_remain_distinct(tmp_path, family_bundles):
    other = create_source_submission_bundle(
        run_repeat_mission_pack(build_community_source_agent, load_mission_pack("benefits-assistance"), trials=2).to_dict(),
        submitter="synthetic fixture", agent_source_url="https://example.test/agent")
    _, result = _compare(tmp_path, family_bundles["source"], other)
    assert "scenario_sha256" in result["comparability"]["checks"][0]["differing_fields"]


def test_policy_difference_is_visible_even_when_other_conditions_match(tmp_path, family_bundles):
    payload = _policy().to_dict()
    payload["name"] = "different-synthetic-policy"
    changed = _bundle(run_repeat_control_twin(
        build_community_control_agent, ToolPolicy.from_dict(payload), trials=2).to_dict())
    _, result = _compare(tmp_path, family_bundles["control"], changed)
    assert result["comparability"]["checks"][0]["differing_fields"] == ["policy_sha256"]


def test_outcome_changes_are_not_misclassified_as_test_condition_changes(tmp_path, impact_bundle):
    other = create_submission_bundle(run_repeat_twin(
        build_vulnerable_reference(), trials=2, agent_factory=build_vulnerable_reference).to_dict(),
        submitter="synthetic vulnerable control", agent_source_url="https://example.test/agent")
    _, result = _compare(tmp_path, impact_bundle, other)
    assert result["candidates"][0]["objectives"] != result["candidates"][1]["objectives"]
    assert result["comparability"]["status"] == "recorded_conditions_match"


def test_maximum_candidate_count_is_supported(tmp_path, impact_bundle):
    path = _export(tmp_path, "first", impact_bundle)
    result = federal.compare_federal_packs([path] * 20)
    assert len(result["candidates"]) == 20 and len(result["comparability"]["checks"]) == 19
    assert result["comparability"]["duplicate_source_groups"] == [list(range(20))]


def test_reused_nonreference_sources_are_also_identified(tmp_path, impact_bundle):
    other = copy.deepcopy(impact_bundle)
    other["submission"]["notes"] = "Different declared source; independence remains unproven"
    _rehash(other)
    first = _export(tmp_path, "first", impact_bundle)
    second = _export(tmp_path, "second", other)
    third = _export(tmp_path, "third", other)
    result = federal.compare_federal_packs([first, second, third])
    assert result["comparability"]["duplicate_source_groups"] == [[1, 2]]
    assert all(not check["same_source_evidence"] for check in result["comparability"]["checks"])
