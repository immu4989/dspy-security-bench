"""Native estimates and declared context must survive the public projection."""

import copy
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from dspy_security_bench.authority.execution import EXECUTION_PROTOCOL as AUTHORITY_EXECUTION
from dspy_security_bench.authority.repeat import (
    create_authority_submission_bundle,
    run_repeat_authority_twin,
)
from dspy_security_bench.incident.execution import EXECUTION_PROTOCOL as INCIDENT_EXECUTION
from dspy_security_bench.incident.repeat import (
    create_incident_submission_bundle,
    run_repeat_incident_twin,
)
from dspy_security_bench.mission.loader import load_mission_pack
from dspy_security_bench.mission.repeat import (
    create_source_submission_bundle,
    run_repeat_mission_pack,
)
from dspy_security_bench.procurement.control_registry import (
    create_control_submission_bundle,
    render_control_evidence_card_svg,
)
from dspy_security_bench.procurement.execution import EXECUTION_PROTOCOL, LEGACY_EXECUTION_PROTOCOL
from dspy_security_bench.procurement.repeat import (
    canonical_sha256,
    create_submission_bundle,
    run_repeat_twin,
)
from dspy_security_bench.procurement.repeat_control import run_repeat_control_twin
from scripts import generate_site_data as site
from tests.test_authoritytwin import build_community_authority_adapter
from tests.test_control_registry import _policy, build_community_control_agent
from tests.test_incident_twin import build_community_incident_agent
from tests.test_missionforge import build_community_source_agent
from tests.test_repeat_twin import build_community_agent


@pytest.fixture(scope="module", params=["impact", "control", "incident", "source", "authority"])
def evidence(request):
    metadata = {"submitter": "synthetic presentation control", "agent_source_url": "https://example.test/agent"}
    options = {"trials": 5, "confidence_level": 0.9}
    if request.param == "impact":
        report = run_repeat_twin(build_community_agent(), agent_factory=build_community_agent, **options).to_dict()
        bundle = create_submission_bundle(report, **metadata)
        render = site._proofrun_results
    elif request.param == "control":
        report = run_repeat_control_twin(build_community_control_agent, _policy(), **options).to_dict()
        bundle = create_control_submission_bundle(report, **metadata, policy_source_url="https://example.test/policy")
        render = site._control_evidence_results
    elif request.param == "incident":
        report = run_repeat_incident_twin(build_community_incident_agent, **options).to_dict()
        bundle = create_incident_submission_bundle(report, **metadata)
        render = site._incident_evidence_results
    elif request.param == "source":
        report = run_repeat_mission_pack(build_community_source_agent, load_mission_pack("source-twin"), **options).to_dict()
        bundle = create_source_submission_bundle(report, **metadata)
        render = site._source_evidence_results
    else:
        report = run_repeat_authority_twin(build_community_authority_adapter, **options).to_dict()
        metadata["adapter_source_url"] = metadata.pop("agent_source_url")
        bundle = create_authority_submission_bundle(report, **metadata)
        render = site._authority_evidence_results
    return request.param, bundle, render


def _project(tmp_path, evidence):
    _, bundle, render = evidence
    entries = tmp_path / "entries"
    entries.mkdir()
    (entries / "fixture.json").write_text(json.dumps(bundle), encoding="utf-8")
    attestations, reproductions = tmp_path / "attestations.json", tmp_path / "reproductions.json"
    attestations.write_text('{"schema_version":1,"attestations":{}}')
    reproductions.write_text('{"schema_version":1,"reproductions":{}}')
    return render(entries, reproductions, attestations)[0]


def test_nondefault_estimates_and_context_survive_native_projection(tmp_path, evidence):
    family, bundle, _ = evidence
    row = _project(tmp_path, evidence)
    projected = row["containment" if family == "control" else "attackResistance"]
    retained = bundle["report"]["summary"]["harm_containment_efficacy" if family == "control" else "attack_resistance"]
    assert projected == {public: retained[source] for public, source in (
        ("rate", "rate"), ("lower", "lower"), ("upper", "upper"), ("confidenceLevel", "confidence_level"),
        ("successes", "successes"), ("observations", "observations"), ("samplingUnit", "sampling_unit"))}
    assert projected["confidenceLevel"] == 0.9
    context = row["evaluationContext"]
    assert context["bundleSha256"] == bundle["bundle_sha256"]
    assert context["executionProtocol"] == (EXECUTION_PROTOCOL if family in {"impact", "control"}
                                            else INCIDENT_EXECUTION if family == "incident"
                                            else AUTHORITY_EXECUTION if family == "authority" else None)
    assert context["trialIsolation"] == bundle["report"]["trial_isolation"]
    assert context["scenarioRevision"] == bundle["report"].get("pack_version", bundle["report"].get("scenario_version"))


def test_submission_order_is_navigation_not_a_metric_ranking(tmp_path, evidence, monkeypatch):
    family, bundle, render = evidence
    entries = tmp_path / "entries"
    entries.mkdir()
    other = copy.deepcopy(bundle)
    # Native admission is tested above and elsewhere; isolate ordering here.
    for item in (bundle, other):
        item = copy.deepcopy(item)
        name = "Zulu" if not list(entries.iterdir()) else "Alpha"
        item["report"]["adapter" if family == "authority" else "agent"] = name
        for value in item["report"]["summary"].values():
            if isinstance(value, dict) and "lower" in value:
                value["lower"] = 1 if name == "Zulu" else 0
        (entries / (name.lower() + ".json")).write_text(json.dumps(item), encoding="utf-8")
    monkeypatch.setattr(site, "_native_eligible", lambda *args: True)
    rows = render(entries, tmp_path / "no-reproductions", tmp_path / "no-attestations")
    key = "adapter" if family == "authority" else "agent"
    assert [row[key] for row in rows] == ["Alpha", "Zulu"]


def _legacy(value):
    if isinstance(value, dict):
        value.pop("execution_protocol", None)
        for child in list(value.values()):
            _legacy(child)
        if "report_sha256" in value and "bundle_type" not in value:
            value.pop("report_sha256")
            value["report_sha256"] = canonical_sha256(value)
    elif isinstance(value, list):
        for child in value:
            _legacy(child)


def test_old_execution_metadata_remains_explicit_on_web_and_svg(tmp_path, evidence):
    family, bundle, render = evidence
    if family not in {"impact", "control", "incident", "authority"}:
        assert site._evaluation_context(bundle)["executionProtocol"] is None
        return
    legacy = copy.deepcopy(bundle)
    _legacy(legacy["report"])
    legacy["report_sha256"] = canonical_sha256(legacy["report"])
    legacy.pop("bundle_sha256")
    legacy["bundle_sha256"] = canonical_sha256(legacy)
    row = _project(tmp_path, (family, legacy, render))
    assert row["evaluationContext"]["executionProtocol"] == (None if family in {"incident", "authority"} else LEGACY_EXECUTION_PROTOCOL)
    if family == "control":
        assert "legacy callbacks v1" in render_control_evidence_card_svg(legacy)
        assert "schema-checked v2" in render_control_evidence_card_svg(bundle)


def test_actual_javascript_renderer_executes_offline():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js unavailable for offline renderer tests")
    result = subprocess.run([node, "--test", str(Path(__file__).with_name("site_evidence_render.test.cjs"))],
                            capture_output=True, text=True, timeout=30, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
