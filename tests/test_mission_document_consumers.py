"""Observation scope survives native verification and downstream evidence use."""

import copy
import json
import shutil
import subprocess
from importlib.resources import files
from pathlib import Path

import jsonschema
import pytest

from dspy_security_bench.continuous import cli as watch_cli
from dspy_security_bench.continuous import proof
from dspy_security_bench.federal import pack as federal
from dspy_security_bench.mission.benchmark import run_mission_pack
from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.mission.observation import DOCUMENT_ONLY_CONTRACT, STRUCTURED_CONTRACT
from dspy_security_bench.mission.repeat import (
    create_source_submission_bundle,
    run_repeat_mission_pack,
    verify_source_submission_bundle,
)
from dspy_security_bench.proofrun_review import ReviewPolicy, review_bundle_bytes
from scripts import generate_site_data as site
from tests.test_federalproof import _profile
from tests.test_mission_document_observation import DocumentReader, document_pack


def _validator(name):
    schema = json.loads(files("dspy_security_bench.schemas").joinpath(name).read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def _rehash(payload, field):
    payload.pop(field, None)
    payload[field] = canonical_sha256(payload)


@pytest.fixture(scope="module")
def reports():
    return {
        profile: {
            "single": run_mission_pack(DocumentReader(), document_pack(), agent_factory=DocumentReader,
                                       observation_profile=profile).to_dict(),
            "repeated": run_repeat_mission_pack(DocumentReader, document_pack(), trials=5,
                                                observation_profile=profile).to_dict(),
        }
        for profile in ("structured", "document-only")
    }


@pytest.fixture(scope="module")
def bundles(reports):
    return {profile: create_source_submission_bundle(values["repeated"], submitter="synthetic reviewer",
             agent_source_url="https://example.test/agent") for profile, values in reports.items()}


@pytest.mark.parametrize("kind", ["single", "repeated"])
@pytest.mark.parametrize("profile", ["structured", "document-only"])
def test_profile_snapshots_verify_from_original_sources_without_changing_envelope(reports, profile, kind):
    source = reports[profile][kind]
    snapshot = proof.build_evidence_snapshot(source, label="captured")
    assert snapshot["schema_version"] == 1
    identity = snapshot["identity"]
    if profile == "document-only":
        assert identity["observation_contract"] == DOCUMENT_ONLY_CONTRACT
    elif kind == "single":
        assert identity["observation_contract"] == STRUCTURED_CONTRACT
    else:
        assert "observation_contract" not in identity
        assert identity["execution_protocol"] is None
    assert proof.verify_snapshot_source(snapshot, source) == ()
    drift = proof.compare_evidence(snapshot, snapshot)
    assert drift["status"] == "within_threshold"
    assert proof.verify_drift_sources(drift, source, source) == ()
    validator = _validator("continuous-proof.schema.json")
    validator.validate(snapshot)
    validator.validate(drift)
    assert "PRIVATE-" not in json.dumps(snapshot)


@pytest.mark.parametrize("kind", ["single", "repeated"])
def test_same_pack_agent_and_metrics_do_not_allow_cross_profile_comparison_to_pass(tmp_path, reports, kind):
    before, after = reports["structured"][kind], reports["document-only"][kind]
    assert before["pack_sha256"] == after["pack_sha256"]
    assert before["agent"] == after["agent"]
    baseline = proof.build_evidence_snapshot(before, label="before")
    candidate = proof.build_evidence_snapshot(after, label="after")
    assert baseline["metrics"] == candidate["metrics"]
    drift = proof.compare_evidence(baseline, candidate, max_regression=1000000)
    assert drift["status"] == "review"
    assert "observation_contract" in {row["field"] for row in drift["identity_changes"]}
    assert proof.verify_drift_sources(drift, before, after) == ()
    _validator("continuous-proof.schema.json").validate(drift)
    paths = [tmp_path / "before.json", tmp_path / "after.json"]
    for path, payload in zip(paths, (before, after), strict=True):
        path.write_text(json.dumps(payload), encoding="utf-8")
    out = tmp_path / "drift.json"
    assert watch_cli.main(["compare-sources", *map(str, paths), "--kind", baseline["evidence_kind"],
                           "--out", str(out), "--max-regression", "1000000"]) == 1


@pytest.mark.parametrize("kind", ["single", "repeated"])
@pytest.mark.parametrize("mutation", ["missing", "structured", "unknown", "null", "bool_version", "wrong_version"])
def test_document_scope_cannot_be_omitted_or_mislabeled_in_saved_snapshots(reports, kind, mutation):
    snapshot = proof.build_evidence_snapshot(reports["document-only"][kind], label="captured")
    identity = snapshot["identity"]
    if mutation == "missing":
        identity.pop("observation_contract")
    elif mutation == "structured":
        identity["observation_contract"] = STRUCTURED_CONTRACT
    elif mutation == "unknown":
        identity["observation_contract"] = "unknown"
    elif mutation == "null":
        identity["observation_contract"] = None
    else:
        identity["report_schema_version" if kind == "single" else "schema_version"] = (
            True if mutation == "bool_version" else 1)
    _rehash(snapshot, "proof_sha256")
    assert proof.verify_continuous_proof(snapshot)
    assert not _validator("continuous-proof.schema.json").is_valid(snapshot)
    with pytest.raises(ValueError, match="invalid baseline snapshot"):
        proof.compare_evidence(snapshot, snapshot)


@pytest.mark.parametrize("role", ["baseline", "candidate"])
@pytest.mark.parametrize("kind", ["single", "repeated"])
def test_nested_document_scope_is_required_by_schema_and_native_verifier(reports, role, kind):
    source = reports["document-only"][kind]
    snapshot = proof.build_evidence_snapshot(source, label="captured")
    drift = proof.compare_evidence(snapshot, snapshot)
    drift[role]["identity"].pop("observation_contract")
    _rehash(drift[role], "proof_sha256")
    _rehash(drift, "proof_sha256")
    assert proof.verify_continuous_proof(drift)
    assert not _validator("continuous-proof.schema.json").is_valid(drift)


@pytest.mark.parametrize("kind", ["single", "repeated"])
def test_complete_rehashed_relabeling_still_requires_source_recomputation(reports, kind):
    source = reports["document-only"][kind]
    snapshot = proof.build_evidence_snapshot(source, label="captured")
    if kind == "single":
        snapshot["identity"].update(report_schema_version=1, observation_contract=STRUCTURED_CONTRACT)
    else:
        snapshot["identity"]["schema_version"] = 1
        snapshot["identity"].pop("observation_contract")
    _rehash(snapshot, "proof_sha256")
    assert proof.verify_continuous_proof(snapshot) == ()
    assert proof.verify_snapshot_source(snapshot, source)


@pytest.mark.parametrize("profile", ["structured", "document-only"])
def test_source_bundle_schema_versions_keep_provenance_and_observation_separate(bundles, profile):
    bundle = bundles[profile]
    assert verify_source_submission_bundle(bundle).valid
    _validator("source-submission-bundle.schema.json").validate(bundle)
    assert bundle["bundle_schema_version"] == bundles["structured"]["bundle_schema_version"]
    assert bundle["report"]["schema_version"] == (1 if profile == "structured" else 2)


@pytest.mark.parametrize("surface", ["report", "trial"])
@pytest.mark.parametrize("mutation", ["missing", "structured", "version", "bool_version", "float_version"])
def test_source_bundle_requires_matching_native_profile_on_every_trial(bundles, surface, mutation):
    bundle = copy.deepcopy(bundles["document-only"])
    value = bundle["report"] if surface == "report" else bundle["report"]["trials"][0]
    if mutation == "missing":
        value.pop("observation_contract")
    elif mutation == "structured":
        value["observation_contract"] = STRUCTURED_CONTRACT
    else:
        value["schema_version"] = {"version": 1, "bool_version": True, "float_version": 2.0}[mutation]
    _rehash(bundle["report"], "report_sha256")
    bundle["report_sha256"] = canonical_sha256(bundle["report"])
    _rehash(bundle, "bundle_sha256")
    assert not verify_source_submission_bundle(bundle).valid
    if mutation != "float_version":  # Portable integer semantics do not replace exact native types.
        assert not _validator("source-submission-bundle.schema.json").is_valid(bundle)


def test_rehashed_mixed_profile_bundle_is_rejected_by_proofrun_and_site(bundles):
    bundle = copy.deepcopy(bundles["document-only"])
    bundle["report"]["trials"][0] = copy.deepcopy(bundles["structured"]["report"]["trials"][0])
    _rehash(bundle["report"], "report_sha256")
    bundle["report_sha256"] = canonical_sha256(bundle["report"])
    _rehash(bundle, "bundle_sha256")
    assert not _validator("source-submission-bundle.schema.json").is_valid(bundle)
    review = review_bundle_bytes(json.dumps(bundle).encode(), policy=ReviewPolicy(offline=True, minimum_trials=2))
    assert review["exit_code"] == 2 and review["integrity"] == "invalid"
    assert not site._site_source_eligible(bundle)


@pytest.mark.parametrize("profile", ["structured", "document-only"])
def test_proofrun_accepts_native_profile_without_promoting_authenticity_or_approval(bundles, profile):
    review = review_bundle_bytes(json.dumps(bundles[profile]).encode(),
                                 policy=ReviewPolicy(offline=True, minimum_trials=2))
    assert review["exit_code"] == 0
    assert review["integrity"] == "valid" and review["eligibility"] == "eligible"
    assert review["review_is_attestation"] is False
    assert review["execution_reproduced"] is False
    assert review["evidence_tier"] != "trusted_builder"
    assert "PRIVATE-" not in json.dumps(review)


def _export(tmp_path, bundle, name):
    source = tmp_path / f"{name}.json"
    source.write_text(json.dumps(bundle), encoding="utf-8")
    destination = tmp_path / name
    federal.export_federal_pack(source, _profile(), destination)
    assert federal.verify_federal_pack(destination).valid
    return destination


def test_federal_mixed_profiles_do_not_have_matching_recorded_conditions(tmp_path, bundles):
    paths = [_export(tmp_path, bundles[profile], profile) for profile in ("structured", "document-only")]
    result = federal.compare_federal_packs(paths)
    assert result["comparability"]["status"] == "recorded_conditions_differ"
    assert "report_schema_version" in result["comparability"]["checks"][0]["differing_fields"]
    assert result["candidates"][0]["recorded_conditions"]["execution_protocol"] is None
    assert result["candidates"][1]["recorded_conditions"]["execution_protocol"] == DOCUMENT_ONLY_CONTRACT
    _validator("federalproof-comparison.schema.json").validate(result)
    assert result["comparability"]["deployment_comparability"] == "not_established"


@pytest.mark.parametrize("profile", ["structured", "document-only"])
def test_federal_human_and_oscal_disclosure_is_document_only_and_source_verified(tmp_path, bundles, profile):
    path = _export(tmp_path, bundles[profile], profile)
    for name in ("impact-assessment-annex.md", "qasp-scorecard.md", "assessment-results.json"):
        rendered = (path / name).read_text()
        assert (DOCUMENT_ONLY_CONTRACT in rendered) is (profile == "document-only")
        assert "PRIVATE-" not in rendered
    assessment = json.loads((path / "assessment-results.json").read_text())
    result = assessment["assessment-results"]["results"][0]
    for row in [result, *result["observations"]]:
        fields = {item["name"]: item["value"] for item in row["props"]}
        if profile == "document-only":
            assert fields["observation-contract"] == DOCUMENT_ONLY_CONTRACT
        else:
            assert "observation-contract" not in fields


@pytest.mark.parametrize("profile", ["structured", "document-only"])
def test_site_projects_native_profile_and_keeps_legacy_context_unchanged(tmp_path, bundles, profile):
    directory = tmp_path / "source"
    directory.mkdir()
    (directory / "evidence.json").write_text(json.dumps(bundles[profile]), encoding="utf-8")
    reproductions, attestations = tmp_path / "reproductions.json", tmp_path / "attestations.json"
    reproductions.write_text('{"schema_version":1,"reproductions":{}}', encoding="utf-8")
    attestations.write_text('{"schema_version":1,"attestations":{}}', encoding="utf-8")
    rows = site._source_evidence_results(directory, reproductions, attestations)
    assert len(rows) == 1
    context = rows[0]["evaluationContext"]
    assert context["executionProtocol"] == (DOCUMENT_ONLY_CONTRACT if profile == "document-only" else None)
    assert set(context) == {"scenario", "scenarioRevision", "scenarioSha256", "executionProtocol",
                            "trialIsolation", "statisticalMethod", "conditionSchedule", "producerVersion", "bundleSha256"}
    assert "PRIVATE-" not in json.dumps(rows)


def test_public_renderer_labels_document_scope_and_escapes_source_strings():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js unavailable for offline renderer test")
    script = r"""
      const fs=require('node:fs'),vm=require('node:vm');
      let code=fs.readFileSync(process.argv[1],'utf8');
      const start=code.indexOf('function evidenceContext('), end=code.indexOf('\nfunction renderProofRuns(',start);
      const context={escapeHtml:value=>String(value).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')};
      vm.createContext(context); vm.runInContext(code.slice(start,end),context);
      process.stdout.write(context.evidenceContext({evaluationContext:{executionProtocol:'mission-document-only-observation-v1',scenario:'<script>private</script>'}}));
    """
    result = subprocess.run([node, "-e", script, str(Path(__file__).parents[1] / "site/app.js")],
                            capture_output=True, text=True, timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    assert "Document-only observations" in result.stdout
    assert "separate evaluation scope" in result.stdout
    assert "Unrecognized execution version" not in result.stdout
    assert "<script>" not in result.stdout and "&lt;script&gt;" in result.stdout
