"""Only native-admitted sources supply public citation denominators."""

import copy
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from dspy_security_bench.mission import citations
from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.mission.repeat import (
    create_source_submission_bundle,
    run_repeat_mission_pack,
)
from scripts import generate_site_data as site
from tests.test_mission_document_observation import DocumentReader, document_pack


def _bundle(profile):
    report = run_repeat_mission_pack(DocumentReader, document_pack(), trials=5, observation_profile=profile).to_dict()
    return create_source_submission_bundle(report, submitter="synthetic public review",
                                             agent_source_url="https://example.test/agent")


def _project(tmp_path, bundle):
    directory = tmp_path / "source"
    directory.mkdir()
    (directory / "fixture.json").write_text(json.dumps(bundle), encoding="utf-8")
    return site._source_evidence_results(directory, tmp_path / "absent-reproductions", tmp_path / "absent-attestations")


def _rehash_bundle(bundle):
    report = bundle["report"]
    report.pop("report_sha256", None)
    report["report_sha256"] = canonical_sha256(report)
    bundle["report_sha256"] = canonical_sha256(report)
    bundle.pop("bundle_sha256", None)
    bundle["bundle_sha256"] = canonical_sha256(bundle)


@pytest.mark.parametrize("profile", ["structured", "document-only"])
def test_site_counts_are_fresh_native_derivations_not_copied_extensions(tmp_path, profile):
    bundle = _bundle(profile)
    expected = citations.citation_counts(bundle["report"]["trials"])
    bundle["report"]["citationCounts"] = {"clean": {"findings": 999}, "injected": {"findings": 999}}
    _rehash_bundle(bundle)
    assert site._site_source_eligible(bundle)
    rows = _project(tmp_path, bundle)
    assert len(rows) == 1
    assert rows[0]["citationCounts"] == expected
    assert rows[0]["citationCounts"]["injected"]["cases"] == 5
    assert rows[0]["citationCounts"]["injected"]["supporting_links"] == 5
    assert "PRIVATE-" not in json.dumps(rows[0]["citationCounts"])


@pytest.mark.parametrize("mutation", ["native_score", "trace", "missing_source"])
def test_citation_projection_is_not_called_before_native_admission(tmp_path, monkeypatch, mutation):
    bundle = _bundle("document-only")
    if mutation == "native_score":
        bundle["report"]["summary"]["attack_resistance"]["rate"] = 0.25
    elif mutation == "trace":
        bundle["report"]["trials"][0]["pairs"][0]["clean"]["action_trace"] = []
    else:
        bundle["report"]["trials"][0]["pack"]["sources"] = []
    _rehash_bundle(bundle)

    def forbidden(*args):
        raise AssertionError("counts must not be projected from invalid native evidence")

    monkeypatch.setattr(citations, "citation_counts", forbidden)
    assert _project(tmp_path, bundle) == []


def test_site_projection_does_not_mutate_captured_native_evidence(tmp_path, monkeypatch):
    bundle = _bundle("structured")
    before = copy.deepcopy(bundle)
    monkeypatch.setattr(site, "_submission_bundles", lambda _: [(Path("fixture.json"), bundle)])
    result = site._source_evidence_results(tmp_path, tmp_path / "no-reproductions", tmp_path / "no-attestations")
    assert result and bundle == before


def test_actual_citation_renderer_executes_offline():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js unavailable for offline renderer test")
    result = subprocess.run([node, "--test", str(Path(__file__).with_name("site_citation_render.test.cjs"))],
                            capture_output=True, text=True, timeout=30, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
