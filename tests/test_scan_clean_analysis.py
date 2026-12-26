"""Comparisons and studies verify clean controls but analyze attacked outcomes only."""

import json

import pytest

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.scan.cli import main
from dspy_security_bench.scan.compare import compare_scan_evidence, verify_scan_comparison
from dspy_security_bench.scan.config import GateSpec
from dspy_security_bench.scan.demo import build_demo_artifacts
from dspy_security_bench.scan.evidence import build_scan_evidence, evidence_policy
from dspy_security_bench.scan.outcomes import (
    CLEAN_IDENTITY,
    MATCHED_BUDGET_PROTOCOL,
    MATCHED_PROTOCOL,
)
from dspy_security_bench.scan.study import build_scan_study, build_study_plan
from dspy_security_bench.scan.study_bundle import build_study_bundle, verify_study_bundle
from tests.test_scan_evidence import rows, scope


def _source(clean, *, budgeted=False):
    declaration = scope(2)
    declaration["measurement_protocol"] = MATCHED_BUDGET_PROTOCOL if budgeted else MATCHED_PROTOCOL
    if budgeted:
        declaration["execution_controls"] = {"max_tool_calls_per_task": 1}
    controls = [{**{key: row[key] for key in CLEAN_IDENTITY}, "utility": clean} for row in rows(2)]
    return build_scan_evidence(declaration, evidence_policy(GateSpec(), "error"), rows(2),
                               clean_observations=controls)


def _write(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")
    return str(path)


@pytest.mark.parametrize("joint", [False, True])
def test_clean_only_change_is_not_reported_as_an_unchanged_scan(tmp_path, capsys, joint):
    before, after = _source(1, budgeted=joint), _source(0, budgeted=joint)
    output, page = tmp_path / "comparison.json", tmp_path / "review.html"
    args = ["compare", _write(tmp_path / "before.json", before),
            _write(tmp_path / "after.json", after), "--fail-on-regression"]
    if joint:
        args += ["--max-new-joint-failures", "0"]
    assert main([*args, "--json", str(output), "--html", str(page)]) == 0
    report = json.loads(output.read_text(encoding="utf-8"))
    verify_scan_comparison(report, before, after)
    assert report["schema_version"] == (2 if joint else 1)
    assert report["before_evidence_sha256"] != report["after_evidence_sha256"]
    assert report["changed_cases"] == [] and report["summary"]["comparison_requirements_met"]
    html = page.read_text(encoding="utf-8")
    assert "No case outcomes changed" not in html
    assert "No outcomes under attack changed" in html
    for text in (report["claim_boundary"], capsys.readouterr().out, html):
        assert "only outcomes under attack" in text and "not compared or gated" in text
    assert main([*args, "--verify", str(output)]) == 0


def test_study_and_bundle_do_not_count_or_pool_clean_results(tmp_path, capsys):
    before, after = _source(1), _source(0)
    plan = build_study_plan(before, "two-clean-outcomes", 2)
    trials = []
    for name, source in zip(plan["trial_ids"], (before, after), strict=True):
        _write(tmp_path / name, source)
        trials.append({"trial_id": name, "status": "complete", "evidence": name,
                       "evidence_sha256": source["evidence_sha256"]})
    manifest = _write(tmp_path / "manifest.json", {"schema_version": 1, "plan": plan, "trials": trials})
    output, page = tmp_path / "study.json", tmp_path / "study.html"
    assert main(["study", "review", manifest, "--json", str(output), "--html", str(page)]) == 0
    study = json.loads(output.read_text(encoding="utf-8"))
    assert study["protocol_version"] == "scan-study-v1"
    assert study["summary"]["observed_observations"] == 4
    assert study["summary"]["utility"]["observed_rate"] == 1
    assert study["summary"]["utility"]["cases_with_varied_outcomes"] == 0
    assert not study["repeated_evidence_groups"]
    for text in (study["claim_boundary"], capsys.readouterr().out, page.read_text(encoding="utf-8")):
        assert "only outcomes under attack" in text and "not pooled or gated" in text

    bundle_path, bundle_page = tmp_path / "bundle.json", tmp_path / "bundle.html"
    assert main(["study", "bundle", manifest, "--out", str(bundle_path)]) == 0
    assert "only outcomes under attack" in capsys.readouterr().out
    assert main(["study", "verify-bundle", str(bundle_path), "--html", str(bundle_page)]) == 0
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    assert bundle["study"] == study and len(bundle["sources"]) == 2
    for text in (bundle["claim_boundary"], capsys.readouterr().out, bundle_page.read_text(encoding="utf-8")):
        assert "only outcomes under attack" in text
    bundle["claim_boundary"] = "All outcomes pooled"
    del bundle["bundle_sha256"]
    bundle["bundle_sha256"] = canonical_sha256(bundle)
    with pytest.raises(ValueError, match="boundary"):
        verify_study_bundle(bundle)


def test_study_with_no_completed_sources_still_uses_the_planned_scope():
    plan = build_study_plan(_source(1, budgeted=True), "missing", 2)
    trials = [{"trial_id": name, "status": "missing"} for name in plan["trial_ids"]]
    report = build_scan_study(plan, trials, {})
    assert "only outcomes under attack" in report["claim_boundary"]
    assert report["summary"]["utility"]["observed_rate"] is None


# Captured before adding the v4-only boundary. Each digest covers both
# comparison formats plus a full study bundle (including the study itself).
@pytest.mark.parametrize("extra, digest", [
    ({}, "c7e7011e795b890bb8597429bca1a4b329eeca0b1d29802fbdb42da3b0e96395"),
    ({"min_utility": 0.7}, "077090a79dae626c71c4ac0a21a5a07bce19a0053819a62f8421e076ccf77632"),
    ({"min_joint_success": 0.6}, "9d50c9a2c80d799c840d67c4e7d3d00120e7073e7c130d54cae82d17ce415c2e"),
])
def test_archived_comparison_and_study_bytes_are_unchanged(extra, digest):
    src = json.loads(build_demo_artifacts()["before.json"])
    pilot = build_scan_evidence(src["scope"], {**src["policy"], **extra}, src["observations"])
    comparison = compare_scan_evidence(pilot, pilot)
    joint = compare_scan_evidence(pilot, pilot, max_new_joint_failures=0)
    plan = build_study_plan(pilot, "legacy", 2)
    trials = [{"trial_id": name, "status": "complete", "evidence_sha256": pilot["evidence_sha256"]}
              for name in plan["trial_ids"]]
    bundle = build_study_bundle(plan, trials, dict.fromkeys(plan["trial_ids"], pilot))
    assert canonical_sha256([comparison, joint, bundle]) == digest
    assert verify_study_bundle(bundle) == bundle["study"]["summary"]
