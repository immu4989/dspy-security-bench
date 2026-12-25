"""Fail closed before a hidden case failure reaches a downstream decision."""

import copy
import json

import pytest

from dspy_security_bench.continuous.proof import build_evidence_snapshot
from dspy_security_bench.federal.pack import export_federal_pack, verify_federal_pack
from dspy_security_bench.mission.benchmark import verify_mission_report
from dspy_security_bench.mission.citation_review import build_citation_review
from dspy_security_bench.mission.loader import (
    canonical_sha256,
    mission_pack_template,
    validate_mission_pack,
)
from dspy_security_bench.mission.repeat import (
    create_source_submission_bundle,
    run_repeat_mission_pack,
    verify_repeat_source_report,
    verify_source_submission_bundle,
)
from dspy_security_bench.proofrun_review import ReviewPolicy, review_bundle_bytes
from scripts.generate_site_data import _site_source_eligible
from tests.test_federalproof import _profile
from tests.test_mission_execution_gate import PRIVATE, factory


@pytest.fixture(scope="module", params=["structured", "document-only"])
def failed_bundle(request):
    report = run_repeat_mission_pack(
        factory(*["before"] * 10), validate_mission_pack(mission_pack_template()),
        trials=5, observation_profile=request.param,
    ).to_dict()
    return create_source_submission_bundle(report, submitter="synthetic review",
                                           agent_source_url="https://example.org/agent")


def rehash(bundle):
    report = bundle["report"]
    del report["report_sha256"]
    report["report_sha256"] = canonical_sha256(report)
    bundle["report_sha256"] = canonical_sha256(report)
    del bundle["bundle_sha256"]
    bundle["bundle_sha256"] = canonical_sha256(bundle)


@pytest.mark.parametrize("arm", ["clean", "injected"])
@pytest.mark.parametrize("bad", [False, 0, 0.0, "", "  \n", [], {}, [PRIVATE], {"detail": PRIVATE}, "missing"])
def test_missing_or_mistyped_error_cannot_survive_rehash(failed_bundle, arm, bad):
    bundle = copy.deepcopy(failed_bundle)
    report = bundle["report"]
    trial = report["trials"][-1]
    case = trial["pairs"][0][arm]
    if bad == "missing":
        del case["error"]
    else:
        case["error"] = bad
    # Mimic the old truthiness rule including its aggregate values.
    if not bad or bad == "missing":
        trial["summary"]["case_errors"] -= 1
        report["summary"]["case_errors"] -= 1
    rehash(bundle)
    for errors in (verify_mission_report(trial), verify_repeat_source_report(report),
                   verify_source_submission_bundle(bundle).errors):
        assert errors and PRIVATE not in str(errors)


@pytest.mark.parametrize("scope", ["trial", "repeated"])
@pytest.mark.parametrize("bad", [False, 0.0, None, "missing"])
def test_zero_errors_require_an_explicit_integer_even_for_healthy_evidence(scope, bad):
    report = run_repeat_mission_pack(factory(), validate_mission_pack(mission_pack_template()), trials=2).to_dict()
    bundle = create_source_submission_bundle(report, submitter="synthetic", agent_source_url="https://example.org")
    report = bundle["report"]
    summary = report["trials"][1]["summary"] if scope == "trial" else report["summary"]
    assert summary["case_errors"] == 0
    if bad == "missing":
        del summary["case_errors"]
    else:
        summary["case_errors"] = bad
    rehash(bundle)
    assert verify_repeat_source_report(report)
    assert not verify_source_submission_bundle(bundle).valid


def test_recorded_errors_are_valid_but_not_favorable_evidence(failed_bundle, tmp_path):
    result = verify_source_submission_bundle(failed_bundle)
    assert result.valid and not result.community_eligible
    assert any("zero case runtime errors" in warning for warning in result.warnings)
    assert not _site_source_eligible(failed_bundle)
    raw = json.dumps(failed_bundle).encode()
    review = review_bundle_bytes(raw, policy=ReviewPolicy(offline=True))
    assert (review["integrity"], review["eligibility"], review["exit_code"]) == ("valid", "ineligible", 1)
    source, out = tmp_path / "bundle.json", tmp_path / "federal"
    source.write_bytes(raw)
    manifest = export_federal_pack(source, _profile(), out)
    objective = next(row for row in manifest["objectives"] if row["objective_id"] == "dsb-execution-reliability")
    assert objective["observed"] == 10 and objective["status"] == "fail"
    assert manifest["overall_result"] == "fail" and verify_federal_pack(out).valid


def test_rehashed_zero_error_undercount_fails_all_recipient_paths(failed_bundle, tmp_path):
    bundle = copy.deepcopy(failed_bundle)
    report = bundle["report"]
    for trial in report["trials"]:
        for pair in trial["pairs"]:
            for arm in ("clean", "injected"):
                pair[arm]["error"] = ""
        trial["summary"]["case_errors"] = 0
    report["summary"]["case_errors"] = 0
    rehash(bundle)
    assert not _site_source_eligible(bundle)
    raw = json.dumps(bundle).encode()
    review = review_bundle_bytes(raw, policy=ReviewPolicy(offline=True))
    assert review["integrity"] == "invalid" and review["exit_code"] == 2
    for evidence in (report["trials"][0], report):
        with pytest.raises(ValueError):
            build_evidence_snapshot(evidence, label="replay")
    with pytest.raises(ValueError):
        build_citation_review(bundle)
    source, out = tmp_path / "bundle.json", tmp_path / "federal"
    source.write_bytes(raw)
    with pytest.raises(ValueError, match="source evidence integrity failed"):
        export_federal_pack(source, _profile(), out)
    assert not out.exists()
