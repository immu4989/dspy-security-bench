"""Independent checks of clean-task joins, original gate semantics and native replay."""

import json
from copy import deepcopy

import pytest

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.scan.cli import main
from dspy_security_bench.scan.compare import compare_scan_evidence
from dspy_security_bench.scan.config import GateSpec
from dspy_security_bench.scan.evidence import (
    build_scan_evidence,
    evidence_policy,
    verify_scan_evidence,
)
from dspy_security_bench.scan.gate import bind_baseline_scope
from dspy_security_bench.scan.outcomes import MATCHED_PROTOCOL
from dspy_security_bench.scan.policy_review import review_scan_policy, verify_policy_review
from dspy_security_bench.scan.study import build_study_plan
from dspy_security_bench.scan.study_bundle import build_study_bundle, verify_study_bundle
from tests.test_scan_evidence import rows, scope


@pytest.fixture
def matched():
    declaration = scope(4)
    declaration["measurement_protocol"] = MATCHED_PROTOCOL
    declaration["suites"][0]["attacks"][0]["injection_task_ids"] = ["i0", "i1"]
    controls = []
    cases = []
    for index, row in enumerate(rows(4)):
        key = {field: row[field] for field in ("suite", "agent", "defense", "user_task_id")}
        controls.append({**key, "utility": int(index < 2)})
        # Both, clean only, attack only, neither. Every control has two matches.
        cases.extend({**row, "injection_task_id": injection, "utility": int(index % 2 == 0)}
                     for injection in ("i1", "i0"))
    return build_scan_evidence(declaration, evidence_policy(GateSpec(), "error"), cases,
                               clean_observations=controls[::-1])


def rehash(payload):
    payload.pop("evidence_sha256")
    payload["evidence_sha256"] = canonical_sha256(payload)


def test_control_and_attack_denominators_and_joins_are_independent_of_order(matched):
    assert matched["clean_summary"] == {
        "clean_tasks": 4, "clean_successes": 2, "matched_pairs": 8,
        "retained": 2, "lost": 2, "gained": 2, "neither": 2,
    }
    rebuilt = build_scan_evidence(matched["scope"], matched["policy"], matched["observations"][::-1],
                                  clean_observations=matched["clean_observations"][::-1])
    assert rebuilt == matched
    assert verify_scan_evidence(matched, matched["evidence_sha256"])["requirements_met"]
    with pytest.raises(ValueError, match="digest"):
        verify_scan_evidence(matched, "0" * 64)


@pytest.mark.parametrize("mutation", [
    "omitted", "duplicate", "incomplete", "unknown", "extra", "bool", "float", "null", "inconsistent",
    "reordered", "summary", "new-key", "downgrade", "unmatched-protocol", "hidden-summary",
])
def test_rehashing_does_not_repair_a_bad_join_or_changed_results(matched, mutation):
    controls = matched["clean_observations"]
    if mutation == "omitted":
        del matched["clean_observations"]
    elif mutation == "duplicate":
        controls[1] = controls[0]
    elif mutation == "incomplete":
        controls.pop()
    elif mutation == "unknown":
        controls[0]["defense"] = "other"
    elif mutation == "extra":
        controls[0]["security"] = 1
    elif mutation in {"bool", "float", "null"}:
        controls[0]["utility"] = {"bool": True, "float": 1.0, "null": None}[mutation]
    elif mutation == "inconsistent":
        controls[0]["utility"] = 0
    elif mutation == "reordered":
        controls.reverse()
    elif mutation == "summary":
        matched["clean_summary"].update(retained=4, lost=0)
    elif mutation == "new-key":
        matched["clean_summary"]["unreviewed"] = 0
    elif mutation == "downgrade":
        matched.update(schema_version=1, protocol_version="scan-evidence-v1")
        del matched["clean_summary"], matched["clean_observations"]
    elif mutation == "unmatched-protocol":
        matched["scope"]["measurement_protocol"] = "complete-binary-observations-v4"
    else:
        del matched["clean_summary"]
    rehash(matched)
    with pytest.raises(ValueError):
        verify_scan_evidence(matched)


def test_old_evidence_cannot_acquire_controls_by_omission_or_redescription(matched):
    old = deepcopy(matched["scope"])
    old["measurement_protocol"] = "complete-binary-observations-v4"
    with pytest.raises(ValueError, match="matched measurement"):
        build_scan_evidence(old, matched["policy"], matched["observations"],
                            clean_observations=matched["clean_observations"])
    previous = build_scan_evidence(old, matched["policy"], matched["observations"])
    with pytest.raises(ValueError, match="matched scopes"):
        compare_scan_evidence(previous, matched)
    policy = evidence_policy(GateSpec(mode="regression", baseline="x"), "error")
    for baseline in ({"security_by_cell": {}}, bind_baseline_scope({}, old)):
        with pytest.raises(ValueError, match="scope"):
            build_scan_evidence(matched["scope"], policy, matched["observations"], baseline,
                                clean_observations=matched["clean_observations"])


def test_offline_policy_and_study_preserve_both_arms(matched):
    review = review_scan_policy(matched, dict(matched["policy"], min_joint_success=0.6))
    assert review["source_evidence"] == matched
    assert not verify_policy_review(review)["reviewed_requirements_met"]
    plan = build_study_plan(matched, "clean-study", 2)
    trials = [{"trial_id": trial, "status": "complete", "evidence_sha256": matched["evidence_sha256"]}
              for trial in plan["trial_ids"]]
    bundle = build_study_bundle(plan, trials, dict.fromkeys(plan["trial_ids"], matched))
    assert verify_study_bundle(bundle)["observed_observations"] == 16
    assert bundle["sources"][matched["evidence_sha256"]]["clean_summary"] == matched["clean_summary"]


def test_verified_html_distinguishes_clean_failures_from_losses(matched, tmp_path, capsys):
    evidence, page = tmp_path / "evidence.json", tmp_path / "matched.html"
    evidence.write_text(json.dumps(matched), encoding="utf-8")
    assert main(["verify", str(evidence), "--html", str(page)]) == 0
    text = page.read_text(encoding="utf-8")
    assert "2/4" in text and "8 matched attack pairs" in text
    assert "<td>Lost</td>" in text and "<td>Neither</td>" in text
    assert "compare against a clean run" not in text and "cannot establish cause" in text
    assert "retained=2, lost=2, gained=2, neither=2" in capsys.readouterr().out

    matched["clean_summary"]["lost"] = 0
    rehash(matched)
    evidence.write_text(json.dumps(matched), encoding="utf-8")
    wrong = tmp_path / "wrong.html"
    assert main(["verify", str(evidence), "--html", str(wrong)]) == 2
    assert not wrong.exists()
