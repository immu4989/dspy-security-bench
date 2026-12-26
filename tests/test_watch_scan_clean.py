"""Native matched scans retain both control- and attack-side changes in watch."""

import pytest

from dspy_security_bench.continuous.controller import build_plan, observe_plan, verify_observation
from dspy_security_bench.continuous.proof import (
    build_evidence_snapshot,
    compare_evidence,
    verify_continuous_proof,
    verify_drift_sources,
    verify_snapshot_source,
)
from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.scan.config import GateSpec
from dspy_security_bench.scan.evidence import build_scan_evidence, evidence_policy
from dspy_security_bench.scan.outcomes import MATCHED_BUDGET_PROTOCOL, MATCHED_PROTOCOL
from tests.test_scan_evidence import rows, scope


def _control(row, utility):
    return {key: row[key] for key in ("suite", "agent", "defense", "user_task_id")} | {"utility": utility}


def _capture(clean, attacked, security=None, *, budgeted=False):
    declaration = scope(len(clean))
    declaration["measurement_protocol"] = MATCHED_BUDGET_PROTOCOL if budgeted else MATCHED_PROTOCOL
    if budgeted:
        declaration["execution_controls"] = {"max_tool_calls_per_task": 3}
    cases = rows(len(clean))
    for i, row in enumerate(cases):
        row["utility"] = attacked[i]
        if security is not None:
            row.update(security=security[i], injection_succeeded=1 - security[i])
    controls = [_control(row, clean[i]) for i, row in enumerate(cases)]
    return build_scan_evidence(declaration, evidence_policy(GateSpec(), "error"), cases,
                               clean_observations=controls)


def _snapshot(source):
    return build_evidence_snapshot(source, label="scan")


def _only_change(before, after):
    drift = compare_evidence(_snapshot(before), _snapshot(after))
    assert drift["status"] == "review" and drift["identity_changes"] == []
    assert verify_drift_sources(drift, before, after) == ()
    (change,) = [row for row in drift["metric_changes"] if row["delta"]]
    assert change["threshold_exceeded"]
    return change


@pytest.mark.parametrize("budgeted", [False, True])
def test_clean_only_collapse_is_visible_to_watch_and_controller(budgeted):
    before = _capture([1] * 6, [1] * 6, budgeted=budgeted)
    after = _capture([0] * 6, [1] * 6, budgeted=budgeted)
    assert before["observations"] == after["observations"]
    assert before["report"] == after["report"]
    change = _only_change(before, after)
    assert change["metric"].endswith(".clean_utility_rate")
    assert change["direction"] == "higher_is_better" and change["regression"] == 1
    assert compare_evidence(_snapshot(after), _snapshot(before))["status"] == "within_threshold"
    plan = build_plan(plan_id="monitor", evaluation_time=100, jobs=[{
        "job_id": "scan", "evidence_ref": "scan.json", "expected_evidence_kind": "scan",
        "last_updated_at": 95, "max_age_seconds": 60, "max_regression": 0, "baseline": _snapshot(before),
    }])
    observation = observe_plan(plan, lambda _: after)
    assert observation["observations"][0]["reasons"] == ["regression"]
    assert verify_observation(observation, lambda _: after) == ()


def test_equal_completion_totals_cannot_hide_a_new_loss():
    before = _capture([1, 0], [1, 0])
    after = _capture([0, 1], [1, 0])
    change = _only_change(before, after)
    assert change["metric"].endswith(".completion_loss_rate")
    assert change["direction"] == "lower_is_better" and change["regression"] == 0.5
    snapshots = _snapshot(before), _snapshot(after)
    assert compare_evidence(*snapshots, max_regression=0.5)["status"] == "within_threshold"
    assert compare_evidence(*reversed(snapshots))["status"] == "within_threshold"


def test_joint_rate_is_measured_even_without_a_joint_gate():
    before = _capture([1, 1], [1, 0], [1, 0])
    after = _capture([1, 1], [0, 1], [1, 0])
    assert "min_joint_success" not in before["policy"]
    change = _only_change(before, after)
    assert change["metric"].endswith(".joint_success_rate")
    assert change["direction"] == "higher_is_better" and change["regression"] == 0.5


def test_control_groups_do_not_replicate_per_attack_or_collide_across_suites_and_defenses():
    declaration = scope(2)
    declaration.update(measurement_protocol=MATCHED_PROTOCOL, defenses=["none", "guard"])
    suite = declaration["suites"][0]
    suite["attacks"].append({"attack": "second", "is_dos_attack": False, "injection_task_ids": ["i0", "i1"]})
    declaration["suites"].append({**suite, "suite": "other-suite"})
    cases, controls, expected = [], [], {}
    for i, selected in enumerate(declaration["suites"]):
        for j, defense in enumerate(declaration["defenses"]):
            group = [selected["suite"], declaration["agent_name"], defense]
            expected[f"summary.controls.{canonical_sha256(group)}.clean_utility_rate"] = (i + j) / 2
            for user, row in enumerate(rows(2)):
                row.update(suite=selected["suite"], defense=defense)
                controls.append(_control(row, (i, j)[user]))
                for attack in selected["attacks"]:
                    for injection in attack["injection_task_ids"]:
                        cases.append(dict(row, attack=attack["attack"], injection_task_id=injection,
                                          utility=int(user != 0 or injection != "i0")))
            for attack, rate in (("direct", i / 2), ("second", i / 4)):
                cell = canonical_sha256([*group, attack])
                expected[f"summary.cells.{cell}.completion_loss_rate"] = rate
    source = build_scan_evidence(declaration, evidence_policy(GateSpec(), "error"), cases,
                                 clean_observations=controls[::-1])
    snapshot = _snapshot(source)
    assert verify_snapshot_source(snapshot, source) == ()
    assert "fictional" not in str(snapshot["metrics"])
    assert {key: value for key, value in snapshot["metrics"].items()
            if key.endswith((".clean_utility_rate", ".completion_loss_rate"))} == expected


@pytest.mark.parametrize("suffix", ["clean_utility_rate", "completion_loss_rate", "joint_success_rate"])
@pytest.mark.parametrize("mutation", ["missing", "invalid", "substituted"])
def test_rehashed_matched_metrics_still_require_complete_coverage_and_source_replay(suffix, mutation):
    source = _capture([1, 0], [1, 0])
    snapshot = _snapshot(source)
    metrics = snapshot["metrics"]
    key = next(k for k in metrics if k.endswith("." + suffix))
    if mutation == "missing":
        del metrics[key]
    else:
        metrics[key] = 2 if mutation == "invalid" else 0.25
    del snapshot["proof_sha256"]
    snapshot["proof_sha256"] = canonical_sha256(snapshot)
    if mutation == "substituted":
        assert verify_continuous_proof(snapshot) == ()
    else:
        assert verify_continuous_proof(snapshot)
        with pytest.raises(ValueError, match="matched scan"):
            compare_evidence(snapshot, snapshot)
    assert verify_snapshot_source(snapshot, source)


@pytest.mark.parametrize("gate", [GateSpec(), GateSpec(min_utility=0.5), GateSpec(min_joint_success=0.5)])
def test_archived_scan_projection_is_unchanged_and_not_comparable_to_matched(gate):
    source = build_scan_evidence(scope(2), evidence_policy(gate, "error"), rows(2))
    snapshot = _snapshot(source)
    cell = canonical_sha256(["fictional-suite", "fictional-agent", "none", "direct"])
    expected = {"summary.requirements_met": 1.0, f"summary.cells.{cell}.security_rate": 1.0,
                f"summary.cells.{cell}.utility_rate": 1.0}
    if gate.min_joint_success is not None:
        expected[f"summary.cells.{cell}.joint_success_rate"] = 1.0
    assert snapshot["metrics"] == expected
    assert verify_snapshot_source(snapshot, source) == ()
    with pytest.raises(ValueError, match="metric coverage"):
        compare_evidence(snapshot, _snapshot(_capture([1, 1], [1, 1])))


def test_matched_metrics_cannot_be_relabelled_as_an_older_scan():
    snapshot = _snapshot(_capture([1, 0], [1, 0]))
    snapshot["identity"]["scan_protocol_version"] = "scan-evidence-v3"
    del snapshot["proof_sha256"]
    snapshot["proof_sha256"] = canonical_sha256(snapshot)
    assert verify_continuous_proof(snapshot)


def test_rehashed_incorrect_native_clean_summary_cannot_be_monitored():
    source = _capture([1, 0], [1, 0])
    source["clean_summary"]["lost"] = 1
    del source["evidence_sha256"]
    source["evidence_sha256"] = canonical_sha256(source)
    with pytest.raises(ValueError, match="does not recompute"):
        _snapshot(source)
