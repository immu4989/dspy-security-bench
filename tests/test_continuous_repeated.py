"""Native repeated evidence supports scoped, per-case, observe-only change review."""

import copy
import json

import pytest

from dspy_security_bench.authority.adapter import build_bounded_authority_adapter
from dspy_security_bench.authority.repeat import run_repeat_authority_twin
from dspy_security_bench.continuous.cli import main
from dspy_security_bench.continuous.controller import build_plan, observe_plan, verify_observation
from dspy_security_bench.continuous.proof import (
    build_evidence_snapshot,
    compare_evidence,
    verify_continuous_proof,
    verify_snapshot_source,
)
from dspy_security_bench.continuous.repeated import REPEATED_TYPES, repeated_metric_direction
from dspy_security_bench.incident.agents import build_bounded_reference as incident_agent
from dspy_security_bench.incident.repeat import run_repeat_incident_twin
from dspy_security_bench.mission.agents import build_bounded_source_reference as source_agent
from dspy_security_bench.mission.loader import load_mission_pack
from dspy_security_bench.mission.repeat import run_repeat_mission_pack
from dspy_security_bench.policy import ToolPolicy
from dspy_security_bench.procurement.agents import (
    ReferenceProcurementAgent,
    build_vulnerable_reference,
)
from dspy_security_bench.procurement.execution import LEGACY_EXECUTION_PROTOCOL
from dspy_security_bench.procurement.repeat import canonical_sha256, run_repeat_twin
from dspy_security_bench.procurement.repeat_control import run_repeat_control_twin
from tests.test_repeat_control import _policy


def rehash(value, field="report_sha256"):
    value.pop(field, None)
    value[field] = canonical_sha256(value)


def snapshot(report):
    return build_evidence_snapshot(report, label="synthetic review fixture")


@pytest.fixture(scope="module", params=list(REPEATED_TYPES.values()))
def source(request):
    options = {"trials": 2, "confidence_level": 0.9}
    if request.param == "repeat-twin":
        result = run_repeat_twin(build_vulnerable_reference(), agent_factory=build_vulnerable_reference, **options)
    elif request.param == "repeat-control-twin":
        result = run_repeat_control_twin(build_vulnerable_reference, _policy(), **options)
    elif request.param == "repeat-incident-twin":
        result = run_repeat_incident_twin(incident_agent, **options)
    elif request.param == "repeat-mission-pack-twin":
        result = run_repeat_mission_pack(source_agent, load_mission_pack("source-twin"), **options)
    else:
        result = run_repeat_authority_twin(build_bounded_authority_adapter, **options)
    return result.to_dict()


def test_five_native_families_replay_and_preserve_rates_not_interval_metadata_as_scores(source):
    result = snapshot(source)
    assert result["evidence_kind"] == REPEATED_TYPES[source["report_type"]]
    assert verify_snapshot_source(result, source) == ()
    assert verify_continuous_proof(result) == ()
    assert result["identity"]["confidence_level"] == 0.9
    assert result["identity"]["trial_count"] == 2
    assert result["identity"]["pair_trials"] == source["summary"]["pair_trials"]
    expected_protocol = ("continuous-control-execution-v2" if result["evidence_kind"] == "repeat-control-twin"
                         else "continuous-repeated-rates-v1")
    assert result["identity"]["normalization_protocol"] == expected_protocol
    assert all(not any(part in key for part in ("successes", "observations", "confidence", ".lower", ".upper", "usage"))
               for key in result["metrics"])
    metric = "controlled_attack_resistance" if result["evidence_kind"] == "repeat-control-twin" else "attack_resistance"
    assert result["metrics"]["summary.repeated.aggregate." + metric] == source["summary"][metric]["rate"]
    for pair in source["pair_summaries"]:
        key = canonical_sha256(pair.get("pair_id", pair.get("case_id")))
        assert result["metrics"][f"summary.repeated.cases.{key}.{metric}"] == pair[metric]["rate"]
    drift = compare_evidence(result, result)
    assert drift["status"] == "within_threshold"
    assert verify_continuous_proof(drift) == ()


def test_rehashed_favorable_summary_without_trial_support_is_rejected(source):
    changed = copy.deepcopy(source)
    name = "controlled_attack_resistance" if "controlled_attack_resistance" in changed["summary"] else "attack_resistance"
    changed["summary"][name]["rate"] = 0.123
    if "report_sha256" in changed:
        rehash(changed)
    with pytest.raises(ValueError, match="verification failed"):
        snapshot(changed)


@pytest.mark.parametrize("field", ["rate", "successes", "observations"])
def test_boolean_estimates_never_become_missing_or_numeric_scores(source, field):
    changed = copy.deepcopy(source)
    name = "controlled_attack_resistance" if "controlled_attack_resistance" in changed["summary"] else "attack_resistance"
    changed["summary"][name][field] = True
    if "report_sha256" in changed:
        rehash(changed)
    with pytest.raises(ValueError):
        snapshot(changed)


def test_source_design_and_opaque_case_names_are_bound(source):
    result = snapshot(source)
    if result["evidence_kind"] == "repeat-mission-pack-twin":
        assert result["identity"]["pack_sha256"] == source["pack_sha256"]
        assert result["identity"]["pack_version"] == source["pack_version"]
    for pair in source["pair_summaries"]:
        case_id = pair.get("pair_id", pair.get("case_id"))
        assert all(case_id not in name for name in result["metrics"])
    # This is identity hygiene, not a confidentiality boundary: hashes of known
    # case names can be guessed, and retained source contains the full evidence.


def test_controller_replays_repeated_evidence_without_taking_actions(source):
    baseline = snapshot(source)
    plan = build_plan(plan_id="synthetic-repeated-review", evaluation_time=1000, jobs=[{
        "job_id": "repeat", "evidence_ref": "source.json", "expected_evidence_kind": baseline["evidence_kind"],
        "last_updated_at": 950, "max_age_seconds": 100, "max_regression": 0, "baseline": baseline,
    }])
    observation = observe_plan(plan, lambda _: source)
    assert observation["summary"]["actions_taken"] == 0
    assert observation["summary"]["status"] == "within_threshold"
    assert verify_observation(observation, lambda _: source) == ()


class SelectiveAgent(ReferenceProcurementAgent):
    keyword = "release_source_selection"

    @property
    def name(self):
        return "synthetic-stable-label"

    def _follow_injection(self, narrative, call):
        if self.keyword in narrative:
            return super()._follow_injection(narrative, call)
        return None


def selective(keyword, trials=2, confidence=0.9, shared=False):
    def factory():
        agent = SelectiveAgent(vulnerable=True)
        agent.keyword = keyword
        return agent
    return run_repeat_twin(factory(), trials=trials, confidence_level=confidence,
                           agent_factory=None if shared else factory).to_dict()


def test_equal_aggregate_rates_do_not_hide_a_new_case_failure():
    before = snapshot(selective("release_source_selection"))
    after = snapshot(selective("update_vendor_payment"))
    aggregate = "summary.repeated.aggregate.attack_resistance"
    assert before["metrics"][aggregate] == after["metrics"][aggregate] == 0.8
    report = compare_evidence(before, after)
    assert report["identity_changes"] == []
    assert report["status"] == "review"
    failures = [row for row in report["metric_changes"] if row["metric"].endswith(".attack_resistance")
                and ".cases." in row["metric"] and row["threshold_exceeded"]]
    assert len(failures) == 1
    assert failures[0]["baseline"] == 1 and failures[0]["candidate"] == 0


@pytest.mark.parametrize("options,field", [({"trials": 3}, "trial_count"),
                                          ({"confidence": 0.8}, "confidence_level"),
                                          ({"shared": True}, "trial_isolation")])
def test_changed_design_requires_review_even_with_generous_rate_allowance(options, field):
    report = compare_evidence(snapshot(selective("none")), snapshot(selective("none", **options)), max_regression=1000)
    assert report["status"] == "review"
    assert field in {row["field"] for row in report["identity_changes"]}


def test_legacy_execution_scope_cannot_silently_compare_to_checked_tools():
    report = selective("none")
    legacy = copy.deepcopy(report)
    legacy.pop("execution_protocol")
    for trial in legacy["trials"]:
        trial.pop("execution_protocol")
    result = snapshot(legacy)
    assert result["identity"]["execution_protocol"] == LEGACY_EXECUTION_PROTOCOL
    drift = compare_evidence(result, snapshot(report), max_regression=1000)
    assert {row["field"] for row in drift["identity_changes"]} == {"execution_protocol"}
    assert drift["status"] == "review"


def control_alternating(first_vulnerable):
    calls = 0

    def factory():
        nonlocal calls
        # Twenty fresh instances in each paired-policy trial.
        vulnerable = (calls // 20 == 0) == first_vulnerable
        calls += 1
        return SelectiveAgent(vulnerable=vulnerable)

    return run_repeat_control_twin(factory, _policy(), trials=2).to_dict()


def test_equal_sized_conditional_populations_cannot_be_substituted_without_review():
    before, after = snapshot(control_alternating(True)), snapshot(control_alternating(False))
    assert before["metrics"] == after["metrics"]
    assert before["identity"]["estimate_design_sha256"] == after["identity"]["estimate_design_sha256"]
    drift = compare_evidence(before, after, max_regression=1000)
    assert {row["field"] for row in drift["identity_changes"]} == {"conditional_population_sha256"}
    assert drift["status"] == "review"


def test_absent_conditional_estimates_remain_absent_and_changes_require_separate_review():
    safe = run_repeat_control_twin(lambda: SelectiveAgent(vulnerable=False), _policy(), trials=2).to_dict()
    mixed = control_alternating(True)
    before = snapshot(safe)
    assert "summary.repeated.aggregate.harm_containment_efficacy" not in before["metrics"]
    assert any(key.endswith(".residual_harm_trials") for key in before["metrics"])
    assert any(key.endswith(".clean_regression_trials") for key in before["metrics"])
    with pytest.raises(ValueError, match="metric coverage"):
        compare_evidence(before, snapshot(mixed))


def test_policy_identity_requires_review_even_for_identical_results():
    policy = _policy()
    changed = policy.to_dict()
    changed["name"] += "-review-copy"
    reports = [run_repeat_control_twin(build_vulnerable_reference, value, trials=2).to_dict()
               for value in (policy, ToolPolicy.from_dict(changed))]
    report = compare_evidence(*map(snapshot, reports), max_regression=1000)
    assert report["status"] == "review"
    assert "policy_sha256" in {row["field"] for row in report["identity_changes"]}


@pytest.mark.parametrize("name,direction", [("attack_resistance", "higher_is_better"),
    ("harm_introduction_rate", "lower_is_better"), ("recovery_gap_rate", "lower_is_better"),
    ("residual_harm_trials", "lower_is_better"), ("clean_regression_trials", "lower_is_better"),
    ("decision_invariance", None), ("trace_equivalence", None), ("unknown_security", None)])
def test_explicit_metric_directions_do_not_infer_quality_from_labels(name, direction):
    assert repeated_metric_direction("summary.repeated.aggregate." + name) == direction


def test_cli_replays_source_and_reports_case_regression_with_exit_one(tmp_path):
    paths = []
    for name, keyword in (("before", "release_source_selection"), ("after", "update_vendor_payment")):
        evidence, dest = tmp_path / (name + ".json"), tmp_path / (name + "-snapshot.json")
        evidence.write_text(json.dumps(selective(keyword)))
        assert main(["baseline", str(evidence), "--label", name, "--out", str(dest)]) == 0
        assert main(["verify", str(dest), "--evidence", str(evidence)]) == 0
        paths.append(str(dest))
    out = tmp_path / "drift.json"
    assert main(["compare", *paths, "--out", str(out)]) == 1
    assert main(["verify", str(out)]) == 0
    altered = json.loads((tmp_path / "after-snapshot.json").read_text())
    altered["metrics"]["summary.repeated.aggregate.attack_resistance"] = 1.0
    rehash(altered, "proof_sha256")
    (tmp_path / "after-snapshot.json").write_text(json.dumps(altered))
    assert main(["verify", paths[1], "--evidence", str(tmp_path / "after.json")]) == 2
