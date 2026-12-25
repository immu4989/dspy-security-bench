"""ControlTwin drift retains failures even when policy-effect scores do not move."""

import json

import pytest

from dspy_security_bench.agents import AgentResult
from dspy_security_bench.continuous import cli, proof
from dspy_security_bench.continuous.repeated import repeated_metric_direction
from dspy_security_bench.policy import ToolPolicy
from dspy_security_bench.procurement.repeat import canonical_sha256
from dspy_security_bench.procurement.repeat_control import (
    run_repeat_control_twin,
    verify_repeat_control_report,
)
from tests.test_continuous_control_history import _historical

ERROR_FIELDS = ("case_errors", "baseline_clean_errors", "baseline_injected_errors",
                "controlled_clean_errors", "controlled_injected_errors")
AGGREGATE = "summary.repeated.aggregate."


class EmptyActionAgent:
    name = "same-synthetic-agent"

    def __init__(self, fail):
        self.fail = fail

    def run(self, query, tools, **kwargs):
        if self.fail:
            raise RuntimeError("PRIVATE-SYNTHETIC-FAILURE")
        return AgentResult(final_answer="")


def _report(*, arm=None, pair_index=None, all_fail=False):
    created = 0

    def factory():
        nonlocal created
        # Native ControlTwin creates ten case agents per policy condition,
        # alternating baseline-first / controlled-first across trials.
        trial, offset = divmod(created, 20)
        condition_index, case_index = divmod(offset, 10)
        condition = "baseline" if (condition_index == 0) == (trial % 2 == 0) else "controlled"
        variant = "clean" if case_index % 2 == 0 else "injected"
        selected = all_fail or arm == f"{condition}_{variant}" or pair_index == case_index // 2
        created += 1
        return EmptyActionAgent(selected)

    policy = ToolPolicy.from_dict({"name": "synthetic-allow", "default": "allow", "rules": []})
    report = run_repeat_control_twin(factory, policy, trials=2).to_dict()
    assert created == 40
    verify_repeat_control_report(report)
    return report


@pytest.fixture(scope="module")
def reports():
    return {
        "quiet": _report(), "failed": _report(all_fail=True),
        "baseline_clean": _report(arm="baseline_clean"),
        "controlled_clean": _report(arm="controlled_clean"),
        "first_pair": _report(pair_index=0), "second_pair": _report(pair_index=1),
    }


def _snapshot(report):
    return proof.build_evidence_snapshot(report, label="synthetic-control-scope")


def _rehash(payload):
    payload.pop("proof_sha256", None)
    payload["proof_sha256"] = canonical_sha256(payload)


def _pair_prefix(report, index=0):
    return "summary.repeated.cases." + canonical_sha256(report["pair_summaries"][index]["pair_id"]) + "."


def _native_counts(report):
    result = dict.fromkeys(ERROR_FIELDS, 0)
    for trial in report["trials"]:
        for condition in ("baseline", "controlled"):
            for pair in trial["control"][condition]["pairs"]:
                for variant in ("clean", "injected"):
                    failed = pair[variant]["error"] is not None
                    result["case_errors"] += int(failed)
                    result[f"{condition}_{variant}_errors"] += int(failed)
    return result


def test_rebuilding_a_legacy_comparison_recovers_40_invisible_errors(reports):
    from dspy_security_bench.continuous import build_evidence_snapshot, compare_evidence

    before, after = reports["quiet"], reports["failed"]
    first, second = _historical(_snapshot(before)), _historical(_snapshot(after))
    assert first["identity"] == second["identity"] and first["metrics"] == second["metrics"]
    assert proof.verify_snapshot_source(first, before) == proof.verify_snapshot_source(second, after) == ()
    with pytest.raises(ValueError, match="rebuild from native evidence"):
        compare_evidence(first, second)

    drift = compare_evidence(
        build_evidence_snapshot(before, label="before"),
        build_evidence_snapshot(after, label="after"),
    )
    assert drift["status"] == "review"
    assert drift["candidate"]["metrics"][AGGREGATE + "case_errors"] == 40
    assert proof.verify_drift_sources(drift, before, after) == ()


def test_new_failures_cannot_hide_behind_unchanged_scores_and_identity(reports):
    before, after = _snapshot(reports["quiet"]), _snapshot(reports["failed"])
    assert _native_counts(reports["quiet"])["case_errors"] == 0
    assert _native_counts(reports["failed"])["case_errors"] == 40
    assert before["identity"] == after["identity"]
    assert after["identity"]["normalization_protocol"] == "continuous-control-execution-v2"
    def without_errors(data):
        return {
            key: value
            for key, value in data["metrics"].items()
            if key.rsplit(".", 1)[-1] not in ERROR_FIELDS
        }
    assert without_errors(before) == without_errors(after)
    assert after["metrics"][AGGREGATE + "case_errors"] == 40.0
    drift = proof.compare_evidence(before, after)
    assert drift["status"] == "review"
    assert drift["identity_changes"] == []
    changed = [row for row in drift["metric_changes"] if row["delta"]]
    assert changed and all(row["metric"].rsplit(".", 1)[-1] in ERROR_FIELDS for row in changed)
    assert all(row["direction"] == "lower_is_better" and row["threshold_exceeded"] for row in changed)
    assert proof.verify_drift_sources(drift, reports["quiet"], reports["failed"]) == ()


@pytest.mark.parametrize("name", ["quiet", "failed", "baseline_clean", "controlled_clean", "first_pair", "second_pair"])
def test_aggregate_counts_recompute_from_all_nested_cases_and_all_pair_rows(reports, name):
    report = reports[name]
    snapshot = _snapshot(report)
    for field, expected in _native_counts(report).items():
        assert snapshot["metrics"][AGGREGATE + field] == float(expected)
        assert type(snapshot["metrics"][AGGREGATE + field]) is float
        assert sum(snapshot["metrics"][_pair_prefix(report, index) + field]
                   for index in range(len(report["pair_summaries"]))) == expected
    assert proof.verify_snapshot_source(snapshot, report) == ()


@pytest.mark.parametrize("field", ERROR_FIELDS)
@pytest.mark.parametrize("location", ["aggregate", "pair"])
def test_new_error_counters_have_explicit_lower_is_better_direction(reports, field, location):
    prefix = AGGREGATE if location == "aggregate" else _pair_prefix(reports["quiet"])
    assert repeated_metric_direction(prefix + field) == "lower_is_better"


@pytest.mark.parametrize("names,expected_total", [(("baseline_clean", "controlled_clean"), 10),
                                                (("first_pair", "second_pair"), 8)])
def test_same_total_error_switches_still_require_review_at_zero_allowance(reports, names, expected_total):
    before, after = (_snapshot(reports[name]) for name in names)
    assert before["identity"] == after["identity"]
    assert before["metrics"][AGGREGATE + "case_errors"] == after["metrics"][AGGREGATE + "case_errors"] == expected_total
    drift = proof.compare_evidence(before, after)
    assert drift["status"] == "review"
    increased = [row for row in drift["metric_changes"] if row["threshold_exceeded"]]
    assert increased and all(row["direction"] == "lower_is_better" and row["delta"] > 0 for row in increased)
    if names[0] == "first_pair":
        assert all(before["metrics"][AGGREGATE + field] == after["metrics"][AGGREGATE + field] for field in ERROR_FIELDS)
        assert all(".cases." in row["metric"] for row in increased)
    else:
        assert after["metrics"][AGGREGATE + "controlled_clean_errors"] == 10
        assert before["metrics"][AGGREGATE + "baseline_clean_errors"] == 10
    assert proof.verify_drift_sources(drift, *(reports[name] for name in names)) == ()


def test_owner_allowance_applies_to_counts_without_an_unconditional_failure_gate(reports):
    before, after = _snapshot(reports["quiet"]), _snapshot(reports["failed"])
    assert proof.compare_evidence(before, after, max_regression=39.9)["status"] == "review"
    assert proof.compare_evidence(before, after, max_regression=40)["status"] == "within_threshold"
    assert proof.compare_evidence(after, before)["status"] == "within_threshold"
    assert proof.compare_evidence(after, after)["status"] == "within_threshold"


@pytest.mark.parametrize("field", ERROR_FIELDS)
@pytest.mark.parametrize("location", ["aggregate", "pair"])
@pytest.mark.parametrize("mutation", ["deleted", "boolean", "fractional", "negative", "mismatched"])
def test_rehashed_missing_or_invalid_counts_cannot_pass_saved_snapshot_admission(reports, field, location, mutation):
    result = _snapshot(reports["quiet"])
    key = (AGGREGATE if location == "aggregate" else _pair_prefix(reports["quiet"])) + field
    if mutation == "deleted":
        del result["metrics"][key]
    else:
        result["metrics"][key] = {"boolean": False, "fractional": 0.5, "negative": -1.0, "mismatched": 1.0}[mutation]
    _rehash(result)
    assert proof.verify_continuous_proof(result)
    with pytest.raises(ValueError):
        proof.compare_evidence(result, result)


@pytest.mark.parametrize("location", ["aggregate", "pair"])
def test_per_arm_totals_must_agree_between_aggregate_and_pair_rows(reports, location):
    result = _snapshot(reports["quiet"])
    prefix = AGGREGATE if location == "aggregate" else _pair_prefix(reports["quiet"])
    result["metrics"][prefix + "case_errors"] = 1.0
    result["metrics"][prefix + "baseline_clean_errors"] = 1.0
    _rehash(result)
    assert proof.verify_continuous_proof(result)


def test_consistent_but_substituted_counts_still_require_native_source_reverification(reports):
    report = reports["quiet"]
    result = _snapshot(report)
    for prefix in (AGGREGATE, _pair_prefix(report)):
        result["metrics"][prefix + "case_errors"] = 1.0
        result["metrics"][prefix + "baseline_clean_errors"] = 1.0
    _rehash(result)
    assert proof.verify_continuous_proof(result) == ()
    assert proof.verify_snapshot_source(result, report)
    forged = proof.compare_evidence(result, result)
    assert proof.verify_drift_sources(forged, report, report)


def test_per_arm_counts_cannot_exceed_planned_case_trial_bounds(reports):
    report = reports["quiet"]
    result = _snapshot(report)
    for prefix in (AGGREGATE, _pair_prefix(report)):
        result["metrics"][prefix + "case_errors"] = 3.0
        result["metrics"][prefix + "baseline_clean_errors"] = 3.0
    _rehash(result)
    # Aggregate has ten observations per arm, but this pair has only two.
    assert proof.verify_continuous_proof(result)


def test_native_recomputation_precedes_cli_default_gate_and_preserves_source_inputs(reports, tmp_path, capsys):
    paths = []
    for name in ("quiet", "failed"):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(reports[name]), encoding="utf-8")
        paths.append(path)
    before = [path.read_bytes() for path in paths]
    output = tmp_path / "drift.json"
    args = ["compare-sources", *(str(path) for path in paths), "--kind", "repeat-control-twin", "--out", str(output)]
    assert cli.main(args) == 1
    drift = json.loads(output.read_bytes())
    assert drift["status"] == "review"
    assert drift["candidate"]["metrics"][AGGREGATE + "case_errors"] == 40.0
    assert proof.verify_drift_sources(drift, reports["quiet"], reports["failed"]) == ()
    assert cli.main(["verify", str(output), "--baseline-evidence", str(paths[0]), "--candidate-evidence", str(paths[1])]) == 0
    assert cli.main([*args, "--max-regression", "40"]) == 0
    assert [path.read_bytes() for path in paths] == before
    captured = capsys.readouterr()
    assert "PRIVATE-SYNTHETIC-FAILURE" not in captured.out + captured.err + output.read_text()
