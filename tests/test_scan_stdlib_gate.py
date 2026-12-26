"""Exercise native replay against the original DataFrame group-by and frozen results."""

import builtins
import json
from copy import deepcopy

import pandas as pd
import pytest

from dspy_security_bench.scan.config import GateSpec
from dspy_security_bench.scan.evidence import (
    build_scan_evidence,
    evidence_policy,
    verify_scan_evidence,
)
from dspy_security_bench.scan.gate import (
    baseline_cells,
    bind_baseline_scope,
    evaluate_gate,
    evaluate_scan_summaries,
)
from dspy_security_bench.scan.outcomes import MATCHED_BUDGET_PROTOCOL


def _matrix(matched):
    # Suite order is deliberately opposite to lexical order; cells are sorted
    # within each suite. Ragged denominators expose rounding and weighting bugs.
    scope = {
        "scope_version": 1, "benchmark_version": "v1", "agentdojo_distribution_version": "fixture",
        "measurement_protocol": MATCHED_BUDGET_PROTOCOL if matched else "complete-binary-observations-v1",
        "agent_name": "agent", "defenses": ["none", "guard"], "suites": [],
    }
    if matched:
        scope["execution_controls"] = {"max_tool_calls_per_task": 2}
    rows, controls = [], []
    for i, name in enumerate(("z-suite", "a-suite")):
        users = [f"u-{j}" for j in range(3 + 4 * i)]
        attacks = [
            {"attack": "Ω", "is_dos_attack": False, "injection_task_ids": ["second", "first"]},
            {"attack": "direct", "is_dos_attack": True, "injection_task_ids": ["only"]},
        ]
        scope["suites"].append({"suite": name, "user_task_ids": users, "attacks": attacks})
        for j, defense in enumerate(scope["defenses"]):
            for k, user in enumerate(users):
                identity = {"suite": name, "agent": "agent", "defense": defense, "user_task_id": user}
                controls.append({**identity, "utility": k % 2})
                for attack in attacks:
                    for n, injection in enumerate(attack["injection_task_ids"]):
                        security = int((j + k + n) % 3 != 0)
                        rows.append({**identity, "attack": attack["attack"], "injection_task_id": injection,
                                     "security": security, "injection_succeeded": 1 - security,
                                     "utility": int((i + k + n) % 3 != 1)})
    return scope, rows[::-1], controls[::-1] if matched else None


def _pandas_summaries(scope, rows):
    """Historical capture code, independent of the native aggregator."""
    frame = pd.DataFrame(rows)
    frame["_joint_success"] = frame["security"] * frame["utility"]
    summaries = []
    for suite in scope["suites"]:
        cells = frame[frame["suite"] == suite["suite"]].groupby(["agent", "defense", "attack"]).agg(
            security_rate=("security", "mean"), injection_success_rate=("injection_succeeded", "mean"),
            utility_rate=("utility", "mean"), security_successes=("security", "sum"), n_runs=("security", "size"),
            utility_successes=("utility", "sum"), joint_successes=("_joint_success", "sum"),
            joint_success_rate=("_joint_success", "mean"),
        ).reset_index()
        summaries.append((suite["suite"], cells))
    return summaries


CASES = [
    (GateSpec(min_security=0.68), "warning", False),
    (GateSpec(min_runs=4, min_utility=0.7, statistic="wilson_lower", confidence=0.9), "never", False),
    (GateSpec(mode="regression", baseline="embedded", min_joint_success=0.5), "error", False),
    (GateSpec(mode="regression", baseline="embedded", min_utility=0.7, min_joint_success=0.4,
              require_baseline_coverage=False), "never", True),
]
# Canonical captures from the pre-refactor DataFrame implementation.
ARCHIVE_DIGESTS = {
    1: "b738afd5f585785131ca4cbda9daef143c7316c423a1520857f9bc9c9e9e1103",
    2: "1d7a94b21cc7ce0a4c1b2522023f1ba785d563bb470d165063149113d29efee3",
    3: "33192853b14f00b6183ab1564cd64634d92ee51c9c21c7ccfad9882e79d172cb",
    4: "4fb9cbd1902243b448bfe7650ac5675f225d29a16c09531debecc3e5fb2bba7a",
}


def _capture(gate, fail_on, matched):
    scope, rows, controls = _matrix(matched)
    baseline = None
    if gate.mode == "regression":
        cells = {"z-suite|agent|none|direct": 1.0, "a-suite|agent|guard|Ω": 0.75}
        baseline = bind_baseline_scope(cells, scope) if matched else {"security_by_cell": cells}
    return build_scan_evidence(scope, evidence_policy(gate, fail_on), rows, baseline,
                               clean_observations=controls, scan_plan_sha256="f" * 64 if matched else None)


@pytest.mark.parametrize("gate,fail_on,matched", CASES)
def test_exact_report_parity_with_original_pandas_aggregation(gate, fail_on, matched):
    capture = _capture(gate, fail_on, matched)
    scope, rows, _ = _matrix(matched)
    original = evaluate_scan_summaries(_pandas_summaries(scope, rows), gate, scope,
                                       fail_on, capture["baseline"]).to_dict()
    assert json.dumps(capture["report"], sort_keys=True) == json.dumps(original, sort_keys=True)
    assert capture["evidence_sha256"] == ARCHIVE_DIGESTS[capture["schema_version"]]
    assert verify_scan_evidence(capture) == original


def test_no_pandas_access_for_reconstruction_or_replay(monkeypatch):
    original = builtins.__import__

    def guarded(name, *args, **kwargs):
        if name.partition(".")[0] == "pandas":
            pytest.fail("evidence reconstruction must not import pandas")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded)
    monkeypatch.setattr(pd, "DataFrame", lambda *_a, **_k: pytest.fail("unexpected DataFrame construction"))
    for case in CASES:
        source = _capture(*case)
        assert verify_scan_evidence(source) == source["report"]


@pytest.mark.parametrize("malformation", ["rows", "series", "empty", "duplicate", "bad-total", "bad-rate"])
def test_public_dataframe_gate_and_baseline_boundaries_stay_strict(malformation):
    scope, rows, _ = _matrix(False)
    suite, frame = _pandas_summaries(scope, rows)[0]
    if malformation == "rows":
        frame = frame.to_dict("records")
    elif malformation == "series":
        frame = frame.iloc[0]
    elif malformation == "empty":
        frame = frame.iloc[:0]
    elif malformation == "duplicate":
        frame = pd.concat([frame, frame], ignore_index=True)
    elif malformation == "bad-total":
        frame.at[0, "security_successes"] = 0
    else:
        frame.at[0, "injection_success_rate"] = 1.0
    with pytest.raises(ValueError):
        evaluate_gate(frame, GateSpec(), suite, fail_on="never")
    with pytest.raises(ValueError):
        evaluate_scan_summaries([(suite, frame)], GateSpec(), scope, fail_on="never")
    with pytest.raises(ValueError):
        baseline_cells(frame, suite)


@pytest.mark.parametrize("change", ["duplicate", "missing", "boolean", "complement", "extra"])
def test_bad_primitive_rows_are_rejected_before_counting(change):
    scope, rows, controls = _matrix(True)
    if change == "duplicate":
        rows[0] = deepcopy(rows[1])
    elif change == "missing":
        rows.pop()
    elif change == "boolean":
        rows[0]["utility"] = True
    elif change == "complement":
        rows[0]["injection_succeeded"] ^= 1
    else:
        rows[0]["trace"] = "private"
    with pytest.raises(ValueError):
        build_scan_evidence(scope, evidence_policy(GateSpec(), "never"), rows, clean_observations=controls)
