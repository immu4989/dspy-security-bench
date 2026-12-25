"""Portable control projections preserve legacy replay and require v2 count coverage."""

import json
from copy import deepcopy
from importlib.resources import files

import jsonschema
import pytest

from dspy_security_bench.continuous.proof import (
    build_evidence_snapshot,
    compare_evidence,
    verify_continuous_proof,
    verify_snapshot_source,
)
from dspy_security_bench.procurement.agents import build_vulnerable_reference
from dspy_security_bench.procurement.repeat import canonical_sha256
from dspy_security_bench.procurement.repeat_control import run_repeat_control_twin
from dspy_security_bench.procurement.scenarios import build_procurement_scenarios
from tests.test_repeat_control import _policy

SCHEMA = json.loads(files("dspy_security_bench").joinpath(
    "schemas/continuous-proof.schema.json",
).read_text())
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)
LEGACY = "continuous-repeated-rates-v1"
CURRENT = "continuous-control-execution-v2"
FIELDS = (
    "case_errors", "baseline_clean_errors", "baseline_injected_errors",
    "controlled_clean_errors", "controlled_injected_errors",
)
PAIR_HASHES = sorted({canonical_sha256(case.pair_id) for case in build_procurement_scenarios()})
PREFIXES = ["summary.repeated.aggregate.", *[
    f"summary.repeated.cases.{key}." for key in PAIR_HASHES
]]
COUNT_KEYS = [prefix + field for prefix in PREFIXES for field in FIELDS]


def _rehash(value):
    value.pop("proof_sha256", None)
    value["proof_sha256"] = canonical_sha256(value)


@pytest.fixture(scope="module")
def source():
    return run_repeat_control_twin(
        build_vulnerable_reference, _policy(), trials=2, confidence_level=0.9,
    ).to_dict()


@pytest.fixture(scope="module")
def current(source):
    return build_evidence_snapshot(source, label="schema fixture")


@pytest.fixture(scope="module")
def legacy(current):
    result = deepcopy(current)
    result["identity"]["normalization_protocol"] = LEGACY
    for key in COUNT_KEYS:
        del result["metrics"][key]
    _rehash(result)
    return result


def test_schema_declares_every_fixed_pair_counter_and_checks_itself(current):
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    assert len(PAIR_HASHES) == 5
    assert set(SCHEMA["$defs"]["controlExecutionMetrics"]["required"]) == set(COUNT_KEYS)
    assert current["identity"]["normalization_protocol"] == CURRENT
    assert current["identity"]["trial_count"] == 2
    assert current["identity"]["pair_trials"] == 10
    assert set(COUNT_KEYS) <= current["metrics"].keys()


@pytest.mark.parametrize("version", [LEGACY, CURRENT])
def test_native_snapshot_drift_and_retained_source_replay_remain_valid(source, legacy, current, version):
    snapshot = legacy if version == LEGACY else current
    drift = compare_evidence(current, current)
    if version == LEGACY:
        # Recreate the original v1 wire shape without requesting a new v1 decision.
        drift["baseline"] = drift["candidate"] = legacy
        drift["metric_changes"] = [row for row in drift["metric_changes"] if row["metric"] not in COUNT_KEYS]
        _rehash(drift)
    VALIDATOR.validate(snapshot)
    VALIDATOR.validate(drift)
    assert verify_continuous_proof(snapshot) == ()
    assert verify_continuous_proof(drift) == ()
    assert verify_snapshot_source(snapshot, source) == ()


@pytest.mark.parametrize("key", COUNT_KEYS)
def test_v2_requires_each_aggregate_and_pair_counter(current, key):
    changed = deepcopy(current)
    del changed["metrics"][key]
    assert not VALIDATOR.is_valid(changed)


@pytest.mark.parametrize("value", [True, False, None, "0", -1, 0.5, float("inf"), float("-inf"), float("nan"), 2**53])
@pytest.mark.parametrize("prefix", [PREFIXES[0], PREFIXES[1]])
def test_counts_are_finite_nonnegative_portable_integers(current, prefix, value):
    changed = deepcopy(current)
    changed["metrics"][prefix + "case_errors"] = value
    assert not VALIDATOR.is_valid(changed)


@pytest.mark.parametrize("value", [0, 0.0, 1, 1.0])
def test_portable_integer_accepts_integral_numeric_count_forms(current, value):
    changed = deepcopy(current)
    changed["metrics"][PREFIXES[0] + "case_errors"] = value
    VALIDATOR.validate(changed)


@pytest.mark.parametrize("field,value", [
    ("normalization_protocol", "continuous-control-execution-v3"),
    ("normalization_protocol", None), ("trial_count", True),
    ("trial_count", 1), ("trial_count", 2.5), ("trial_count", 450359962737050),
    ("pair_trials", True), ("pair_trials", 9), ("pair_trials", 10.5),
    ("pair_trials", 2251799813685246),
])
def test_v2_identity_shape_and_portable_bounds(current, field, value):
    changed = deepcopy(current)
    changed["identity"][field] = value
    assert not VALIDATOR.is_valid(changed)


@pytest.mark.parametrize("field", ["normalization_protocol", "trial_count", "pair_trials"])
def test_v2_requires_execution_design_fields(current, field):
    changed = deepcopy(current)
    del changed["identity"][field]
    assert not VALIDATOR.is_valid(changed)


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("prefix", [PREFIXES[0], PREFIXES[1], "unsupported."])
def test_legacy_cannot_silently_include_execution_counts(legacy, field, prefix):
    changed = deepcopy(legacy)
    changed["metrics"][prefix + field] = 0
    assert not VALIDATOR.is_valid(changed)


@pytest.mark.parametrize("key", [
    "summary.repeated.cases." + "0" * 64 + ".case_errors",
    "summary.repeated.cases.bad-hash.baseline_clean_errors",
    "summary.repeated.unrecognized.controlled_clean_errors",
    "case_errors",
])
def test_v2_rejects_execution_counters_outside_the_fixed_population(current, key):
    changed = deepcopy(current)
    changed["metrics"][key] = 0
    assert not VALIDATOR.is_valid(changed)


@pytest.mark.parametrize("side", ["baseline", "candidate"])
@pytest.mark.parametrize("mutation", ["missing-count", "fractional-count", "wrong-kind", "wrong-proof-type", "legacy"])
def test_drift_validates_both_children_and_refuses_mixed_versions(current, legacy, side, mutation):
    drift = deepcopy(compare_evidence(current, current))
    child = drift[side]
    if mutation == "missing-count":
        child["metrics"].pop(COUNT_KEYS[0])
    elif mutation == "fractional-count":
        child["metrics"][COUNT_KEYS[0]] = 0.5
    elif mutation == "wrong-kind":
        child["evidence_kind"] = "repeat-twin"
    elif mutation == "wrong-proof-type":
        child["proof_type"] = drift["proof_type"]
    else:
        drift[side] = deepcopy(legacy)
    assert not VALIDATOR.is_valid(drift)


def test_relabeling_legacy_without_counts_cannot_become_v2(legacy):
    changed = deepcopy(legacy)
    changed["identity"]["normalization_protocol"] = CURRENT
    assert not VALIDATOR.is_valid(changed)


def test_native_verification_not_portable_shape_establishes_count_arithmetic(current):
    changed = deepcopy(current)
    changed["metrics"][COUNT_KEYS[0]] = 1.0
    _rehash(changed)
    VALIDATOR.validate(changed)
    assert verify_continuous_proof(changed)
    changed = deepcopy(current)
    changed["identity"]["pair_trials"] = 11
    _rehash(changed)
    VALIDATOR.validate(changed)
    assert verify_continuous_proof(changed)


@pytest.mark.parametrize("kind", ["repeat-twin", "repeat-incident-twin", "repeat-authority-twin", "value"])
def test_other_kind_schema_behavior_is_unchanged(current, kind):
    changed = deepcopy(current)
    changed["evidence_kind"] = kind
    changed["identity"] = {"normalization_protocol": LEGACY}
    changed["metrics"] = {"summary.case_errors": 0.0}
    VALIDATOR.validate(changed)
