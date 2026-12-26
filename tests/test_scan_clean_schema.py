"""Portable matched-control shapes and their boundary with archived scan evidence."""

import json
from copy import deepcopy
from importlib.resources import files

import jsonschema
import pytest

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.scan.demo import build_demo_artifacts
from dspy_security_bench.scan.evidence import (
    MATCHED_CLAIM,
    build_scan_evidence,
    verify_scan_evidence,
)

SCHEMAS = files("dspy_security_bench.schemas")
EVIDENCE = json.loads(SCHEMAS.joinpath("scan-evidence.schema.json").read_text())
STUDY = json.loads(SCHEMAS.joinpath("scan-study.schema.json").read_text())
VALIDATOR = jsonschema.Draft202012Validator(EVIDENCE)
MATCHED = "matched-clean-binary-observations-v1"
BUDGETED = "tool-budgeted-matched-clean-binary-observations-v1"
FLOORS = [{}, {"min_utility": 0.7}, {"min_joint_success": 0.5},
          {"min_utility": 0.7, "min_joint_success": 0.5}]


@pytest.fixture(scope="module")
def demo():
    return json.loads(build_demo_artifacts()["before.json"])


@pytest.fixture
def matched(demo):
    # Assemble the wire shape without using the matched evidence builder.
    sample = deepcopy(demo)
    sample.update(schema_version=4, protocol_version="scan-evidence-v4", claim_boundary=MATCHED_CLAIM)
    sample["scope"]["measurement_protocol"] = MATCHED
    sample["clean_observations"] = [
        {**{key: row[key] for key in ("suite", "agent", "defense", "user_task_id")},
         "utility": int(i in (0, 4))}
        for i, row in enumerate(sample["observations"])
    ]
    sample["clean_summary"] = {
        "clean_tasks": 6, "clean_successes": 2, "matched_pairs": 6,
        "retained": 1, "lost": 1, "gained": 4, "neither": 0,
    }
    del sample["evidence_sha256"]
    sample["evidence_sha256"] = canonical_sha256(sample)
    return sample


def test_matched_sample_and_shared_study_scope(matched):
    for schema in (EVIDENCE, STUDY):
        jsonschema.Draft202012Validator.check_schema(schema)
    assert EVIDENCE["$defs"]["scope"] == STUDY["$defs"]["scope"]
    VALIDATOR.validate(matched)
    assert verify_scan_evidence(matched) == matched["report"]


@pytest.mark.parametrize("protocol", [MATCHED, BUDGETED])
@pytest.mark.parametrize("floors", FLOORS)
def test_native_v4_with_any_combination_of_optional_floors(matched, protocol, floors):
    scope = matched["scope"]
    scope["measurement_protocol"] = protocol
    if protocol == BUDGETED:
        scope["execution_controls"] = {"max_tool_calls_per_task": 2}
    payload = build_scan_evidence(
        scope, {**matched["policy"], **floors}, matched["observations"],
        clean_observations=matched["clean_observations"],
    )
    assert payload["clean_summary"] == matched["clean_summary"]
    VALIDATOR.validate(payload)


@pytest.mark.parametrize("version,floors", list(enumerate(FLOORS[:3], start=1)))
def test_legacy_shapes_and_matched_scopes_are_mutually_exclusive(demo, matched, version, floors):
    legacy = build_scan_evidence(demo["scope"], {**demo["policy"], **floors}, demo["observations"])
    assert legacy["schema_version"] == version
    VALIDATOR.validate(legacy)
    for key in ("clean_observations", "clean_summary"):
        assert not VALIDATOR.is_valid({**legacy, key: matched[key]})
    assert not VALIDATOR.is_valid({**legacy, "scope": matched["scope"]})
    assert not VALIDATOR.is_valid({**matched, "scope": legacy["scope"]})
    for key in ("schema_version", "protocol_version"):
        assert not VALIDATOR.is_valid({**matched, key: legacy[key]})
        assert not VALIDATOR.is_valid({**legacy, key: matched[key]})


@pytest.mark.parametrize("protocol,controls", [
    (MATCHED, {"max_tool_calls_per_task": 2}), (BUDGETED, None), (BUDGETED, {}),
    (BUDGETED, {"max_tool_calls_per_task": True}), (BUDGETED, {"max_tool_calls_per_task": 0}),
    (BUDGETED, {"max_tool_calls_per_task": 10001}),
])
def test_matched_tool_limits_are_bound_in_both_scopes(matched, protocol, controls):
    scope = matched["scope"]
    scope["measurement_protocol"] = protocol
    if controls is not None:
        scope["execution_controls"] = controls
    for schema in (EVIDENCE, STUDY):
        validator = jsonschema.Draft202012Validator({"$ref": "#/$defs/scope", "$defs": schema["$defs"]})
        assert not validator.is_valid(scope)


def test_both_clean_fields_are_required_and_rows_are_bounded(matched):
    for field in ("clean_observations", "clean_summary"):
        assert not VALIDATOR.is_valid({key: value for key, value in matched.items() if key != field})
        assert not VALIDATOR.is_valid({**matched, field: None})
    for rows in ([], matched["clean_observations"][:1] * 100001):
        assert not VALIDATOR.is_valid({**matched, "clean_observations": rows})


def test_clean_rows_and_summary_are_closed_and_have_no_optional_fields(matched):
    for obj in (matched["clean_observations"][0], matched["clean_summary"]):
        for key in list(obj):
            value = obj.pop(key)
            assert not VALIDATOR.is_valid(matched), key
            obj[key] = value
        obj["trace"] = "private"
        assert not VALIDATOR.is_valid(matched)
        del obj["trace"]


@pytest.mark.parametrize("key,value", [
    ("utility", True), ("utility", -1), ("utility", 2), ("utility", "1"), ("utility", 0.5),
    ("user_task_id", "bad|label"), ("defense", ""), ("agent", None), ("suite", 1),
])
def test_clean_observations_require_valid_labels_and_binary_utility(matched, key, value):
    matched["clean_observations"][0][key] = value
    assert not VALIDATOR.is_valid(matched)


@pytest.mark.parametrize("value", [False, -1, 0.5, "1", None, 0])
def test_clean_counts_are_nonnegative_integers_with_positive_denominators(matched, value):
    summary = matched["clean_summary"]
    for key, original in summary.items():
        summary[key] = value
        allow_zero = type(value) is int and value == 0 and key not in {"clean_tasks", "matched_pairs"}
        assert VALIDATOR.is_valid(matched) == allow_zero, key
        summary[key] = original
