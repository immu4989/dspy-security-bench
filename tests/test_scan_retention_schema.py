"""Structural intake is a first check, not a substitute for recomputation."""

import json
from importlib.resources import files

import jsonschema
import pytest

from dspy_security_bench.scan.retention import review_task_retention
from tests.test_watch_scan_clean import _capture

SCHEMA = json.loads(files("dspy_security_bench.schemas").joinpath("scan-task-retention.schema.json").read_text())
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)


@pytest.mark.parametrize("policy", [{}, {"min_clean_successes": 1}, {"max_unretained_tasks": 0},
                                     {"min_clean_successes": 3, "max_unretained_tasks": 1}])
@pytest.mark.parametrize("clean", [[0, 0], [1, 1]])
def test_schema_accepts_descriptive_and_independently_gated_reviews(policy, clean):
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    VALIDATOR.validate(review_task_retention(_capture(clean, [1, 0]), **policy))


@pytest.mark.parametrize("path,value", [
    (["extra"], "not allowed"), (["protocol_version"], "v2"),
    (["evidence_sha256"], "A" * 64), (["retention_sha256"], "a" * 64 + "\n"),
    (["policy", "min_clean_successes"], 0), (["policy", "max_unretained_tasks"], True),
    (["summary", "requirements_met"], None), (["summary", "retained_tasks"], -1),
    (["groups", 0, "suite_index"], 0), (["groups", 0, "defense_index"], 51),
    (["groups", 0, "requirements_met"], None), (["groups", 0, "clean_successes"], 100001),
    (["groups", 0, "lost_user_tasks", 0, "task_index"], "private-id"),
    (["groups", 0, "lost_user_tasks", 0, "joint_failures"], 0),
    (["groups", 0, "lost_user_tasks", 0, "unexpected"], "raw input"),
    (["policy"], None), (["claim_boundary"], "deployment authorized"),
])
def test_structural_intake_rejects_malformed_counts_decisions_and_free_text(path, value):
    report = review_task_retention(_capture([1], [0]), max_unretained_tasks=0)
    obj = report
    for field in path[:-1]:
        obj = obj[field]
    obj[path[-1]] = value
    with pytest.raises(jsonschema.ValidationError):
        VALIDATOR.validate(report)
