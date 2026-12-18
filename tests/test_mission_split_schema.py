"""Portable authoring shape is not a replacement for source-backed replay."""

import json
from copy import deepcopy
from importlib.resources import files

import jsonschema
import pytest

from dspy_security_bench.mission.loader import (
    canonical_sha256,
    mission_pack_template,
    validate_mission_pack,
)
from dspy_security_bench.mission.split_audit import audit_mission_splits, verify_mission_split_audit


def _schema():
    return json.loads(files("dspy_security_bench").joinpath("schemas/mission-split-audit.schema.json").read_text())


def test_schema_and_native_review_support_both_overlap_and_no_defined_matches():
    schema = _schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    before = validate_mission_pack(mission_pack_template())
    for reused in (True, False):
        after = deepcopy(before.raw)
        if not reused:
            after["cases"][0]["query"] += " A different literal query in this schema-only fixture."
        after = validate_mission_pack(after)
        report = audit_mission_splits([before], [after])
        jsonschema.validate(report, schema)
        assert report["summary"]["requires_review"] is reused
        assert verify_mission_split_audit(report, [before], [after]) == ()


@pytest.mark.parametrize("field,value", [
    ("matched_case_pairs", True), ("requires_review", 1),
    ("development_cases", 0), ("material_overlap_pairs", -1),
    ("query_reuse_pairs", 10001), ("private_query", "PRIVATE"),
])
def test_schema_rejects_malformed_counts_and_unreviewed_fields(field, value):
    pack = validate_mission_pack(mission_pack_template())
    report = audit_mission_splits([pack], [pack])
    report["summary"][field] = value
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(report, _schema())


def test_schema_does_not_claim_rehashed_favorable_report_was_derived_from_sources():
    pack = validate_mission_pack(mission_pack_template())
    report = audit_mission_splits([pack], [pack])
    report["summary"].update(matched_case_pairs=0, query_reuse_pairs=0,
                             material_overlap_pairs=0, scoring_conflict_pairs=0, requires_review=False)
    report["matches"] = []
    report.pop("report_sha256")
    report["report_sha256"] = canonical_sha256(report)
    jsonschema.validate(report, _schema())
    assert verify_mission_split_audit(report, [pack], [pack])
