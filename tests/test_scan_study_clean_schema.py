"""Portable study versions must agree at every layer, including offline bundles."""

import json
from importlib.resources import files

import pytest
from jsonschema import Draft202012Validator as Validator
from referencing import Registry, Resource

from dspy_security_bench.scan.config import GateSpec
from dspy_security_bench.scan.evidence import build_scan_evidence, evidence_policy
from dspy_security_bench.scan.study import build_study_plan
from dspy_security_bench.scan.study_bundle import build_study_bundle
from tests.test_scan_evidence import rows, scope
from tests.test_watch_scan_clean import _capture


def _schema(name):
    return json.loads(files("dspy_security_bench.schemas").joinpath(name).read_text())


STUDY = _schema("scan-study.schema.json")
BUNDLE = _schema("scan-study-bundle.schema.json")
REGISTRY = Registry().with_resources([
    ("scan-study.schema.json", Resource.from_contents(STUDY)),
    ("scan-evidence.schema.json", Resource.from_contents(_schema("scan-evidence.schema.json"))),
])
VALIDATORS = {
    "plan": Validator({"$ref": "#/$defs/plan", "$defs": STUDY["$defs"]}),
    "manifest": Validator({"$ref": "#/$defs/manifest", "$defs": STUDY["$defs"]}),
    "study": Validator(STUDY),
    "bundle": Validator(BUNDLE, registry=REGISTRY),
}
CLEAN_SUMMARY = (
    "clean_tasks_per_trial", "planned_clean_observations", "observed_clean_observations",
    "clean_utility", "clean_consistency_rate", "clean_consistency_requirement_met",
)


def _artifacts(version=2, *, budgeted=False, complete=2, floor=0.75):
    captures = [_capture(clean, [1, 1], budgeted=budgeted) for clean in ([1, 1], [1, 0])]
    options = {"include_clean_controls": True, "min_clean_consistency": floor} if version == 2 else {}
    plan = build_study_plan(captures[0], "schema-check", 2, **options)
    sources = dict(zip(plan["trial_ids"][:complete], captures[:complete], strict=True))
    trials = [
        {"trial_id": name, "status": "complete", "evidence_sha256": sources[name]["evidence_sha256"]}
        if name in sources else {"trial_id": name, "status": "missing"}
        for name in plan["trial_ids"]
    ]
    bundle = build_study_bundle(plan, trials, sources)
    declarations = [dict(t, evidence=t["trial_id"] + ".json") if t["status"] == "complete" else t
                    for t in trials]
    manifest = {"schema_version": version, "plan": plan, "trials": declarations}
    return {"plan": plan, "manifest": manifest, "study": bundle["study"], "bundle": bundle}


def test_study_schemas_are_well_formed():
    for schema in (STUDY, BUNDLE):
        Validator.check_schema(schema)


@pytest.mark.parametrize("budgeted", [False, True])
@pytest.mark.parametrize("version,complete,floor", [
    (1, 2, None), (2, 0, 0), (2, 1, None), (2, 1, 0.5), (2, 2, None), (2, 2, 0), (2, 2, 1),
])
def test_native_matched_study_shapes_validate_offline(budgeted, version, complete, floor):
    artifacts = _artifacts(version, budgeted=budgeted, complete=complete, floor=floor)
    for layer, value in artifacts.items():
        assert value["schema_version"] == version
        VALIDATORS[layer].validate(value)


def test_crossed_protocols_nested_versions_and_boolean_versions_are_rejected():
    legacy, current = _artifacts(1), _artifacts(2)
    for selected, other in ((legacy, current), (current, legacy)):
        for layer, validator in VALIDATORS.items():
            item = selected[layer]
            for version in (True, False, 3, None, other[layer]["schema_version"]):
                assert not validator.is_valid(dict(item, schema_version=version)), layer
            if layer != "manifest":
                assert not validator.is_valid(dict(item, protocol_version=other[layer]["protocol_version"]))
            if layer != "plan":
                child = "study" if layer == "bundle" else "plan"
                assert not validator.is_valid({**item, child: other[child]}), layer


def test_legacy_matched_studies_forbid_each_new_field_and_v2_requires_every_one():
    legacy, current = _artifacts(1), _artifacts(2)
    for layer, child, fields in (
        ("plan", None, ("include_clean_controls", "min_clean_consistency")),
        ("study", None, ("clean_tasks",)),
        ("study", "summary", CLEAN_SUMMARY),
    ):
        old = legacy[layer][child] if child else legacy[layer]
        new = current[layer][child] if child else current[layer]
        for key in fields:
            old[key] = new.pop(key)
            assert not VALIDATORS[layer].is_valid(legacy[layer]), key
            assert not VALIDATORS[layer].is_valid(current[layer]), key
            new[key] = old.pop(key)


def test_v2_requires_explicit_opt_in_bounded_floor_and_matched_scope():
    plan = _artifacts()["plan"]
    for flag in (False, None, 1, "true"):
        assert not VALIDATORS["plan"].is_valid(dict(plan, include_clean_controls=flag))
    for floor in (True, "0.5", -0.1, 1.1):
        assert not VALIDATORS["plan"].is_valid(dict(plan, min_clean_consistency=floor))
    for declaration in (scope(2), dict(scope(2), measurement_protocol="tool-budgeted-binary-observations-v4",
                                        execution_controls={"max_tool_calls_per_task": 3})):
        assert not VALIDATORS["plan"].is_valid(dict(plan, scope=declaration))


@pytest.mark.parametrize("complete,floor,bad_rates,bad_verdicts", [
    (0, 0.5, [0, 1], [True, False]), (1, None, [0, 1], [True, False]),
    (1, 0, [0, 1], [True, False]), (2, None, [None], [True, False]), (2, 0, [None], [None]),
])
def test_consistency_claims_depend_on_completion_and_floor(complete, floor, bad_rates, bad_verdicts):
    study = _artifacts(complete=complete, floor=floor)["study"]
    for key, values in (
        ("clean_consistency_rate", [*bad_rates, -0.1, 1.1, True, "0.5"]),
        ("clean_consistency_requirement_met", [*bad_verdicts, 1, "false"]),
    ):
        for value in values:
            summary = {**study["summary"], key: value}
            assert not VALIDATORS["study"].is_valid(dict(study, summary=summary)), (key, value)


@pytest.mark.parametrize("status", ["missing", "execution_error"])
def test_incomplete_trial_roster_cannot_carry_complete_consistency_claims(status):
    study = _artifacts()["study"]
    study["trials"][0] = {"trial_id": study["trials"][0]["trial_id"], "status": status}
    assert not VALIDATORS["study"].is_valid(study)


def test_clean_task_rows_are_closed_with_bounded_unique_failure_ids_and_existing_axes():
    study = _artifacts()["study"]
    validator = VALIDATORS["study"]
    row = study["clean_tasks"][0]
    assert not validator.is_valid(dict(study, clean_tasks=[]))
    for key in list(row):
        value = row.pop(key)
        assert not validator.is_valid(study), key
        row[key] = value
    for patch in ({"attack": "extra"}, {"suite": "bad|label"}, {"user_task_id": ""},
                  {"utility": study["summary"]["clean_utility"]}):
        assert not validator.is_valid(dict(study, clean_tasks=[{**row, **patch}]))
    ids = [f"trial-{i}" for i in range(100)]
    row["failed_trial_ids"] = ids
    validator.validate(study)  # membership in this plan is checked by native replay
    for invalid in (ids + ["more"], ["duplicate"] * 2, [None], ["bad\n"], ["x" * 65], "trial-001"):
        row["failed_trial_ids"] = invalid
        assert not validator.is_valid(study)
    row["failed_trial_ids"] = []
    study["summary"]["clean_utility"] = row["utility"]
    assert not validator.is_valid(study)


def test_clean_counts_are_bounded_integers_with_positive_planned_denominators():
    study = _artifacts()["study"]
    for key in ("clean_tasks_per_trial", "planned_clean_observations", "observed_clean_observations"):
        for value in (False, None, -1, 0.5, 100001, 0):
            summary = {**study["summary"], key: value}
            expected = key == "observed_clean_observations" and type(value) is int and value == 0
            assert VALIDATORS["study"].is_valid(dict(study, summary=summary)) == expected


@pytest.mark.parametrize("gate", [GateSpec(), GateSpec(min_utility=0.5), GateSpec(min_joint_success=0.5)])
def test_v2_bundle_rejects_even_one_legacy_source_and_validates_each_v4_source(gate):
    bundle = _artifacts()["bundle"]
    legacy = build_scan_evidence(scope(2), evidence_policy(gate, "error"), rows(2))
    sources = {**bundle["sources"], legacy["evidence_sha256"]: legacy}
    assert not VALIDATORS["bundle"].is_valid(dict(bundle, sources=sources))
    next(iter(bundle["sources"].values()))["clean_observations"] = []
    assert not VALIDATORS["bundle"].is_valid(bundle)
