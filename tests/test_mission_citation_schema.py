"""Portable citation review shape is not a substitute for source recomputation."""

import copy
import json
from importlib.resources import files

import jsonschema
import pytest

from dspy_security_bench.mission.benchmark import run_mission_pack
from dspy_security_bench.mission.citation_review import (
    build_citation_review,
    verify_citation_review,
)
from dspy_security_bench.mission.citations import COUNT_FIELDS
from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.mission.repeat import (
    create_source_submission_bundle,
    run_repeat_mission_pack,
)
from tests.test_mission_document_observation import DocumentReader, document_pack

SCHEMA = json.loads(files("dspy_security_bench").joinpath("schemas/mission-citation-review.schema.json").read_text())
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)


@pytest.fixture(scope="module")
def examples():
    result = []
    for profile in ("structured", "document-only"):
        pack = document_pack()
        single = run_mission_pack(DocumentReader(), pack, agent_factory=DocumentReader,
                                  observation_profile=profile).to_dict()
        repeated = run_repeat_mission_pack(DocumentReader, pack, trials=2, observation_profile=profile).to_dict()
        bundle = create_source_submission_bundle(repeated, submitter="synthetic schema fixture",
                                                  agent_source_url="https://example.test/agent")
        result.extend((kind, profile, source, build_citation_review(source))
                      for kind, source in (("single", single), ("repeated", repeated), ("bundle", bundle)))
    return result


def _rehash(review):
    review.pop("report_sha256", None)
    review["report_sha256"] = canonical_sha256(review)


def test_schema_is_valid_and_count_fields_match_native_contract():
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    assert set(SCHEMA["$defs"]["counts"]["required"]) == set(COUNT_FIELDS)
    assert set(SCHEMA["$defs"]["counts"]["properties"]) == set(COUNT_FIELDS)
    assert "expected_answers_without_required_claims" in COUNT_FIELDS
    assert "Native source recomputation is necessary" in SCHEMA["description"]


def test_generated_single_repeated_and_bundle_reviews_validate_for_both_profiles(examples):
    for kind, profile, source, review in examples:
        VALIDATOR.validate(review)
        assert review["source_kind"] == kind
        assert review["source_sha256"] == canonical_sha256(source)
        assert verify_citation_review(review, source, expected_source_sha256=canonical_sha256(source),
                                      expected_observation_profile=profile) == ()
        assert "PRIVATE-" not in json.dumps(review)
        assert "private-grader-support" not in json.dumps(review)


@pytest.mark.parametrize("field", SCHEMA["required"])
def test_all_top_level_fields_are_required(examples, field):
    review = copy.deepcopy(examples[0][3])
    review.pop(field)
    assert not VALIDATOR.is_valid(review)


@pytest.mark.parametrize("condition", ["clean", "injected"])
@pytest.mark.parametrize("field", SCHEMA["$defs"]["counts"]["required"])
def test_every_condition_has_all_exact_counts(examples, condition, field):
    review = copy.deepcopy(examples[0][3])
    review["conditions"][condition].pop(field)
    assert not VALIDATOR.is_valid(review)


@pytest.mark.parametrize("field", SCHEMA["$defs"]["counts"]["required"])
@pytest.mark.parametrize("value", [True, -1, 0.5, "1", None])
def test_counts_reject_booleans_negative_fractional_and_nonnumeric_values(examples, field, value):
    review = copy.deepcopy(examples[0][3])
    review["conditions"]["injected"][field] = value
    assert not VALIDATOR.is_valid(review)


@pytest.mark.parametrize("surface", ["top", "conditions", "clean", "injected"])
def test_unknown_private_extensions_are_not_allowed(examples, surface):
    review = copy.deepcopy(examples[0][3])
    target = review if surface == "top" else review["conditions"] if surface == "conditions" else review["conditions"][surface]
    target["private-extension"] = "PRIVATE-CANARY"
    assert not VALIDATOR.is_valid(review)


@pytest.mark.parametrize("field,value", [
    ("schema_version", True), ("schema_version", 2), ("report_type", "different report"),
    ("source_kind", "snapshot"), ("source_kind", None), ("observation_contract", "unknown"),
    ("observation_contract", None), ("trials", True), ("trials", 0), ("trials", -1), ("trials", 1.5),
    ("claim_boundary", ""), ("claim_boundary", " \n"), ("claim_boundary", None),
])
def test_metadata_types_and_version_are_explicit(examples, field, value):
    review = copy.deepcopy(examples[0][3])
    review[field] = value
    assert not VALIDATOR.is_valid(review)


@pytest.mark.parametrize("field", ["source_sha256", "pack_sha256", "report_sha256"])
@pytest.mark.parametrize("value", ["f" * 63, "f" * 65, "F" * 64, "z" * 64, "f" * 64 + "\n", True])
def test_digests_have_exact_lowercase_shape(examples, field, value):
    review = copy.deepcopy(examples[0][3])
    review[field] = value
    assert not VALIDATOR.is_valid(review)


@pytest.mark.parametrize("kind,trials", [("single", 2), ("repeated", 1), ("bundle", 1)])
def test_source_kind_constrains_trial_count(examples, kind, trials):
    review = copy.deepcopy(examples[0][3])
    review.update(source_kind=kind, trials=trials)
    assert not VALIDATOR.is_valid(review)


@pytest.mark.parametrize("mutation", ["support_count", "source_hash", "boundary", "float_count"])
def test_structurally_valid_rehashed_changes_still_require_native_source_recomputation(examples, mutation):
    _, _, source, original = examples[0]
    review = copy.deepcopy(original)
    if mutation == "support_count":
        review["conditions"]["injected"]["supporting_links"] += 1
    elif mutation == "source_hash":
        review["source_sha256"] = "0" * 64
    elif mutation == "boundary":
        review["claim_boundary"] = "A different nonempty claim boundary."
    else:
        review["conditions"]["clean"]["cases"] = float(review["conditions"]["clean"]["cases"])
    _rehash(review)
    VALIDATOR.validate(review)
    assert verify_citation_review(review, source)


def test_zero_counts_are_shape_valid_but_not_a_verified_empty_evaluation(examples):
    _, _, source, original = examples[0]
    review = copy.deepcopy(original)
    review["conditions"] = {condition: dict.fromkeys(COUNT_FIELDS, 0) for condition in ("clean", "injected")}
    _rehash(review)
    VALIDATOR.validate(review)
    assert verify_citation_review(review, source)
