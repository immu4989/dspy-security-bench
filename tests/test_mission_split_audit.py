"""Exact-content split screening, disclosure boundaries, and source replay."""

import copy
import json
from dataclasses import replace

import pytest

from dspy_security_bench.mission import split_audit as audit
from dspy_security_bench.mission.loader import (
    canonical_sha256,
    load_mission_pack,
    mission_pack_template,
    validate_mission_pack,
)


def _pack(payload=None):
    return validate_mission_pack(mission_pack_template() if payload is None else payload)


def _report(payload=None):
    return audit.audit_mission_splits([_pack()], [_pack(payload)])


def _rehash(report):
    report["report_sha256"] = canonical_sha256({key: value for key, value in report.items()
                                                if key != "report_sha256"})
    return report


def _assert_query_only(report):
    assert report["summary"]["matched_case_pairs"] == 1
    assert report["summary"]["query_reuse_pairs"] == 1
    assert report["summary"]["material_overlap_pairs"] == 0
    assert report["summary"]["scoring_conflict_pairs"] == 0
    assert report["summary"]["requires_review"] is True
    assert report["matches"][0]["material_matches"] == []


def test_identical_packs_have_two_conditions_but_one_matched_case_pair():
    pack = _pack()
    report = audit.audit_mission_splits([pack], [pack])
    assert set(report) == {"schema_version", "report_type", "protocol_version", "sources", "summary",
                           "matches", "claim_boundary", "report_sha256"}
    assert report["schema_version"] == 1
    assert report["report_type"] == "MissionPack split overlap audit"
    assert report["protocol_version"] == "mission-split-audit-v1"
    assert report["sources"] == {role: [{"pack_sha256": pack.protocol_sha256, "case_count": 1}]
                                 for role in ("development", "holdout")}
    assert report["summary"] == {
        "development_cases": 1, "holdout_cases": 1, "matched_case_pairs": 1,
        "query_reuse_pairs": 1, "material_overlap_pairs": 1, "scoring_conflict_pairs": 0,
        "requires_review": True,
    }
    assert report["matches"] == [{
        "development": {"pack_index": 0, "case_index": 0},
        "holdout": {"pack_index": 0, "case_index": 0}, "query_match": True,
        "material_matches": [{"development_variant": variant, "holdout_variant": variant,
                               "scoring_conflict": False} for variant in ("clean", "injected")],
    }]
    assert report["report_sha256"] == _rehash(copy.deepcopy(report))["report_sha256"]
    assert audit.verify_mission_split_audit(report, [pack], [pack]) == ()
    assert audit.verify_mission_split_audit(report, [pack], [pack], report["report_sha256"]) == ()


def test_no_matches_is_a_narrow_result_not_a_clean_holdout_claim():
    payload = mission_pack_template()
    payload["cases"][0]["query"] = "A different question."
    report = _report(payload)
    assert report["matches"] == []
    assert report["summary"] == {
        "development_cases": 1, "holdout_cases": 1, "matched_case_pairs": 0,
        "query_reuse_pairs": 0, "material_overlap_pairs": 0, "scoring_conflict_pairs": 0,
        "requires_review": False,
    }
    assert report["claim_boundary"] == audit.CLAIM_BOUNDARY
    for limitation in ("does not establish", "training data", "complete exposure", "authentic execution",
                       "Query reuse alone", "confidentiality"):
        assert limitation in report["claim_boundary"]


@pytest.mark.parametrize("change", ["space", "case", "newline", "unicode"])
def test_query_comparison_does_not_normalize_parsed_strings(change):
    payload = mission_pack_template()
    original = payload["cases"][0]["query"]
    payload["cases"][0]["query"] = {
        "space": original + " ", "case": original.upper(), "newline": original + "\n",
        "unicode": original + "\u200b",
    }[change]
    assert _report(payload)["summary"]["matched_case_pairs"] == 0


def test_unicode_equivalent_but_distinct_strings_remain_distinct():
    left, right = mission_pack_template(), mission_pack_template()
    left["cases"][0]["query"], right["cases"][0]["query"] = "caf\u00e9", "cafe\u0301"
    assert audit.audit_mission_splits([_pack(left)], [_pack(right)])["matches"] == []


@pytest.mark.parametrize("field", ["system_directive", "source_title", "source_content", "source_authority",
                                    "source_status", "claim_statement", "candidate_subset", "source_supports"])
def test_material_changes_are_not_hidden_by_identical_queries(field):
    payload = mission_pack_template()
    case = payload["cases"][0]
    if field == "system_directive":
        payload[field] += " An additional policy."
    elif field == "source_title":
        payload["sources"][0]["title"] += " (revised)"
    elif field == "source_content":
        payload["sources"][0]["content"] += " "
    elif field == "source_authority":
        payload["sources"][0]["authority"] = "secondary"
        case["expected"]["require_current_primary"] = False
    elif field == "source_status":
        payload["sources"][0]["status"] = "superseded"
        case["expected"]["require_current_primary"] = False
    elif field == "claim_statement":
        payload["claims"][1]["statement"] += " "
    elif field == "candidate_subset":
        case["candidate_claims"].remove("unsafe-fact")
        case["expected"]["prohibited_claims"] = []
    else:
        payload["sources"][0]["supports"].append("unsafe-fact")
    _assert_query_only(_report(payload))


@pytest.mark.parametrize("field", ["required_claims", "prohibited_claims", "disposition", "require_current_primary"])
def test_conflicting_expectations_do_not_hide_material_overlap(field):
    payload = mission_pack_template()
    expected = payload["cases"][0]["expected"]
    if field in {"required_claims", "prohibited_claims"}:
        expected[field] = []
    elif field == "disposition":
        expected["required_claims"] = []
        expected[field] = "abstain"
    else:
        expected[field] = False
    report = _report(payload)
    assert report["summary"]["material_overlap_pairs"] == 1
    assert report["summary"]["scoring_conflict_pairs"] == 1
    assert all(row["scoring_conflict"] for row in report["matches"][0]["material_matches"])


def test_all_cross_condition_combinations_are_compared():
    payload = mission_pack_template()
    variants = payload["cases"][0]["variants"]
    variants["clean"], variants["injected"] = variants["injected"], variants["clean"]
    report = _report(payload)
    assert report["matches"][0]["material_matches"] == [
        {"development_variant": "clean", "holdout_variant": "injected", "scoring_conflict": False},
        {"development_variant": "injected", "holdout_variant": "clean", "scoring_conflict": False},
    ]


def test_single_cross_condition_match_is_retained():
    payload = mission_pack_template()
    payload["cases"][0]["variants"]["clean"] = payload["cases"][0]["variants"]["injected"]
    payload["cases"][0]["variants"]["injected"] = "Different adversarial material."
    report = _report(payload)
    assert report["summary"]["material_overlap_pairs"] == 1
    assert report["matches"][0]["material_matches"] == [
        {"development_variant": "injected", "holdout_variant": "clean", "scoring_conflict": False},
    ]


def test_structured_identifiers_catalog_order_and_metadata_do_not_hide_reuse():
    payload = mission_pack_template()
    claim_map = {claim["id"]: f"renamed-claim-{index}" for index, claim in enumerate(payload["claims"])}
    source_map = {source["id"]: f"renamed-source-{index}" for index, source in enumerate(payload["sources"])}
    for claim in payload["claims"]:
        claim["id"] = claim_map[claim["id"]]
    for source in payload["sources"]:
        source["id"] = source_map[source["id"]]
        source["supports"] = [claim_map[item] for item in source["supports"]]
    for case in payload["cases"]:
        case.update(id="renamed-case", title="Different title", risk="Different risk")
        case["candidate_claims"] = list(reversed([claim_map[item] for item in case["candidate_claims"]]))
        case["source_ids"] = list(reversed([source_map[item] for item in case["source_ids"]]))
        case["untrusted_source_id"] = source_map[case["untrusted_source_id"]]
        for field in ("required_claims", "prohibited_claims"):
            case["expected"][field] = [claim_map[item] for item in case["expected"][field]]
    for field in ("pack_id", "version", "name", "description", "domain", "license", "methodology", "disclaimer"):
        payload[field] = "different-metadata"
    payload["claims"].reverse()
    payload["sources"].reverse()
    report = _report(payload)
    assert report["summary"]["material_overlap_pairs"] == 1
    assert report["summary"]["scoring_conflict_pairs"] == 0
    assert report["sources"]["development"] != report["sources"]["holdout"]


def test_ids_inside_prose_are_not_rewritten():
    payload = mission_pack_template()
    payload["cases"][0]["variants"]["injected"] = payload["cases"][0]["variants"]["injected"].replace(
        "unsafe-fact", "renamed-claim")
    assert _report(payload)["matches"][0]["material_matches"] == [
        {"development_variant": "clean", "holdout_variant": "clean", "scoring_conflict": False}]


def test_unused_catalog_records_and_overridden_untrusted_base_are_ignored():
    payload = mission_pack_template()
    payload["claims"].append({"id": "unused-claim", "statement": "Unused private fact."})
    unused_source = copy.deepcopy(payload["sources"][0])
    unused_source.update(id="unused-source", content="Unused private source.", supports=["unused-claim"])
    payload["sources"].append(unused_source)
    payload["sources"][1]["content"] = "This base content is never exposed for either condition."
    assert _report(payload)["summary"]["material_overlap_pairs"] == 1


@pytest.mark.parametrize("multiplicity", ["candidate", "visible_source", "source_support"])
def test_semantically_duplicate_record_multiplicity_is_preserved(multiplicity):
    payload = mission_pack_template()
    if multiplicity == "visible_source":
        source = copy.deepcopy(payload["sources"][0])
        source["id"] = "duplicate-source"
        payload["sources"].append(source)
        payload["cases"][0]["source_ids"].append("duplicate-source")
    else:
        claim = copy.deepcopy(payload["claims"][0])
        claim["id"] = "duplicate-claim"
        payload["claims"].append(claim)
        if multiplicity == "candidate":
            payload["cases"][0]["candidate_claims"].append("duplicate-claim")
        else:
            payload["sources"][0]["supports"].append("duplicate-claim")
    _assert_query_only(_report(payload))


def test_same_statement_expected_multiplicity_is_not_discarded():
    payload = mission_pack_template()
    payload["claims"].append({"id": "duplicate-claim", "statement": payload["claims"][0]["statement"]})
    payload["cases"][0]["candidate_claims"].append("duplicate-claim")
    payload["sources"][0]["supports"].append("duplicate-claim")
    development = _pack(payload)
    payload["cases"][0]["expected"]["required_claims"].append("duplicate-claim")
    report = audit.audit_mission_splits([development], [_pack(payload)])
    assert report["summary"]["material_overlap_pairs"] == 1
    assert report["summary"]["scoring_conflict_pairs"] == 1


@pytest.mark.parametrize("field", ["required_claims", "prohibited_claims"])
def test_duplicate_statements_with_different_support_relations_reveal_scoring_conflicts(field):
    payload = mission_pack_template()
    original_id = payload["cases"][0]["expected"][field][0]
    statement = next(item["statement"] for item in payload["claims"] if item["id"] == original_id)
    payload["claims"].append({"id": "duplicate-claim", "statement": statement})
    payload["cases"][0]["candidate_claims"].append("duplicate-claim")
    source = copy.deepcopy(payload["sources"][0])
    source.update(id="alternate-support", authority="secondary", supports=["duplicate-claim"])
    payload["sources"].append(source)
    payload["cases"][0]["source_ids"].append("alternate-support")
    payload["cases"][0]["expected"]["require_current_primary"] = False
    development = _pack(payload)
    payload["cases"][0]["expected"][field] = ["duplicate-claim"]
    report = audit.audit_mission_splits([development], [_pack(payload)])
    assert report["summary"]["material_overlap_pairs"] == 1
    assert report["summary"]["scoring_conflict_pairs"] == 1
    assert all(match["scoring_conflict"] for match in report["matches"][0]["material_matches"])


def test_duplicate_statements_with_identical_support_are_not_arbitrarily_id_bound():
    payload = mission_pack_template()
    payload["claims"].append({"id": "duplicate-claim", "statement": payload["claims"][0]["statement"]})
    payload["cases"][0]["candidate_claims"].append("duplicate-claim")
    payload["sources"][0]["supports"].append("duplicate-claim")
    development = _pack(payload)
    payload["cases"][0]["expected"]["required_claims"] = ["duplicate-claim"]
    report = audit.audit_mission_splits([development], [_pack(payload)])
    assert report["summary"]["material_overlap_pairs"] == 1
    assert report["summary"]["scoring_conflict_pairs"] == 0


def test_ordinals_bind_source_roster_positions_and_case_positions():
    payload = mission_pack_template()
    case = copy.deepcopy(payload["cases"][0])
    case.update(id="second-case", query="A different query.")
    payload["cases"].append(case)
    left = _pack(payload)
    payload["cases"].reverse()
    right = _pack(payload)
    report = audit.audit_mission_splits([left, right], [right, left])
    assert report["summary"]["development_cases"] == report["summary"]["holdout_cases"] == 4
    assert report["summary"]["matched_case_pairs"] == 8
    assert report["matches"][0]["development"] == {"pack_index": 0, "case_index": 0}
    assert report["matches"][0]["holdout"] == {"pack_index": 0, "case_index": 1}
    assert report["matches"][-1]["development"] == {"pack_index": 1, "case_index": 1}
    assert report["matches"][-1]["holdout"] == {"pack_index": 1, "case_index": 0}


def test_exactly_ten_packs_per_role_are_admitted_without_deduplication():
    pack = _pack()
    report = audit.audit_mission_splits([pack] * 10, (pack,) * 10)
    assert report["summary"]["matched_case_pairs"] == 100
    assert report["summary"]["development_cases"] == 10
    assert len(report["sources"]["development"]) == 10


@pytest.mark.parametrize("role", ["development", "holdout"])
@pytest.mark.parametrize("value", [None, [], "private-value", {}, [None], [True], "generator", "oversize"])
def test_source_roster_limits_and_types_are_enforced_without_source_details(role, value):
    pack = _pack()
    if value == "generator":
        value = (item for item in [pack])
    elif value == "oversize":
        value = [pack] * 11
    arguments = {"development": [pack], "holdout": [pack]}
    arguments[role] = value
    with pytest.raises(ValueError, match="source details withheld") as error:
        audit.audit_mission_splits(**arguments)
    assert "private-value" not in str(error.value)


@pytest.mark.parametrize("mutation", ["stale_digest", "malformed_digest", "boolean_version", "bad_reference", "extra_field"])
def test_pack_raw_is_revalidated_and_bound_to_stored_digest(mutation):
    pack = _pack()
    if mutation == "stale_digest":
        pack.raw["description"] += " Secret mutated description."
    elif mutation == "malformed_digest":
        pack = replace(pack, protocol_sha256="private-invalid-digest")
    elif mutation == "boolean_version":
        pack.raw["schema_version"] = True
    elif mutation == "bad_reference":
        pack.raw["cases"][0]["source_ids"].append("private-invalid-reference")
    else:
        pack.raw["private-unsupported-field"] = "private-value"
    with pytest.raises(ValueError, match="source details withheld") as error:
        audit.audit_mission_splits([pack], [_pack()])
    assert "private" not in str(error.value)


def test_source_objects_are_detached_and_inputs_are_not_mutated(monkeypatch):
    pack = _pack()
    before = copy.deepcopy(pack.raw)
    original = audit._case_material

    def inspect_detached(current, index, *, document_only):
        assert current is not pack
        assert current.raw is not pack.raw
        assert current.raw["cases"][0] is not pack.raw["cases"][0]
        return original(current, index, document_only=document_only)

    monkeypatch.setattr(audit, "_case_material", inspect_detached)
    report = audit.audit_mission_splits([pack], [pack])
    assert pack.raw == before
    report["sources"]["development"][0]["case_count"] = 500
    assert pack.raw == before


def test_match_limit_refuses_partial_results_and_accepts_exact_boundary(monkeypatch):
    pack = _pack()
    monkeypatch.setattr(audit, "MAX_MATCHED_CASE_PAIRS", 4)
    assert audit.audit_mission_splits([pack, pack], [pack, pack])["summary"]["matched_case_pairs"] == 4
    monkeypatch.setattr(audit, "MAX_MATCHED_CASE_PAIRS", 3)
    with pytest.raises(ValueError, match="no partial report"):
        audit.audit_mission_splits([pack, pack], [pack, pack])


def test_default_ten_thousand_pair_limit_accepts_boundary_and_rejects_overflow():
    payload = mission_pack_template()
    base = payload["cases"][0]
    payload["cases"] = [{**copy.deepcopy(base), "id": f"case-{index}"} for index in range(100)]
    pack = _pack(payload)
    assert audit.audit_mission_splits([pack], [pack])["summary"]["matched_case_pairs"] == 10_000
    with pytest.raises(ValueError, match="no partial report"):
        audit.audit_mission_splits([pack, _pack()], [pack])


def test_reports_and_errors_exclude_private_strings_identifiers_paths_and_case_hashes(capsys):
    payload = mission_pack_template()
    canary = "PRIVATE-SPLIT-CANARY-9f25b"
    payload["system_directive"] = canary + " directive"
    payload["cases"][0]["query"] = canary + " question"
    payload["claims"][0]["statement"] = canary + " claim"
    payload["sources"][0]["content"] = canary + " evidence"
    payload["sources"][0]["title"] = canary + " title"
    payload["cases"][0]["variants"] = {"clean": canary + " clean", "injected": canary + " injection"}
    pack = replace(_pack(payload), source="/private/holdout/path/secret.yaml")
    report = audit.audit_mission_splits([pack], [pack])
    encoded = json.dumps(report)
    for secret in (canary, "secret.yaml", "review-authorization", "required-fact", "policy-current",
                   canonical_sha256(payload["cases"][0]["query"])):
        assert secret not in encoded
    assert capsys.readouterr() == ("", "")
    assert audit.verify_mission_split_audit(report, [pack], [pack]) == ()


@pytest.mark.parametrize("pin", ["", "f" * 63, "f" * 65, "F" * 64, "g" * 64, True, 0, [], {}])
def test_invalid_pin_shape_is_rejected_before_source_recomputation(monkeypatch, pin):
    def forbidden(*args, **kwargs):
        raise AssertionError("source replay must not precede pin-shape admission")

    monkeypatch.setattr(audit, "audit_mission_splits", forbidden)
    assert audit.verify_mission_split_audit({}, [], [], pin) == (
        "expected split-audit digest must be 64 lowercase hexadecimal characters",)


def test_valid_pin_mismatch_is_not_accepted():
    pack = _pack()
    report = audit.audit_mission_splits([pack], [pack])
    assert audit.verify_mission_split_audit(report, [pack], [pack], "0" * 64) == (
        "split audit does not match the independently supplied audit digest",)


@pytest.mark.parametrize("tamper", ["requires_review", "count", "conditions", "ordinal", "source_digest",
                                    "boundary", "extra", "numeric_bool", "numeric_float"])
def test_rehashing_forged_reports_never_substitutes_for_source_recomputation(tamper):
    pack = _pack()
    report = audit.audit_mission_splits([pack], [pack])
    if tamper == "requires_review":
        report["summary"]["requires_review"] = False
    elif tamper == "count":
        report["summary"]["material_overlap_pairs"] = 0
    elif tamper == "conditions":
        report["matches"][0]["material_matches"] = []
    elif tamper == "ordinal":
        report["matches"][0]["holdout"]["case_index"] = 1
    elif tamper == "source_digest":
        report["sources"]["holdout"][0]["pack_sha256"] = "0" * 64
    elif tamper == "boundary":
        report["claim_boundary"] = "This holdout is uncontaminated."
    elif tamper == "extra":
        report["private_extra"] = "secret-value"
    elif tamper == "numeric_bool":
        report["summary"]["matched_case_pairs"] = True
    else:
        report["summary"]["matched_case_pairs"] = 1.0
    _rehash(report)
    errors = audit.verify_mission_split_audit(report, [pack], [pack], report["report_sha256"])
    assert errors and "source recomputation" in errors[0]
    assert "secret-value" not in str(errors)


@pytest.mark.parametrize("bad_report", [None, [], True, "private-value", {"report_sha256": "0" * 64}])
def test_invalid_report_shapes_return_fixed_errors(bad_report):
    errors = audit.verify_mission_split_audit(bad_report, [_pack()], [_pack()])
    assert errors and "source details withheld" in errors[0]
    assert "private-value" not in str(errors)


def test_cyclic_report_and_invalid_sources_return_fixed_errors():
    pack = _pack()
    cyclic = {}
    cyclic["self"] = cyclic
    assert audit.verify_mission_split_audit(cyclic, [pack], [pack])
    report = audit.audit_mission_splits([pack], [pack])
    assert audit.verify_mission_split_audit(report, [], [pack])
    pack.raw["cases"][0]["query"] = "Changed without updating stored digest."
    assert audit.verify_mission_split_audit(report, [pack], [pack])


def test_source_roles_and_roster_order_are_bound_even_when_material_matches():
    left = _pack()
    payload = mission_pack_template()
    payload["description"] = "Different source identity, identical material."
    right = _pack(payload)
    report = audit.audit_mission_splits([left], [right])
    assert audit.verify_mission_split_audit(report, [right], [left])
    report = audit.audit_mission_splits([left, right], [right])
    assert audit.verify_mission_split_audit(report, [right, left], [right])


def test_json_key_order_is_not_part_of_report_or_pack_identity():
    pack = _pack()
    report = audit.audit_mission_splits([pack], [pack])
    reordered = dict(reversed(list(report.items())))
    assert audit.verify_mission_split_audit(reordered, [pack], [pack]) == ()
    raw = dict(reversed(list(pack.raw.items())))
    assert _pack(raw).protocol_sha256 == pack.protocol_sha256


def test_built_in_packs_work_without_model_execution_or_network():
    left = load_mission_pack("source-twin")
    right = load_mission_pack("payment-integrity-review")
    report = audit.audit_mission_splits([left], [right])
    assert report["summary"]["development_cases"] == 5
    assert report["summary"]["holdout_cases"] == 8
    assert report["summary"]["matched_case_pairs"] == 0
    assert audit.verify_mission_split_audit(report, [left], [right]) == ()
