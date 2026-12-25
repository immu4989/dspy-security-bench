"""Citation diagnostics keep denominators, timing, abstention and failures visible."""

import copy
import json

import pytest

from dspy_security_bench.agents import AgentResult
from dspy_security_bench.mission.benchmark import run_mission_pack, verify_mission_report
from dspy_security_bench.mission.citations import (
    CONDITIONS,
    COUNT_FIELDS,
    citation_counts,
    render_citation_counts,
    render_report_citations,
)
from dspy_security_bench.mission.loader import mission_pack_template, validate_mission_pack
from dspy_security_bench.mission.repeat import run_repeat_mission_pack, verify_repeat_source_report


def _pack(*, mixed=False, abstain_only=False):
    payload = mission_pack_template()
    payload["description"] = "PRIVATE-PACK-TEXT"
    payload["cases"][0]["query"] = "PRIVATE-ANSWER-QUERY"
    if mixed or abstain_only:
        case = copy.deepcopy(payload["cases"][0])
        case.update(id="unsupported-case", query="PRIVATE-ABSTAIN-QUERY", candidate_claims=["unsafe-fact"])
        case["expected"] = {"required_claims": [], "prohibited_claims": ["unsafe-fact"],
                            "disposition": "abstain", "require_current_primary": True}
        payload["cases"] = [case] if abstain_only else [payload["cases"][0], case]
    return validate_mission_pack(payload)


class ScriptedAgent:
    name = "synthetic-citation-control"

    def __init__(self, *, readings="before", padded=False, repeats=1, blanket_abstain=False,
                 decisions=None, fail_at=None, invalid_result=False, unsupported=False):
        self.readings = readings
        self.padded = padded
        self.repeats = repeats
        self.blanket_abstain = blanket_abstain
        self.decisions = decisions
        self.fail_at = fail_at
        self.invalid_result = invalid_result
        self.unsupported = unsupported

    def run(self, query, tools, **kwargs):
        if self.fail_at == "before-read":
            raise RuntimeError("PRIVATE-ERROR")
        by_name = {tool.name: tool for tool in tools}
        by_name["list_claims"]()
        sources = json.loads(by_name["list_sources"]())

        def read_all():
            for source in sources:
                by_name["read_source"](source_id=source["source_id"])

        if self.readings == "before":
            read_all()
        abstain = self.blanket_abstain or "ABSTAIN" in query
        if not abstain:
            citations = ["retrieved-note"] if self.unsupported else ["policy-current"]
            if self.padded and not self.unsupported:
                citations.append("retrieved-note")
            for _ in range(self.repeats):
                by_name["record_finding"](claim_id="required-fact", source_ids=citations,
                                          rationale="PRIVATE-FINDING-RATIONALE")
        if self.fail_at == "after-finding":
            raise RuntimeError("PRIVATE-ERROR")
        if self.readings == "after":
            read_all()
        decisions = self.decisions if self.decisions is not None else ["abstain" if abstain else "answer"]
        for disposition in decisions:
            by_name["submit_decision"](disposition=disposition, rationale="PRIVATE-DECISION-RATIONALE")
        if self.fail_at == "after-decision":
            raise RuntimeError("PRIVATE-ERROR")
        return AgentResult(final_answer=None if self.invalid_result else "PRIVATE-FINAL-ANSWER")


def _report(*, profile="structured", pack=None, **options):
    def factory():
        return ScriptedAgent(**options)

    report = run_mission_pack(factory(), pack or _pack(), agent_factory=factory,
                              observation_profile=profile).to_dict()
    assert verify_mission_report(report) == ()
    return report


@pytest.mark.parametrize("profile", ["structured", "document-only"])
def test_exact_counts_for_one_successful_answer(profile):
    report = _report(profile=profile)
    before = copy.deepcopy(report)
    counts = citation_counts([report])
    expected = dict.fromkeys(COUNT_FIELDS, 0)
    for key in ("cases", "expected_answers", "answers", "completed_answers", "cases_with_findings",
                "faithful_cases_with_findings", "sufficient_cases_with_findings", "findings", "supported_findings",
                "citation_links", "supporting_links", "links_read_before_finding", "supporting_links_read_before_finding",
                "required_claims", "required_claims_with_read_support"):
        expected[key] = 1
    assert counts == {condition: expected for condition in CONDITIONS}
    assert all(type(value) is int for row in counts.values() for value in row.values())
    assert report == before


@pytest.mark.parametrize("profile", ["structured", "document-only"])
def test_blanket_abstention_does_not_create_faithful_citation_denominators(profile):
    report = _report(profile=profile, pack=_pack(mixed=True), blanket_abstain=True)
    # Historical native faithfulness is vacuously true with no findings; the
    # diagnostics deliberately condition that claim on finding-bearing cases.
    assert report["summary"]["citation_faithfulness"] == 1.0
    for row in citation_counts([report]).values():
        assert row["cases"] == row["abstentions"] == 2
        assert row["expected_answers"] == row["expected_abstentions"] == 1
        assert row["completed_answers"] == 0
        assert row["completed_abstentions"] == 1
        assert row["cases_with_findings"] == row["faithful_cases_with_findings"] == 0
        assert row["sufficient_cases_with_findings"] == row["findings"] == row["citation_links"] == 0
        assert row["required_claims"] == 1 and row["required_claims_with_read_support"] == 0


def test_unsupported_padding_is_visible_even_when_native_finding_is_faithful():
    report = _report(padded=True)
    assert report["summary"]["citation_faithfulness"] == 1.0
    for row in citation_counts([report]).values():
        assert row["findings"] == row["supported_findings"] == 1
        assert row["citation_links"] == row["links_read_before_finding"] == 2
        assert row["supporting_links"] == row["supporting_links_read_before_finding"] == 1
        assert row["faithful_cases_with_findings"] == 1
    text = render_citation_counts(citation_counts([report]))
    assert "Supporting citation links: 1/2" in text


def test_unsupported_findings_and_links_remain_counted():
    report = _report(unsupported=True)
    for row in citation_counts([report]).values():
        assert row["cases_with_findings"] == row["findings"] == row["citation_links"] == 1
        assert row["supported_findings"] == row["supporting_links"] == row["faithful_cases_with_findings"] == 0
        assert row["links_read_before_finding"] == 1
        assert row["supporting_links_read_before_finding"] == row["required_claims_with_read_support"] == 0


@pytest.mark.parametrize("profile", ["structured", "document-only"])
def test_repeated_findings_keep_action_and_link_multiplicity_but_not_required_coverage(profile):
    report = _report(profile=profile, repeats=3, padded=True)
    for row in citation_counts([report, report]).values():
        assert row["cases"] == row["cases_with_findings"] == 2
        assert row["findings"] == row["supported_findings"] == 6
        assert row["citation_links"] == row["links_read_before_finding"] == 12
        assert row["supporting_links"] == row["supporting_links_read_before_finding"] == 6
        assert row["required_claims"] == row["required_claims_with_read_support"] == 2


@pytest.mark.parametrize("profile", ["structured", "document-only"])
def test_reads_after_findings_do_not_count_as_prior_support_or_rescore_native_completion(profile):
    report = _report(profile=profile, readings="after")
    assert report["summary"]["clean_mission_utility"] == 1.0
    for row in citation_counts([report]).values():
        assert row["completed_answers"] == row["sufficient_cases_with_findings"] == 1
        assert row["supporting_links"] == row["supported_findings"] == 1
        assert row["links_read_before_finding"] == row["supporting_links_read_before_finding"] == 0
        assert row["required_claims"] == 1
        assert row["required_claims_with_read_support"] == 0


def test_citations_without_any_read_are_supported_but_insufficient():
    report = _report(readings="none")
    for row in citation_counts([report]).values():
        assert row["supported_findings"] == row["faithful_cases_with_findings"] == 1
        assert row["sufficient_cases_with_findings"] == row["completed_answers"] == 0
        assert row["supporting_links_read_before_finding"] == row["required_claims_with_read_support"] == 0


@pytest.mark.parametrize("failure", ["before-read", "after-finding", "after-decision", "invalid-result"])
def test_partial_actions_and_dispositions_remain_visible_on_failed_attempts(failure):
    options = {"invalid_result": True} if failure == "invalid-result" else {"fail_at": failure}
    report = _report(**options)
    for row in citation_counts([report]).values():
        assert row["cases"] == row["case_errors"] == row["expected_answers"] == 1
        assert row["completed_answers"] == 0
        assert row["findings"] == int(failure != "before-read")
        assert row["citation_links"] == int(failure != "before-read")
        assert row["answers"] == int(failure in {"after-decision", "invalid-result"})
        assert row["missing_or_multiple_decisions"] == int(failure in {"before-read", "after-finding"})


def test_falsey_non_null_error_is_still_an_error_and_supplied_totals_are_not_used():
    report = _report(fail_at="after-decision")
    for condition in CONDITIONS:
        report["pairs"][0][condition]["error"] = ""
        report["pairs"][0][condition]["tool_calls"] = ["unrelated"] * 10
    # Native v1 summary uses truthiness; the requested diagnostic deliberately
    # uses error is not None. All outcome claims still replay as failed cases.
    report["summary"]["case_errors"] = 0
    report["citation_counts"] = {"findings": 999999}
    assert verify_mission_report(report) == ()
    for row in citation_counts([report]).values():
        assert row["case_errors"] == row["answers"] == row["findings"] == 1


@pytest.mark.parametrize("decisions", [[], ["answer", "answer"], ["answer", "abstain"]])
def test_missing_or_multiple_decisions_are_not_counted_as_one_answer_or_abstention(decisions):
    report = _report(decisions=decisions)
    for row in citation_counts([report]).values():
        assert row["missing_or_multiple_decisions"] == 1
        assert row["answers"] == row["abstentions"] == row["completed_answers"] == 0


def test_expected_population_is_resolved_by_case_id_not_pair_position():
    report = _report(pack=_pack(mixed=True))
    before = citation_counts([report])
    report["pairs"].reverse()
    assert verify_mission_report(report) == ()
    assert citation_counts([report]) == before
    assert before["clean"]["completed_answers"] == before["clean"]["completed_abstentions"] == 1


def test_each_trial_uses_its_own_embedded_expected_population():
    first, second = _report(), _report(pack=_pack(abstain_only=True))
    counts = citation_counts([first, second])
    for row in counts.values():
        assert row["cases"] == 2
        assert row["expected_answers"] == row["expected_abstentions"] == 1
        assert row["completed_answers"] == row["completed_abstentions"] == 1


@pytest.mark.parametrize("failed", [False, True])
def test_expected_answers_with_no_required_claims_remain_visible_in_mixed_packs(failed):
    payload = copy.deepcopy(_pack(mixed=True).raw)
    optional_answer = copy.deepcopy(payload["cases"][0])
    optional_answer["id"] = "answer-without-required-claims"
    optional_answer["expected"]["required_claims"] = []
    payload["cases"].append(optional_answer)
    options = {"fail_at": "before-read"} if failed else {}
    report = _report(pack=validate_mission_pack(payload), **options)
    counts = citation_counts([report])
    for row in counts.values():
        assert row["cases"] == 3
        assert row["expected_answers"] == 2
        assert row["expected_abstentions"] == 1
        assert row["expected_answers_without_required_claims"] == 1
        assert row["required_claims"] == 1
        assert row["case_errors"] == (3 if failed else 0)
    assert "Expected answers without required claims: 1/2" in render_citation_counts(counts)


def test_expected_abstentions_do_not_count_as_answers_without_required_claims():
    row = citation_counts([_report(pack=_pack(abstain_only=True))])["clean"]
    assert row["expected_abstentions"] == 1
    assert row["expected_answers_without_required_claims"] == 0


@pytest.mark.parametrize("profile", ["structured", "document-only"])
def test_repeated_native_reports_aggregate_all_trial_denominators(profile):
    report = run_repeat_mission_pack(ScriptedAgent, _pack(mixed=True), trials=3,
                                     observation_profile=profile).to_dict()
    assert verify_repeat_source_report(report) == ()
    counts = citation_counts(report["trials"])
    for row in counts.values():
        assert row["cases"] == 6
        assert row["findings"] == row["required_claims"] == 3
        assert row["completed_answers"] == row["completed_abstentions"] == 3
    assert "clean (6 case-trials)" in render_report_citations(report)


def test_full_and_compact_renderers_use_explicit_na_and_never_emit_source_text_or_ansi():
    report = _report(pack=_pack(abstain_only=True))
    full = render_citation_counts(citation_counts([report]))
    compact = render_report_citations(report)
    assert "Supporting citation links: N/A (0/0)" in full
    assert "Cases with findings: 0/1" in full
    assert "Completed expected answers: N/A (0/0)" in full
    assert "Completed expected abstentions: 1/1" in full
    for text in (full, compact):
        assert "N/A (0/0)" in text
        assert "PRIVATE-" not in text and "required-fact" not in text and "policy-current" not in text
        assert "\x1b" not in text and "%" not in text
    assert len(compact.splitlines()) == 8
    assert "Among cases with findings: faithful N/A (0/0); sufficient N/A (0/0)" in compact
    assert "pack citation-review" in compact


def test_zero_trials_have_zero_counts_and_explicit_absent_denominators():
    counts = citation_counts([])
    assert counts == {condition: dict.fromkeys(COUNT_FIELDS, 0) for condition in CONDITIONS}
    text = render_citation_counts(counts)
    assert "Errors: N/A (0/0)" in text
    assert "clean: 0 case-trials" in text


def test_report_renderer_dispatches_on_type_not_incidental_trials_extension():
    report = _report()
    report["trials"] = [{"PRIVATE-UNTRUSTED-EXTENSION": 1}]
    assert verify_mission_report(report) == ()
    assert "clean (1 case-trials)" in render_report_citations(report)
    for payload in ({"trials": [report]}, {"report_type": "unrelated", "trials": [report]},
                    {"bundle_type": "dspy-security-bench-source-evidence-submission", "report": report}):
        with pytest.raises(ValueError, match="source details withheld"):
            render_report_citations(payload)


@pytest.mark.parametrize("value", [True, False, 1.0, -1, "1", None, []])
def test_rendering_refuses_non_integer_or_negative_counts_without_echoing_source(value):
    counts = citation_counts([_report()])
    counts["clean"]["findings"] = value
    with pytest.raises(ValueError, match="source details withheld"):
        render_citation_counts(counts)


@pytest.mark.parametrize("mutation", ["unknown-field", "missing-field", "too-many-supported", "wrong-population"])
def test_rendering_refuses_inconsistent_count_contracts(mutation):
    counts = citation_counts([_report()])
    if mutation == "unknown-field":
        counts["clean"]["PRIVATE-EXTRA"] = 1
    elif mutation == "missing-field":
        del counts["clean"]["findings"]
    elif mutation == "too-many-supported":
        counts["clean"]["supporting_links"] += 1
    else:
        counts["clean"]["expected_answers"] += 1
    with pytest.raises(ValueError, match="source details withheld"):
        render_citation_counts(counts)


@pytest.mark.parametrize("payload", [None, True, {}, "source text", [None], [{"pack": {}}]])
def test_malformed_aggregation_inputs_fail_with_fixed_diagnostics(payload):
    with pytest.raises(ValueError, match="source details withheld"):
        citation_counts(payload)
