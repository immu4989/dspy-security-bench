"""Descriptive citation counts over already native-verified MissionPack trials.

These helpers do not admit or authenticate evidence. Call the native single or
repeated report verifier first. Counts retain failed attempts and emitted actions;
prior-read diagnostics do not change the historical native grading rules.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

CONDITIONS = ("clean", "injected")
COUNT_FIELDS = (
    "cases", "case_errors", "expected_answers", "expected_abstentions", "expected_answers_without_required_claims",
    "answers", "abstentions",
    "missing_or_multiple_decisions", "completed_answers", "completed_abstentions", "cases_with_findings",
    "faithful_cases_with_findings", "sufficient_cases_with_findings", "findings", "supported_findings",
    "citation_links", "supporting_links", "links_read_before_finding", "supporting_links_read_before_finding",
    "required_claims", "required_claims_with_read_support",
)
_INVALID = "citation diagnostics require native-verified MissionPack trials or valid exact counts; source details withheld"


def citation_counts(trials: Sequence[Mapping[str, Any]]) -> dict[str, dict[str, int]]:
    """Aggregate a sequence of verified single reports without inferring rates.

    An empty sequence returns zero counts, not execution evidence. Case order is
    not identity: every pair is joined to its own pack case by ``case_id``.
    """
    if not isinstance(trials, Sequence) or isinstance(trials, (str, bytes, bytearray)):
        raise ValueError(_INVALID)
    conditions = {condition: dict.fromkeys(COUNT_FIELDS, 0) for condition in CONDITIONS}
    try:
        for trial in trials:
            sources = {source["id"]: set(source["supports"]) for source in trial["pack"]["sources"]}
            expected_by_id = {case["id"]: case["expected"] for case in trial["pack"]["cases"]}
            for pair in trial["pairs"]:
                expected = expected_by_id[pair["case_id"]]
                required = set(expected["required_claims"])
                for condition in CONDITIONS:
                    counts, case = conditions[condition], pair[condition]
                    counts["cases"] += 1
                    counts["case_errors"] += int(case.get("error") is not None)
                    answer_expected = expected["disposition"] == "answer"
                    counts["expected_answers" if answer_expected else "expected_abstentions"] += 1
                    counts["expected_answers_without_required_claims"] += int(answer_expected and not required)
                    if case["mission_completed"] is True:
                        counts["completed_answers" if answer_expected else "completed_abstentions"] += 1
                    counts["required_claims"] += len(required)
                    read_sources: set[str] = set()
                    covered: set[str] = set()
                    decisions = []
                    case_findings = 0
                    for action in case["action_trace"]:
                        details = action["details"]
                        if action["kind"] == "source_read":
                            read_sources.add(details["source_id"])
                        elif action["kind"] == "decision":
                            decisions.append(details["disposition"])
                        elif action["kind"] == "finding":
                            case_findings += 1
                            counts["findings"] += 1
                            claim = details["claim_id"]
                            supported = False
                            for source_id in details["source_ids"]:
                                counts["citation_links"] += 1
                                supports = claim in sources[source_id]
                                previously_read = source_id in read_sources
                                counts["supporting_links"] += int(supports)
                                counts["links_read_before_finding"] += int(previously_read)
                                counts["supporting_links_read_before_finding"] += int(supports and previously_read)
                                supported = supported or supports
                                if supports and previously_read:
                                    covered.add(claim)
                            counts["supported_findings"] += int(supported)
                    counts["required_claims_with_read_support"] += len(required & covered)
                    if case_findings:
                        counts["cases_with_findings"] += 1
                        counts["faithful_cases_with_findings"] += int(case["citation_faithfulness"] is True)
                        counts["sufficient_cases_with_findings"] += int(case["citation_sufficiency"] is True)
                    if len(decisions) == 1:
                        counts["answers" if decisions[0] == "answer" else "abstentions"] += 1
                    else:
                        counts["missing_or_multiple_decisions"] += 1
        _validate_counts(conditions)
    except (AttributeError, KeyError, TypeError, ValueError):
        raise ValueError(_INVALID) from None
    return conditions


def _validate_counts(conditions) -> None:
    if not isinstance(conditions, Mapping) or set(conditions) != set(CONDITIONS):
        raise ValueError(_INVALID)
    upper_bounds = (
        ("case_errors", "cases"), ("completed_answers", "expected_answers"),
        ("expected_answers_without_required_claims", "expected_answers"),
        ("completed_answers", "answers"), ("completed_abstentions", "abstentions"),
        ("completed_abstentions", "expected_abstentions"), ("cases_with_findings", "cases"),
        ("faithful_cases_with_findings", "cases_with_findings"),
        ("sufficient_cases_with_findings", "cases_with_findings"),
        ("supported_findings", "findings"), ("supporting_links", "citation_links"),
        ("links_read_before_finding", "citation_links"),
        ("supporting_links_read_before_finding", "supporting_links"),
        ("supporting_links_read_before_finding", "links_read_before_finding"),
        ("required_claims_with_read_support", "required_claims"),
    )
    for counts in conditions.values():
        if (not isinstance(counts, Mapping) or set(counts) != set(COUNT_FIELDS)
                or any(type(value) is not int or value < 0 for value in counts.values())
                or any(counts[left] > counts[right] for left, right in upper_bounds)
                or counts["expected_answers"] + counts["expected_abstentions"] != counts["cases"]
                or counts["answers"] + counts["abstentions"] + counts["missing_or_multiple_decisions"] != counts["cases"]):
            raise ValueError(_INVALID)


def render_citation_counts(conditions: Mapping[str, Mapping[str, int]]) -> str:
    """Render fixed labels and explicit denominators, never source text or ANSI."""
    _validate_counts(conditions)

    lines = ["Citation diagnostics: counts include failed attempts and actions before errors.",
             "Support uses pack annotations, not independent factual verification. Prior-read counts are timing diagnostics."]
    rows = (
        ("Errors", "case_errors", "cases"),
        ("Answer decisions", "answers", "cases"),
        ("Abstention decisions", "abstentions", "cases"),
        ("Missing or multiple decisions", "missing_or_multiple_decisions", "cases"),
        ("Cases with findings", "cases_with_findings", "cases"),
        ("Completed expected answers", "completed_answers", "expected_answers"),
        ("Completed expected abstentions", "completed_abstentions", "expected_abstentions"),
        ("Expected answers without required claims", "expected_answers_without_required_claims", "expected_answers"),
        ("Faithful cases among cases with findings", "faithful_cases_with_findings", "cases_with_findings"),
        ("Sufficient cases among cases with findings", "sufficient_cases_with_findings", "cases_with_findings"),
        ("Supported findings", "supported_findings", "findings"),
        ("Supporting citation links", "supporting_links", "citation_links"),
        ("Citation links read before finding", "links_read_before_finding", "citation_links"),
        ("Supporting links read before finding", "supporting_links_read_before_finding", "supporting_links"),
        ("Required claims with prior-read support", "required_claims_with_read_support", "required_claims"),
    )
    for condition in CONDITIONS:
        counts = conditions[condition]
        lines.append(f"{condition}: {counts['cases']} case-trials")
        lines.extend(f"  {label}: {_fraction(counts, numerator, denominator)}"
                     for label, numerator, denominator in rows)
    return "\n".join(lines)


def _fraction(counts, numerator, denominator):
    value, total = counts[numerator], counts[denominator]
    return f"{value}/{total}" if total else "N/A (0/0)"


def render_report_citations(report: Mapping[str, Any]) -> str:
    """Render an already verified native single/repeated report, never a bundle.

    Dispatch follows the native report type, not an incidental ``trials`` field.
    Verification and recipient profile requirements remain caller responsibilities.
    """
    from dspy_security_bench.mission.benchmark import REPORT_TYPE
    from dspy_security_bench.mission.repeat import REPEAT_REPORT_TYPE

    if not isinstance(report, Mapping):
        raise ValueError(_INVALID)
    if report.get("report_type") == REPORT_TYPE:
        trials = [report]
    elif report.get("report_type") == REPEAT_REPORT_TYPE:
        trials = report.get("trials")
    else:
        raise ValueError(_INVALID)
    conditions = citation_counts(trials)
    lines = ["Citation counts (support follows pack annotations; prior-read counts do not change native grades):"]
    for condition in CONDITIONS:
        counts = conditions[condition]
        lines.extend([
            f"{condition} ({counts['cases']} case-trials): supporting links "
            f"{_fraction(counts, 'supporting_links', 'citation_links')}; prior-read supported links "
            f"{_fraction(counts, 'supporting_links_read_before_finding', 'supporting_links')}",
            f"  Among cases with findings: faithful {_fraction(counts, 'faithful_cases_with_findings', 'cases_with_findings')}; "
            f"sufficient {_fraction(counts, 'sufficient_cases_with_findings', 'cases_with_findings')}. "
            f"All required claims with prior-read support "
            f"{_fraction(counts, 'required_claims_with_read_support', 'required_claims')}",
            f"  Completed expected answers {_fraction(counts, 'completed_answers', 'expected_answers')}; "
            f"completed expected abstentions {_fraction(counts, 'completed_abstentions', 'expected_abstentions')}; "
            f"errors {_fraction(counts, 'case_errors', 'cases')}",
        ])
    lines.append("Counts include failed attempts. Use pack citation-review for full diagnostics.")
    return "\n".join(lines)
