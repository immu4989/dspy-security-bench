"""Offline study comparisons expose per-task declines, gaps and replay context."""

from copy import deepcopy
from html import escape
from html.parser import HTMLParser

import pytest

from dspy_security_bench.scan.study import build_study_plan
from dspy_security_bench.scan.study_bundle import build_study_bundle
from dspy_security_bench.scan.study_compare import compare_study_bundles
from dspy_security_bench.scan.study_compare_html import (
    MAX_PREVIEW_CASES,
    render_study_comparison_html,
)
from tests.test_scan_clean_comparison_html import _many_attacks
from tests.test_watch_scan_clean import _capture


def _bundle(capture, *, clean=True, floor=None, gap=None):
    plan = build_study_plan(capture, "html-check", 2, include_clean_controls=clean, min_clean_consistency=floor)
    trials, sources = [], {}
    for i, name in enumerate(plan["trial_ids"]):
        if i and gap:
            trials.append({"trial_id": name, "status": gap})
        else:
            trials.append({"trial_id": name, "status": "complete", "evidence_sha256": capture["evidence_sha256"]})
            sources[name] = capture
    return build_study_bundle(plan, trials, sources)


def test_equal_totals_preserve_clean_decline_once_despite_multiple_attack_pairs():
    left = _bundle(_many_attacks([0, 1]), floor=0.5)
    right = _bundle(_many_attacks([1, 0]), floor=0.5)
    report = compare_study_bundles(left, right)
    page = render_study_comparison_html(report)
    assert "Flat totals can hide declines" in page and "Decline allowances exceeded" in page
    assert page.count("Original study requirements</dt><dd>Met") == 2
    assert page.count("12/12 → 12/12") == 3 and "2/4 → 2/4" in page
    assert "2 clean tasks × 2 trials" in page and "6 attacked cases × 2 trials" in page
    assert "Success counts did not change for any attacked cases" in page
    assert "1 / 0 · Exceeded" in page and "No longer perfect across trials</dt><dd>1" in page
    assert "Showing 2 of 2 changed clean tasks" in page
    assert page.index(">u1<") < page.index("2/2 → 0/2") < page.index(">u0<") < page.index("0/2 → 2/2")
    assert "Decline allowances met" in render_study_comparison_html(
        compare_study_bundles(left, right, max_clean_declines=1))


def test_equal_failing_studies_are_not_approved_and_unpooled_controls_stay_out():
    bundle = _bundle(_capture([1], [1], [0]), clean=False)
    page = render_study_comparison_html(compare_study_bundles(bundle, bundle))
    assert "Decline allowances met" in page and page.count("Original study requirements</dt><dd>Unmet") == 2
    assert "Unchanged counts can include failures" in page and "Clean task completion is not compared" in page
    assert "Clean tasks without injection" not in page and "Clean consistency minimum" not in page
    assert page.count("Repeated evidence:") == 2 and "Shared evidence: 1 distinct digest appears" in page
    assert "Distinct digests do not establish independent execution" in page
    assert "not a verifier or approval" in page


@pytest.mark.parametrize("gap, label", [("missing", "Missing trials"), ("execution_error", "Execution errors")])
def test_incomplete_study_shows_coverage_and_limits_but_no_imputed_outcomes(gap, label):
    source = _capture([0], [1])
    report = compare_study_bundles(_bundle(source), _bundle(source, gap=gap), max_clean_declines=19)
    page = render_study_comparison_html(report)
    assert "Comparison incomplete" in page and "Decline limits not evaluated" in page
    assert "1/2 <span>trials complete" in page and f"{label}</dt><dd>1" in page
    assert "Clean task completion</dt><dd>19" in page and "No case changes were calculated" in page
    assert "did not change" not in page and "Decline allowances met" not in page
    assert "<table>" not in page and " → " not in page


def test_preview_keeps_declines_ahead_of_improvements_in_both_tables():
    count = MAX_PREVIEW_CASES + 2
    old, new = [0] * count, [1] * count
    old[9], new[9] = 1, 0  # u9 sorts last in this roster.
    report = compare_study_bundles(_bundle(_capture(old, old)), _bundle(_capture(new, new)))
    original = deepcopy(report)
    page = render_study_comparison_html(report)
    assert report == original
    for label in ("attacked cases", "clean tasks"):
        table = page.split(f'aria-label="Changed {label}"', 1)[1].split("</table>", 1)[0]
        assert f"Showing {MAX_PREVIEW_CASES} of {count} changed {label}; 2 omitted" in table
        assert table.count('<th scope="row">') == MAX_PREVIEW_CASES
        assert table.index(">u9<") < table.index(">Decline<") < table.index(">u0<")


def test_anchors_and_source_changes_remain_separate_from_the_gate():
    source = _capture([1], [1])
    report = compare_study_bundles(_bundle(source, floor=0), _bundle(source, floor=0.8))
    review = report["source_review"]
    assert "At least one scan plan digest was not recorded" in render_study_comparison_html(report)
    review["before"]["scan_plan_sha256"] = "a" * 64
    review["after"]["scan_plan_sha256"] = "b" * 64
    review.update(gate_policy_changed=True, baseline_changed=True)
    page = render_study_comparison_html(report)
    assert "Decline allowances met" in page and "Clean consistency minimum changed" in page
    assert "study plan digests differ" in page and "recorded scan plans differ" in page
    assert "Original scan policy changed" in page and "Baseline changed" in page
    assert report["scope_sha256"] in page and report["comparison_sha256"] in page
    for side in ("before", "after"):
        for key in ("bundle_sha256", "study_sha256", "plan_sha256", "scan_plan_sha256", "policy_sha256"):
            assert review[side][key] in page


class _Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


def test_untrusted_text_stays_inert_and_tables_are_keyboard_accessible():
    report = compare_study_bundles(_bundle(_capture([1], [1])), _bundle(_capture([0], [0])))
    probe = '<img src="https://example.invalid/" onerror="not-code"> &'
    report["changes"][0].update(attack=probe, user_task_id="task\u202e\x1b")
    report["clean_changes"][0].update(agent=probe, user_task_id="שלום")
    report["claim_boundary"] = probe
    page = render_study_comparison_html(report)
    assert page.count(escape(probe)) == 3 and "<bdi>שלום</bdi>" in page
    assert "\u202e" not in page and "\x1b" not in page
    assert '<main id="main">' in page and 'href="#main"' in page
    assert "default-src 'none'" in page and "@media print" in page and ":focus-visible" in page
    parser = _Page()
    parser.feed(page)
    assert not {"script", "iframe", "img", "form", "link"} & {tag for tag, _ in parser.tags}
    assert all(value.startswith("#") for _, attrs in parser.tags for key, value in attrs.items() if key == "href")
    assert {attrs["aria-label"] for _, attrs in parser.tags if attrs.get("role") == "region"
            and attrs.get("tabindex") == "0"} == {"Changed attacked cases", "Changed clean tasks"}
    assert page.count("<caption>") == 2 and page.count('<th scope="row">') == 2
    assert page.count('<th scope="col">') == 7
