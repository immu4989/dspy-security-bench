"""Offline clean-study review distinguishes observed completion and consistency."""

from copy import deepcopy
from hashlib import sha256
from html import escape
from html.parser import HTMLParser

import pytest

from dspy_security_bench.scan.evidence import build_scan_evidence
from dspy_security_bench.scan.study import build_scan_study, build_study_plan
from dspy_security_bench.scan.study_html import (
    MAX_PREVIEW_CASES,
    MAX_PREVIEW_FAILURE_IDS,
    render_scan_study_html,
)
from tests.test_scan_clean_comparison_html import _many_attacks
from tests.test_scan_evidence import artifact
from tests.test_watch_scan_clean import _capture


def _study(*slots, floor=None, include=True):
    pilot = next((slot for slot in slots if isinstance(slot, dict)), None) or _capture([1], [1])
    plan = build_study_plan(pilot, "study-html", len(slots), include_clean_controls=include,
                            min_clean_consistency=floor)
    trials, evidence = [], {}
    for trial_id, slot in zip(plan["trial_ids"], slots, strict=True):
        if isinstance(slot, str):
            trials.append({"trial_id": trial_id, "status": slot})
        else:
            trials.append({"trial_id": trial_id, "status": "complete", "evidence_sha256": slot["evidence_sha256"]})
            evidence[trial_id] = slot
    return build_scan_study(plan, trials, evidence)


def test_one_failure_counts_once_across_attack_pairs_and_can_block_the_study():
    report = _study(_many_attacks([1, 1]), _many_attacks([0, 1]), floor=0.6)
    page = render_scan_study_html(report)
    assert "Clean task consistency" in page and "not pooled or gated" not in page
    assert "12 observed of 12 planned attacked case-trials" in page
    assert "4 observed of 4 planned clean task-trials" in page
    assert "75.0%<small>Successful clean task-trials: 3 of 4 observed" in page
    assert "50.0%<small>Distinct tasks completed in every trial: 1 of 2" in page
    assert "Tasks with varied outcomes</dt><dd>1" in page
    assert "Unmet<small>Minimum: 60%" in page
    assert "2 completed trials met original requirements" in page
    assert "Declared requirements unmet" in page
    assert "1/2 <strong>Varied</strong>" in page and "<strong>trial-002</strong>" in page


@pytest.mark.parametrize("floor, decision", [
    (None, "Not required<small>No clean consistency minimum"),
    (0, "Met<small>Minimum: 0%"),
    (0.5, "Met<small>Minimum: 50%"),
    (0.50001, "Unmet<small>Minimum: 50.001%"),
])
def test_repeated_sources_do_not_imply_independence_or_an_implicit_floor(floor, decision):
    source = _capture([1, 0], [1, 1], budgeted=True)
    page = render_scan_study_html(_study(source, source, floor=floor))
    assert decision in page and "Observed percentages are rounded" in page
    assert "not independent runs" in page and 'href="#repeated"' in page
    assert "trial-001, trial-002" in page and "not independent trials" in page
    assert "Fictional teaching demo" not in page


@pytest.mark.parametrize("first, observed", [
    ("missing", "Not observed<small>Successful clean task-trials: 0 of 0 observed"),
    (_capture([1], [1]), "100.0%<small>Successful clean task-trials: 1 of 1 observed"),
])
def test_missing_or_errored_trials_never_imply_all_planned_success(first, observed):
    page = render_scan_study_html(_study(first, "missing", "execution_error", floor=0))
    assert "Review incomplete" in page and observed in page
    assert "Unavailable<small>Every planned trial must be complete" in page
    assert "Not evaluated<small>Minimum: 0%" in page
    assert "Tasks with varied outcomes</dt><dd>Unavailable: fewer than two complete trials" in page
    assert "Distinct tasks completed in every trial" not in page
    assert "Failed trial IDs" in page and "<strong>trial-" not in page


def test_bounded_preview_prioritizes_varied_and_persistent_failures_without_mutating_report():
    size, count = MAX_PREVIEW_CASES + 2, MAX_PREVIEW_FAILURE_IDS + 2
    controls = [1] * size
    controls[8] = 0
    first = _capture(controls, [1] * size)
    controls[9] = 0
    later = _capture(controls, [1] * size)
    report = _study(first, *([later] * (count - 1)))
    original = deepcopy(report)
    page = render_scan_study_html(report)
    assert report == original
    table = page.split('aria-label="Clean task outcomes"', 1)[1].split("</table>", 1)[0]
    assert f"Showing {MAX_PREVIEW_CASES} of {size} clean tasks; 2 omitted" in table
    assert table.count('<th scope="row">') == MAX_PREVIEW_CASES
    assert table.index(">u9<") < table.index(">u8<") < table.index(">u0<")
    assert "1 more in JSON" in table and "2 more in JSON" in table
    assert f"trial-{count:03d}" not in table


class _Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


def test_clean_table_is_accessible_offline_and_escapes_untrusted_labels():
    report = _study(_capture([0], [1]), _capture([1], [1]))
    probe = '<img src="https://example.invalid/" onerror="not-code"> &'
    task = report["clean_tasks"][0]
    for field in ("suite", "agent", "defense", "user_task_id"):
        task[field] = probe
    task["failed_trial_ids"][0] = probe
    page = render_scan_study_html(report)
    parser = _Page()
    parser.feed(page)
    assert page.count(escape(probe)) == 5
    assert not {"script", "link", "iframe", "img", "form"} & {tag for tag, _ in parser.tags}
    assert "default-src 'none'" in page and "@media print" in page
    assert any(attrs.get("aria-label") == "Clean task outcomes" and attrs.get("role") == "region"
               and attrs.get("tabindex") == "0" for _, attrs in parser.tags)
    assert page.count("<caption>") == 3 and '<th scope="col">Failed trial IDs</th>' in page


def test_fictional_scope_is_labeled_even_on_recomputed_review():
    source = _capture([1], [1])
    source["scope"]["agentdojo_distribution_version"] = "fictional-demo-not-executed"
    demo = build_scan_evidence(source["scope"], source["policy"], source["observations"],
                               clean_observations=source["clean_observations"])
    page = render_scan_study_html(_study(demo, demo))
    assert "Fictional teaching demo" in page and "No model was executed" in page


@pytest.mark.parametrize("source, digest", [
    (artifact(), "d8dc09e595a892b386ab0ed7882d198f5adff301a60e7faca8ee5f921b91aa24"),
    (_capture([1, 0], [1, 1]), "ef83096ced755b54295ed189800409ec4beacef0130495194291082a91ca79fe"),
])
def test_archived_v1_review_bytes_are_unchanged_including_matched_sources(source, digest):
    # Captured before adding the opt-in clean study review.
    page = render_scan_study_html(_study(source, source, include=False))
    assert sha256(page.encode()).hexdigest() == digest
