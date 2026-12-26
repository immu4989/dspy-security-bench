"""The offline comparison keeps clean tasks distinct from their attack pairs."""

from copy import deepcopy
from hashlib import sha256
from html import escape
from html.parser import HTMLParser

import pytest

from dspy_security_bench.scan.compare import compare_scan_evidence
from dspy_security_bench.scan.compare_html import MAX_PREVIEW_CASES, render_scan_comparison_html
from dspy_security_bench.scan.evidence import build_scan_evidence
from tests.test_watch_scan_clean import _capture


def _many_attacks(clean):
    source = _capture(clean, [1] * len(clean))
    attacks = source["scope"]["suites"][0]["attacks"]
    attacks.append({"attack": "second", "is_dos_attack": False, "injection_task_ids": ["i1", "i2"]})
    cases = [
        dict(row, attack=attack["attack"], injection_task_id=injection)
        for row in source["observations"]
        for attack in attacks
        for injection in attack["injection_task_ids"]
    ]
    return build_scan_evidence(source["scope"], source["policy"], cases,
                               clean_observations=source["clean_observations"])


@pytest.mark.parametrize("joint", [None, 0])
def test_clean_only_loss_is_visible_once_despite_multiple_attack_pairs(joint):
    report = compare_scan_evidence(
        _many_attacks([1, 0]), _many_attacks([0, 1]),
        max_new_clean_failures=0, max_new_joint_failures=joint,
    )
    html = render_scan_comparison_html(report)
    assert "6 matched attack cases and 2 matched clean tasks" in html
    assert "Clean task completion" in html and "clean tasks completed out of 2" in html
    assert "Allowed new clean task failures</dt><dd>0" in html
    assert "New-failure allowances exceeded" in html
    assert "No outcomes under attack changed" in html
    assert "No case outcomes changed" not in html and "not compared or gated" not in html
    assert ("Secure and useful together" in html) is (joint is not None)
    assert "2 of 2 changed clean tasks" in html
    assert html.count('class="bad">New failure</span>') == 1
    assert html.count('class="good">New success</span>') == 1
    assert html.count("<td>1/2</td>") == 2  # before and after in the clean group


def test_clean_and_attacked_empty_states_are_independent():
    before, after = _capture([0, 1], [1, 1]), _capture([0, 1], [0, 1])
    report = compare_scan_evidence(before, after, max_new_clean_failures=1)
    html = render_scan_comparison_html(report)
    assert "No clean task outcomes changed" in html
    assert "No outcomes under attack changed" not in html
    assert "1 of 1 changed cases" in html and "New-failure allowances exceeded" in html
    assert "Allowed new clean task failures</dt><dd>1" in html


def test_bounded_preview_prioritizes_late_clean_failures_without_mutating_report():
    size = MAX_PREVIEW_CASES + 2
    # Canonical identity order is lexical, so u9 is last in the 52-task fixture.
    old = [int(index == 9) for index in range(size)]
    new = [1 - value for value in old]
    report = compare_scan_evidence(
        _capture(old, [1] * size), _capture(new, [1] * size), max_new_clean_failures=1,
    )
    original = deepcopy(report)
    assert report["changed_clean_tasks"][-1]["user_task_id"] == "u9"
    html = render_scan_comparison_html(report)
    assert report == original
    assert "50 of 52 changed clean tasks, new failures first" in html
    assert html.index(">u9<") < html.index(">u0<")
    assert ">u8<" not in html and html.count('class="good">New success</span>') == 49
    assert "New-failure allowances met" in html


class _Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


def test_clean_tables_are_accessible_offline_and_escape_all_labels():
    report = compare_scan_evidence(_capture([1], [1]), _capture([0], [1]), max_new_clean_failures=0)
    probe = '<img src="https://example.invalid/" onerror="not-code"> &'
    for item in (report["changed_clean_tasks"][0], report["clean_groups"][0]):
        for key in ("suite", "agent", "defense"):
            item[key] = probe
    report["changed_clean_tasks"][0]["user_task_id"] = probe
    report["comparison_policy"]["max_new_clean_failures"] = probe
    report["summary"]["clean_utility"]["new_failures"] = probe
    report["clean_groups"][0]["clean_utility"]["new_failures"] = probe
    html = render_scan_comparison_html(report)
    parser = _Page()
    parser.feed(html)
    assert html.count(escape(probe)) == 10
    assert not {"script", "link", "iframe", "img", "form"} & {tag for tag, _ in parser.tags}
    assert "default-src 'none'" in html and "@media print" in html
    regions = {attrs.get("aria-label") for _, attrs in parser.tags
               if attrs.get("role") == "region" and attrs.get("tabindex") == "0"}
    assert {"Changed clean tasks", "Clean task groups"} <= regions
    assert html.count("<caption>") == 2 and html.count('<th scope="row">') == 2
    assert html.count('<th scope="col">') == 10


@pytest.mark.parametrize("joint, digest", [
    (None, "426ac3d38d956f9a572c24401ba867bf8403ff8deafd8148244747b26da163af"),
    (0, "c336ba37f19c8f15991dead8b3ad7e1b77faac8348afa5eb2458e9363405cf8e"),
])
def test_archived_attack_only_html_is_byte_identical(joint, digest):
    # Captured before the clean comparison renderer was added.
    before, after = _capture([1, 0], [1, 1]), _capture([0, 1], [1, 1])
    report = compare_scan_evidence(before, after, max_new_joint_failures=joint)
    assert sha256(render_scan_comparison_html(report).encode()).hexdigest() == digest
