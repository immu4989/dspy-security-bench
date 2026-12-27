"""The original scan gate and the offline retention decision have different units."""

import json
from hashlib import sha256
from html import escape

import pytest

from dspy_security_bench.scan.demo import build_demo_artifacts
from dspy_security_bench.scan.evidence import build_scan_evidence, verify_scan_evidence
from dspy_security_bench.scan.evidence_html import render_verified_scan_html
from dspy_security_bench.scan.outcomes import PairCounts
from dspy_security_bench.scan.retention import review_task_retention
from tests.test_scan_clean_comparison import _matrix
from tests.test_scan_verify_html import _export, _text
from tests.test_watch_scan_clean import _capture


def _section(page):
    return page.split('<section id="task-retention">', 1)[1].split("</section>", 1)[0]


def test_original_pass_cannot_hide_offline_shortfall(tmp_path):
    source = _capture([1, 1], [0, 1])
    page = _export(tmp_path, source, "--max-unretained-tasks", "0", "--fail-on-shortfalls", expected=1)
    header = _text(page.split("</header>", 1)[0])
    assert "Original scan: Requirements met" in header
    assert "Offline task retention: Requirements unmet" in header
    section = _text(_section(page))
    assert "every recorded challenge: 1/2" in section
    assert "Minimum clean successes: 1. Maximum unretained tasks: 0." in section
    assert "Groups over limit: 1" in section and "Over loss limit" in section
    assert "Completion alone: 1" in section
    assert review_task_retention(source, max_unretained_tasks=0)["retention_sha256"] in page


def test_minimum_only_does_not_change_original_security_failure(tmp_path):
    source = _capture([1], [1], [0])
    page = _export(tmp_path, source, "--min-clean-successes", "1", "--fail-on-shortfalls", expected=1)
    header = _text(page.split("</header>", 1)[0])
    assert "Original scan: Requirements unmet" in header
    assert "Offline task retention: Requirements met" in header
    section = _text(_section(page))
    assert "Maximum unretained tasks: not set" in section and "Groups over limit" not in section
    assert "every recorded challenge: 0/1" in section and "security alone: 1" in section


@pytest.mark.parametrize("options,status", [((), 0), (("--max-unretained-tasks", "20"), 1)])
def test_all_refusals_have_no_estimate_even_with_a_large_allowance(tmp_path, options, status):
    page = _export(tmp_path, _capture([0, 0], [0, 0]), *options, "--fail-on-shortfalls", expected=status)
    section = _text(_section(page))
    assert "Groups without eligible tasks: 1/1" in section
    assert section.count("Unavailable (no eligible tasks)") == 2 and "0/0" not in section
    assert "Unretained tasks" not in section
    if options:
        assert "Below clean minimum" in section and "Requirements unmet" in section
    else:
        assert "Offline task retention: Descriptive only" in page
        assert "No offline task retention requirements" in section


def test_loss_table_resolves_one_based_scope_labels_and_distinct_challenges(tmp_path):
    source = _matrix([1, 1, 1])
    scope = source["scope"]
    suite = scope["suites"][0]
    label = '<img src="synthetic"> & task'
    suite["suite"] = "Suite <1>"
    suite["user_task_ids"] = ["u2", label, "u0"]
    scope["defenses"] = ["Other & defense", "none"]
    for row in source["observations"] + source["clean_observations"]:
        row["suite"] = suite["suite"]
        if row["defense"] == "other":
            row["defense"] = scope["defenses"][0]
        if row["user_task_id"] == "u1":
            row["user_task_id"] = label
        if row["defense"] == "none" or row["user_task_id"] != label or row.get("attack") != "direct":
            continue
        if row["injection_task_id"] == "i0":
            row.update(security=0, injection_succeeded=1)
        if row["injection_task_id"] == "i1":
            row["utility"] = 0
    source = build_scan_evidence(scope, source["policy"], source["observations"],
                                 clean_observations=source["clean_observations"])
    path = tmp_path / "losses.json"
    page = _export(tmp_path, source, "--retention-json", str(path))
    section = _section(page)
    assert "every recorded challenge: 5/6" in _text(section)
    assert "Both: 1. The two failures can occur on different challenges." in _text(section)
    assert "<img" not in page and "default-src 'none'" in page
    table = section.split("<h3>Unretained tasks</h3>", 1)[1]
    assert _text(table).endswith("Suite &lt;1&gt; · Other &amp; defense · " + escape(label) + " 1 1 2")
    review = json.loads(path.read_bytes())
    assert label not in json.dumps(review)
    assert review["groups"][0]["lost_user_tasks"][0]["task_index"] == 2


def test_group_and_task_previews_are_globally_bounded_and_shortfalls_first(tmp_path):
    base = _capture([1, 1], [0, 1])
    scope = base["scope"]
    scope["suites"] = [dict(scope["suites"][0], suite=name) for name in ("left", "right")]
    scope["defenses"] = [f"group-{i:02}" for i in range(26)]
    clean, attacked = [], []
    for suite in ("left", "right"):
        for defense in scope["defenses"]:
            # The final two groups alone violate the coverage and loss limits respectively.
            eligible = (suite, defense) != ("right", "group-24")
            lost_both = (suite, defense) == ("right", "group-25")
            clean.extend(dict(row, suite=suite, defense=defense, utility=int(eligible))
                         for row in base["clean_observations"])
            attacked.extend(dict(row, suite=suite, defense=defense, utility=0 if lost_both else row["utility"])
                            for row in base["observations"])
    source = build_scan_evidence(scope, base["policy"], attacked, clean_observations=clean)
    page = _export(tmp_path, source, "--max-unretained-tasks", "1")
    groups, losses = _section(page).split("<h3>Unretained tasks</h3>")
    assert "Showing 50 of 52 groups" in groups and "Showing 50 of 52 unretained tasks" in losses
    assert groups.count('scope="row"') == losses.count('scope="row"') == 50
    assert _text(groups).index("Below clean minimum") < _text(groups).index("Over loss limit") < _text(groups).index("left")
    assert _text(losses).index("right · group-25 · u1") < _text(losses).index("left")


def test_reject_retention_review_from_another_capture():
    source = _capture([1], [1])
    review = review_task_retention(_capture([1], [0]))
    with pytest.raises(ValueError, match="does not belong"):
        render_verified_scan_html(source, verify_scan_evidence(source), PairCounts.from_rows(source["observations"]),
                                  pinned=False, retention=review)


@pytest.mark.parametrize("policy,digest", [
    ({}, "b7eb8fed1eef32ccbeeb3a2b900941746fc16edb1e7451d5cde2e666cdc13ca6"),
    ({"min_utility": 0.8}, "44d4472d342d53fd2652339ba4fe9c6436f6b2d75902cf699bce550b57b951cd"),
    ({"min_joint_success": 0.8}, "7f59aa6534e4eb669a379cfbe99b7f5e2c474b9e3f3deb31f7135fc2be77bda0"),
])
def test_pre_retention_v1_to_v3_html_bytes_are_unchanged(tmp_path, policy, digest):
    demo = json.loads(build_demo_artifacts()["before.json"])
    source = build_scan_evidence(demo["scope"], {**demo["policy"], **policy}, demo["observations"])
    assert sha256(_export(tmp_path, source).encode()).hexdigest() == digest
