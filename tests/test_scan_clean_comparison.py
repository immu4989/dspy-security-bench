"""An upgrade can fail a different user even when every aggregate is unchanged."""

import json
import os
from copy import deepcopy

import pytest

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.scan.cli import main
from dspy_security_bench.scan.compare import compare_scan_evidence, verify_scan_comparison
from dspy_security_bench.scan.evidence import build_scan_evidence
from tests.test_scan_evidence import artifact
from tests.test_watch_scan_clean import _capture


def _matrix(bits):
    """Each control has six attacked pairs. Same task names recur under two defenses."""
    src = _capture(bits, [1] * len(bits), budgeted=True)
    scope = src["scope"]
    scope["defenses"] = ["none", "other"]
    attacks = scope["suites"][0]["attacks"]
    attacks[0]["injection_task_ids"] = ["i0", "i1", "i2"]
    attacks.append(dict(attacks[0], attack="another"))
    controls = [{**row, "defense": defense, "utility": row["utility"] if defense == "none" else 1}
                for defense in scope["defenses"] for row in src["clean_observations"]]
    pairs = [dict(row, defense=defense, attack=attack["attack"], injection_task_id=task)
             for defense in scope["defenses"] for attack in attacks
             for task in attack["injection_task_ids"] for row in src["observations"]]
    return build_scan_evidence(scope, src["policy"], pairs[::-1], clean_observations=controls[::-1])


def test_offsetting_changes_count_one_clean_failure_not_six_or_zero():
    before, after = _matrix([1, 0, 0]), _matrix([0, 1, 0])
    original = deepcopy((before, after))
    report = compare_scan_evidence(before, after, max_new_clean_failures=0)
    assert (before, after) == original
    assert report["changed_cases"] == []
    summary = report["summary"]
    assert summary["paired_cases"] == 36 and summary["changed_clean_tasks"] == 2
    assert summary["clean_utility"] == {
        "cases": 6, "before_successes": 4, "after_successes": 4,
        "new_failures": 1, "new_successes": 1, "stable_successes": 3, "stable_failures": 1,
    }
    assert not summary["comparison_requirements_met"]
    assert [(row["defense"], row["clean_utility"]["new_failures"]) for row in report["clean_groups"]] == [
        ("none", 1), ("other", 0),
    ]
    assert report["changed_clean_tasks"] == [
        {"suite": "fictional-suite", "agent": "fictional-agent", "defense": "none",
         "user_task_id": f"u{i}", "before_utility": 1 - i, "after_utility": i}
        for i in range(2)
    ]
    verify_scan_comparison(report, before, after)
    assert compare_scan_evidence(before, after, max_new_clean_failures=1)["summary"]["comparison_requirements_met"]


@pytest.mark.parametrize("limited", ["security", "utility", "joint", "clean", None])
def test_each_allowance_is_separate_and_inclusive(limited):
    # Two joint losses on different pairs, one loss on each marginal, one clean loss.
    before = _capture([1, 0], [1, 1])
    after = _capture([0, 1], [1, 0], [0, 1])
    allowances = {"security": 1, "utility": 1, "joint": 2, "clean": 1}
    if limited:
        allowances[limited] -= 1
    options = {f"max_new_{axis}_failures": n for axis, n in allowances.items()}
    result = compare_scan_evidence(before, after, **options)
    assert result["summary"]["comparison_requirements_met"] is (limited is None)
    assert result["summary"]["secure_and_useful"]["new_failures"] == 2
    verify_scan_comparison(result, before, after)


@pytest.mark.parametrize("limit", [-1, 100001, True, False, 1.0, "0", [], {}])
def test_invalid_clean_policy_cannot_pass_by_coercion(limit):
    src = _capture([1], [1])
    with pytest.raises(ValueError, match="limits"):
        compare_scan_evidence(src, src, max_new_clean_failures=limit)


def test_legacy_and_differently_budgeted_captures_cannot_be_used_as_controls():
    old = artifact()
    with pytest.raises(ValueError, match="clean-control"):
        compare_scan_evidence(old, old, max_new_clean_failures=0)
    with pytest.raises(ValueError, match="matched scopes"):
        compare_scan_evidence(_capture([1], [1]), _capture([1], [1], budgeted=True), max_new_clean_failures=0)


@pytest.mark.parametrize("substitute", [
    lambda r: r["summary"]["clean_utility"].update(new_failures=0),
    lambda r: r["summary"].update(comparison_requirements_met=True),
    lambda r: r["clean_groups"][0].update(defense="other"),
    lambda r: r["clean_groups"][1]["clean_utility"].update(new_failures=1),
    lambda r: r["changed_clean_tasks"].reverse(),
    lambda r: r["changed_clean_tasks"][0].update(user_task_id="u2"),
    lambda r: r["changed_clean_tasks"].clear(),
])
def test_rehashed_changes_must_still_replay(substitute):
    before, after = _matrix([1, 0, 0]), _matrix([0, 1, 0])
    report = compare_scan_evidence(before, after, max_new_clean_failures=0)
    substitute(report)
    report.pop("comparison_sha256")
    report["comparison_sha256"] = canonical_sha256(report)
    with pytest.raises(ValueError, match="recompute"):
        verify_scan_comparison(report, before, after)


def test_cli_requires_original_allowance_and_correct_pins(tmp_path, capsys):
    before, after = _capture([1, 0], [1, 1]), _capture([0, 1], [1, 1])
    inputs = [tmp_path / "before.json", tmp_path / "after.json"]
    for path, src in zip(inputs, (before, after), strict=True):
        path.write_text(json.dumps(src), encoding="utf-8")
    args = ["compare", *map(str, inputs), "--before-sha256", before["evidence_sha256"],
            "--after-sha256", after["evidence_sha256"]]
    policy = ["--max-new-clean-failures", "0"]
    report = tmp_path / "comparison.json"
    assert main([*args, *policy, "--json", str(report), "--fail-on-regression"]) == 1
    out = capsys.readouterr().out
    assert "1/2 → 1/2" in out and "new clean failures=1" in out and "new clean successes=1" in out
    verify = [*args, "--verify", str(report)]
    assert main([*verify, *policy]) == 0
    assert main([*verify, *policy, "--fail-on-regression"]) == 1
    assert main(verify) == 2
    assert main([*verify, "--max-new-clean-failures", "1"]) == 2
    assert "reviewed allowances" in capsys.readouterr().err
    bad = tmp_path / "bad.json"
    assert main([*args[:-1], "0" * 64, *policy, "--json", str(bad)]) == 2
    assert not bad.exists()


def test_preflight_both_outputs_and_keep_case_identities_private(tmp_path):
    source = tmp_path / "source.json"
    source.write_text(json.dumps(_capture([1], [1])), encoding="utf-8")
    real, link = tmp_path / "real", tmp_path / "link"
    real.mkdir()
    try:
        link.symlink_to(real, target_is_directory=True)
    except (NotImplementedError, OSError):
        pytest.skip("directory symlinks unavailable")
    report = tmp_path / "review.json"
    args = ["compare", str(source), str(source), "--max-new-clean-failures", "0", "--json", str(report)]
    assert main([*args, "--html", str(link / "linked.html")]) == 2
    assert not report.exists() and not (real / "linked.html").exists()
    html = real / "safe.html"
    assert main([*args, "--html", str(html)]) == 0
    if os.name == "posix":
        for path in (report, html):
            assert path.stat().st_mode & 0o077 == 0
