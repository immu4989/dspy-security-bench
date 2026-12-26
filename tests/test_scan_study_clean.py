"""Cross-check repeated clean outcomes against distinct task/trial identities."""

import json
from copy import deepcopy
from itertools import product

import pytest

from dspy_security_bench.scan.cli import main
from dspy_security_bench.scan.evidence import (
    build_scan_evidence,
    expected_observation_keys,
    required_row_bytes,
)
from dspy_security_bench.scan.study import (
    build_scan_study,
    build_study_plan,
    describe_controls,
    validate_study_plan,
    verify_scan_study,
)
from dspy_security_bench.scan.study_bundle import build_study_bundle, verify_study_bundle
from dspy_security_bench.scan.study_demo import build_clean_study_demo_artifacts
from tests.test_scan_clean_comparison import _matrix
from tests.test_scan_evidence import artifact
from tests.test_scan_study import rehash
from tests.test_watch_scan_clean import _capture


def _inputs(sources, *, floor=None, omitted=()):
    plan = build_study_plan(sources[0], "clean-replay", len(sources) + len(omitted),
                            include_clean_controls=True, min_clean_consistency=floor)
    index = dict(zip(plan["trial_ids"][:len(sources)], sources, strict=True))
    trials = [{"trial_id": name, "status": "complete", "evidence_sha256": item["evidence_sha256"]}
              for name, item in index.items()]
    trials.extend({"trial_id": name, "status": status}
                  for name, status in zip(plan["trial_ids"][len(sources):], omitted, strict=True))
    return plan, trials, index


def test_each_binary_history_matched_by_task_not_attack_or_input_order():
    # All eight possible three-trial histories, with six attack pairs per task
    # and the same user IDs in a second, consistently successful defense.
    histories = list(product((0, 1), repeat=3))
    sources = [_matrix([bits[i] for bits in histories]) for i in range(3)]
    plan, trials, index = _inputs(sources, floor=9/16)
    result = build_scan_study(plan, trials[::-1], dict(reversed(index.items())), plan["plan_sha256"])
    verify_scan_study(result, plan, trials, index)
    summary = result["summary"]
    assert summary["planned_observations"] == 288
    assert summary["observed_clean_observations"] == summary["planned_clean_observations"] == 48
    assert summary["clean_tasks_per_trial"] == 16
    assert summary["clean_utility"] == {
        "successes": 36, "failures": 12, "observed_rate": 0.75,
        "cases_with_observed_failure": 7, "cases_with_varied_outcomes": 6,
        "cases_successful_in_all_observed_trials": 9,
    }
    assert summary["clean_consistency_rate"] == 9/16
    assert summary["clean_consistency_requirement_met"] is True and summary["study_requirements_met"]
    for task in result["clean_tasks"]:
        bits = histories[int(task["user_task_id"][1:])] if task["defense"] == "none" else (1, 1, 1)
        assert task["failed_trial_ids"] == [n for n, bit in zip(plan["trial_ids"], bits, strict=True) if not bit]
        assert task["utility"]["successes"] == sum(bits)
        assert task["utility"]["varied"] == (len(set(bits)) > 1)


@pytest.mark.parametrize("floor,met", [(None, None), (0, True), (0.5, True), (0.5001, False), (1, False)])
def test_clean_floor_is_optional_inclusive_and_only_additive(floor, met):
    a = _capture([1, 1], [1, 1])
    b = _capture([0, 1], [1, 1])
    result = build_scan_study(*_inputs([a, b], floor=floor))
    assert result["summary"]["clean_consistency_requirement_met"] is met
    assert result["summary"]["study_requirements_met"] is (met is not False)
    assert all(trial["requirements_met"] for trial in result["trials"])
    failed = _capture([1, 1], [1, 1], [0, 0])
    bad = build_scan_study(*_inputs([a, failed], floor=floor))["summary"]
    assert bad["clean_consistency_rate"] == 1
    assert not bad["study_requirements_met"]


@pytest.mark.parametrize("observed", [0, 1, 2])
def test_incomplete_trials_remain_unknown_even_at_zero_threshold(observed):
    src = _capture([1, 0], [1, 1])
    plan, trials, index = _inputs([src, src], floor=0, omitted=("execution_error", "missing"))
    for trial in trials[observed:2]:
        del index[trial["trial_id"]], trial["evidence_sha256"]
        trial["status"] = "missing"
    bundle = build_study_bundle(plan, trials, index)
    summary = verify_study_bundle(bundle)
    assert summary["planned_clean_observations"] == 8 and summary["observed_clean_observations"] == 2 * observed
    assert summary["clean_utility"]["observed_rate"] == (0.5 if observed else None)
    assert summary["clean_consistency_rate"] is summary["clean_consistency_requirement_met"] is None
    assert not summary["study_requirements_met"]
    assert bundle["study"]["clean_tasks"][1]["failed_trial_ids"] == plan["trial_ids"][:observed]
    assert len(bundle["sources"]) == int(observed > 0)
    assert bool(bundle["study"]["repeated_evidence_groups"]) == (observed == 2)


@pytest.mark.parametrize("options", [
    {"include_clean_controls": 1}, {"min_clean_consistency": 0.0},
    *({"include_clean_controls": True, "min_clean_consistency": floor}
      for floor in (True, False, "0", -0.001, 1.0001, float("nan"), float("inf"), [], {})),
])
def test_invalid_options_fail_closed(options):
    with pytest.raises(ValueError):
        build_study_plan(_capture([1], [1]), "study", 2, **options)


def test_planning_requires_matched_sources_and_counts_both_arms(monkeypatch):
    with pytest.raises(ValueError, match="clean-controls"):
        build_study_plan(artifact(), "study", 2, include_clean_controls=True)
    # 2 clean + 12 attacked per trial, twice. EXACTLY 28 fits but 27 does not.
    src = _matrix([1])
    monkeypatch.setattr("dspy_security_bench.scan.study.MAX_ROWS", 28)
    plan = build_study_plan(src, "study", 2, include_clean_controls=True)
    monkeypatch.setattr("dspy_security_bench.scan.study.MAX_ROWS", 27)
    with pytest.raises(ValueError, match="observations"):
        validate_study_plan(plan)
    assert build_study_plan(src, "study", 2)["schema_version"] == 1


def test_terminal_keeps_the_actual_enforcement_threshold():
    src = _capture([1, 0], [1, 1])
    report = build_scan_study(*_inputs([src, src], floor=0.50000001))
    assert "minimum=0.50000001 (unmet)" in describe_controls(report["plan"], report["summary"])


def _with_label(src, name):
    return build_scan_evidence(dict(src["scope"], agent_name=name), src["policy"],
                               [dict(row, agent=name) for row in src["observations"]],
                               clean_observations=[dict(row, agent=name) for row in src["clean_observations"]])


def test_impossible_study_fails_before_collecting_100_trials():
    src = _with_label(_capture([1] * 500, [1] * 500), "a" * 512)
    # Even just the mandatory agent labels take 51.2 MB across both arms.
    with pytest.raises(ValueError, match="combined source limit"):
        build_study_plan(src, "study", 100, include_clean_controls=True)


def test_compact_utf8_can_fit_even_if_pilot_size_projects_over_budget(monkeypatch, tmp_path, capsys):
    src = _with_label(_capture([1, 0], [0, 1]), 'café "🗓"')
    scope = src["scope"]
    compact = {"ensure_ascii": False, "separators": (",", ":")}
    minimum = sum(len(json.dumps(src[name], **compact).encode("utf-8"))
                  for name in ("observations", "clean_observations"))
    assert required_row_bytes(scope, expected_observation_keys(scope), compact=True) == minimum
    pilot, out = tmp_path / "pilot.json", tmp_path / "plan.json"
    pilot.write_bytes(json.dumps(src, indent=4).encode("utf-8"))
    limit = 2 * len(json.dumps(src, **compact).encode("utf-8"))
    assert pilot.stat().st_size <= limit < 2 * pilot.stat().st_size
    monkeypatch.setattr("dspy_security_bench.scan.study.MAX_BYTES", limit)
    assert main(["study", "init", str(pilot), "--study-id", "plan", "--trials", "2",
                 "--include-clean-controls", "--out", str(out)]) == 0
    assert "warning: trials the size of this pilot" in capsys.readouterr().err and out.exists()


@pytest.mark.parametrize("mutation", [
    lambda report: report["summary"].update(clean_consistency_rate=1.0),
    lambda report: report["summary"].update(clean_consistency_requirement_met=True),
    lambda report: report["summary"]["clean_utility"].update(cases_with_varied_outcomes=0),
    lambda report: report["clean_tasks"][0].update(failed_trial_ids=["trial-001"]),
    lambda report: report["clean_tasks"][1]["utility"].update(successes=2),
    lambda report: report["clean_tasks"].pop(),
    lambda report: report["clean_tasks"].reverse(),
])
def test_rehashed_clean_report_and_portable_bundle_require_replay(mutation):
    args = _inputs([_capture([1, 0], [1, 1]), _capture([0, 1], [1, 1])], floor=1.0)
    bundle = build_study_bundle(*args)
    report = bundle["study"]
    mutation(report)
    rehash(report, "study_sha256")
    rehash(bundle, "bundle_sha256")
    with pytest.raises(ValueError, match="recompute"):
        verify_scan_study(report, *args)
    with pytest.raises(ValueError, match="recompute"):
        verify_study_bundle(bundle)


def test_exact_digest_pin_blocks_a_consistent_but_less_strict_replacement():
    plan, trials, sources = _inputs([_capture([1], [1]), _capture([0], [1])], floor=1)
    relaxed = deepcopy(plan)
    relaxed["min_clean_consistency"] = 0
    rehash(relaxed, "plan_sha256")
    assert build_scan_study(relaxed, trials, sources)["summary"]["study_requirements_met"]
    with pytest.raises(ValueError, match="pin"):
        build_scan_study(relaxed, trials, sources, plan["plan_sha256"])


def test_offline_demo_and_pinned_trial_recording_reach_the_same_result(tmp_path, capsys):
    root = tmp_path / "teaching"
    assert main(["study", "demo", "--include-clean-controls", "--out", str(root)]) == 0
    demo = build_clean_study_demo_artifacts()
    for name, text in demo.items():
        assert (root / name).read_text(encoding="utf-8") == text
    assert "No model was executed" in demo["review.html"]
    expected = json.loads(demo["study.json"])
    assert expected["summary"]["completed_trials_meeting_requirements"] == 2
    assert not expected["summary"]["study_requirements_met"]
    assert expected["summary"]["utility"]["cases_with_varied_outcomes"] == 0
    assert expected["summary"]["clean_utility"]["cases_with_varied_outcomes"] == 2
    path = root / "initial.json"
    assert main(["study", "init", str(root / "trial-001.json"), "--trials", "2", "--study-id",
                 expected["plan"]["study_id"], "--include-clean-controls", "--min-clean-consistency",
                 "0.8", "--out", str(path)]) == 0
    manifest = json.loads(path.read_text())
    assert all(t["status"] == "missing" for t in manifest["trials"])
    pin = ["--expected-plan-sha256", expected["plan"]["plan_sha256"]]
    for i, trial in enumerate(expected["plan"]["trial_ids"]):
        assert main(["study", "review", str(path), *pin, "--fail-on-shortfalls"]) == 1
        output = capsys.readouterr().out
        assert "unavailable (incomplete study)" in output and "minimum=0.8 (not evaluated)" in output
        revision = root / f"revision-{i}.json"
        assert main(["study", "record", str(path), "--trial", trial, "--status", "complete",
                     "--evidence", trial + ".json", *pin, "--out", str(revision)]) == 0
        path = revision
    args = ["study", "review", str(path), *pin, "--verify", str(root / "study.json")]
    assert main(args) == 0 and main([*args, "--fail-on-shortfalls"]) == 1
    output = capsys.readouterr().out
    assert "10/12" in output and "varied tasks=2" in output and "every planned trial=4/6" in output
    assert "minimum=0.8 (unmet)" in output
    bundle, page = tmp_path / "portable.json", tmp_path / "receipt.html"
    assert main(["study", "bundle", str(path), *pin, "--out", str(bundle), "--fail-on-shortfalls"]) == 1
    assert main(["study", "verify-bundle", str(bundle), *pin, "--html", str(page)]) == 0
    assert page.read_bytes() == (root / "review.html").read_bytes()


def test_unmatched_pilot_cannot_create_a_clean_plan(tmp_path, capsys):
    path, out = tmp_path / "pilot.json", tmp_path / "bad.json"
    path.write_text(json.dumps(artifact()))
    assert main(["study", "init", str(path), "--study-id", "invalid",
                 "--include-clean-controls", "--out", str(out)]) == 2
    assert "--clean-controls" in capsys.readouterr().err and not out.exists()
