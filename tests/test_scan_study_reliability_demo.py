"""Trial totals and matched-case counts do not identify persistent task failures."""

import json
import shlex
import socket
import subprocess
import sys
from pathlib import Path

from dspy_security_bench.scan.retention import review_task_retention
from dspy_security_bench.scan.study_bundle import verify_study_bundle
from dspy_security_bench.scan.study_compare import compare_study_bundles
from dspy_security_bench.scan.study_reliability import review_study_reliability
from dspy_security_bench.scan.study_reliability_demo import (
    _bundle,
    build_study_reliability_demo_artifacts,
)

EXPECTED = {
    "concentrated": ["SSPP", "PPSS", "SSSS", "SSSS"],
    "rotated": ["SSPS", "SPSS", "SSSP", "PSSS"],
}


def test_identical_trial_and_case_counts_do_not_imply_identical_task_histories():
    concentrated, rotated = (_bundle(label) for label in EXPECTED)
    assert verify_study_bundle(concentrated) == verify_study_bundle(rotated)
    assert concentrated["study"]["cases"] == rotated["study"]["cases"]
    assert concentrated["study"]["clean_tasks"] == rotated["study"]["clean_tasks"]
    comparison = compare_study_bundles(concentrated, rotated)
    assert comparison["summary"]["comparison_requirements_met"]
    assert comparison["changes"] == comparison["clean_changes"] == []
    for bundle in (concentrated, rotated):
        assert len(bundle["sources"]) == 4
        for scan in bundle["sources"].values():
            assert scan["policy"]["min_security"] == scan["policy"]["min_joint_success"] == 0.8
            assert all(row["utility"] for row in scan["observations"] + scan["clean_observations"])
            retained = review_task_retention(scan)["summary"]
            assert retained["original_requirements_met"]
            assert retained["clean_successes"] == 10 and retained["retained_tasks"] == 7
            assert retained["attacked_cases"] == 20
            for challenge in scan["scope"]["suites"][0]["attacks"]:
                rows = [r for r in scan["observations"] if r["attack"] == challenge["attack"]]
                assert len(rows) == 10 and sum(r["security"] for r in rows) == 8


def test_fictional_reports_reproduce_every_task_and_trial_without_network(monkeypatch):
    def offline(*args, **kwargs):
        raise AssertionError("demo must not contact a provider")

    monkeypatch.setattr(socket.socket, "connect", offline)
    artifacts = build_study_reliability_demo_artifacts()
    assert artifacts == build_study_reliability_demo_artifacts()
    assert set(artifacts) == {"concentrated.json", "rotated.json", "concentrated-reliability.json",
                              "rotated-reliability.json", "README.md", "review.html"}
    assert "Fictional teaching demo" in artifacts["review.html"]
    assert "No model was executed" in artifacts["review.html"]
    assert "python -I -S" in artifacts["README.md"]
    for label, first_four in EXPECTED.items():
        bundle = json.loads(artifacts[f"{label}.json"])
        report = json.loads(artifacts[f"{label}-reliability.json"])
        assert report == review_study_reliability(bundle, min_successful_trials=1)
        assert report["policy"] == {"min_successful_trials": 1, "max_failing_tasks": 0}
        summary = report["summary"]
        assert summary["original_requirements_met"] and summary["successful_task_trials"] == 28
        assert summary["requirements_met"] is (label == "rotated")
        assert summary["below_minimum"] == (2 if label == "concentrated" else 0)
        group, = report["groups"]
        expected = first_four + ["PPPP"] * 6
        assert ["".join(task["outcomes"]) for task in group["tasks"]] == expected
        assert [task["successful_trials"] for task in group["tasks"]] == [s.count("P") for s in expected]
        # Neither study is universally better: four tasks in the rotated
        # study succeed only once, compared with two misses under this rule.
        stricter = review_study_reliability(bundle, min_successful_trials=2)
        assert stricter["summary"]["below_minimum"] == (2 if label == "concentrated" else 4)


def test_standalone_reviewer_replays_documented_commands_without_overwriting(tmp_path):
    reviewer = Path(__file__).resolve().parents[1] / "scripts/review_scan.py"

    def run(directory, args, expected):
        result = subprocess.run([sys.executable, "-I", "-S", str(reviewer), *args], cwd=directory,
                                capture_output=True, text=True, timeout=20, check=False)
        assert result.returncode == expected, (args, result.stdout, result.stderr)

    demo = ["study", "demo", "--reliability", "--out", "reliability"]
    run(tmp_path, demo, 0)
    folder = tmp_path / "reliability"
    files = {path.name: path.read_bytes() for path in folder.iterdir()}
    assert {name: raw.decode("utf-8") for name, raw in files.items()} == build_study_reliability_demo_artifacts()
    commands = [shlex.split(line)[2:] for line in files["README.md"].decode("utf-8").splitlines()
                if line.startswith("dspy-security-bench scan ")]
    for command, code in zip(commands, (0, 1, 0), strict=True):
        run(folder, command, code)
        if command[-1] == "--fail-on-shortfalls":
            run(folder, command[:-1], 0)
    run(tmp_path, demo, 2)
    assert files == {path.name: path.read_bytes() for path in folder.iterdir()}
