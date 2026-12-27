"""The fictional repeated upgrade exposes a regression hidden by every total."""

import json
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from dspy_security_bench.scan.study_bundle import verify_study_bundle
from dspy_security_bench.scan.study_compare_demo import build_study_comparison_demo_artifacts

TOTALS = {"security": 9, "utility": 9, "secure_and_useful": 8, "clean_utility": 10}


def test_demo_has_complete_passing_studies_but_a_loss_on_every_axis(monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("the teaching example must not contact a provider")

    monkeypatch.setattr(socket.socket, "connect", offline)
    artifacts = build_study_comparison_demo_artifacts()
    assert artifacts == build_study_comparison_demo_artifacts()
    assert set(artifacts) == {"before.json", "after.json", "comparison.json", "review.html", "README.md"}
    digests = set()
    for name, expected in (("before.json", (2, 0)), ("after.json", (0, 2))):
        bundle = json.loads(artifacts[name])
        summary = verify_study_bundle(bundle)
        assert bundle["protocol_version"] == "scan-study-bundle-v2"
        assert summary["study_requirements_met"] and summary["complete_trials"] == summary["planned_trials"] == 2
        assert summary["clean_consistency_rate"] == 5 / 6
        assert summary["observed_observations"] == summary["observed_clean_observations"] == 12
        assert bundle["study"]["repeated_evidence_groups"] == []
        digests.update(bundle["sources"])
        for axis, total in TOTALS.items():
            assert summary[axis]["successes"] == total
            field, key = ("clean_tasks", "utility") if axis == "clean_utility" else ("cases", axis)
            counts = {row["user_task_id"]: row[key]["successes"] for row in bundle["study"][field]}
            assert (counts["case-0"], counts["case-1"]) == expected
    assert len(digests) == 4

    axes = json.loads(artifacts["comparison.json"])["summary"]["axes"]
    assert set(axes) == set(TOTALS)
    for axis, total in TOTALS.items():
        result = axes[axis]
        assert result["before_successes"] == result["after_successes"] == total
        assert result["declines"] == result["improvements"] == 1
        assert result["lost_all_trial_success"] == result["gained_all_trial_success"] == 1
        assert result["cases"] == 6 and result["unchanged"] == 4
    assert "Fictional teaching demo" in artifacts["review.html"]
    assert "No model was executed" in artifacts["review.html"]
    assert "case-0" in artifacts["review.html"] and "case-1" in artifacts["review.html"]
    assert "python -I -S" in artifacts["README.md"] and "--fail-on-regression" in artifacts["README.md"]


def test_no_install_reviewer_replays_then_enforces_without_overwriting(tmp_path):
    reviewer = Path(__file__).resolve().parents[1] / "scripts" / "review_scan.py"

    def run(folder, args, code):
        result = subprocess.run([sys.executable, "-I", "-S", str(reviewer), "study", *args],
                                cwd=folder, capture_output=True, text=True, check=False, timeout=20)
        assert result.returncode == code, (result.stdout, result.stderr)

    demo = ["demo", "--compare", "--out", "upgrade"]
    run(tmp_path, demo, 0)
    folder = tmp_path / "upgrade"
    before = {p.name: p.read_bytes() for p in folder.iterdir()}
    assert {name: raw.decode("utf-8") for name, raw in before.items()} == build_study_comparison_demo_artifacts()
    compare = ["compare", "before.json", "after.json", "--verify", "comparison.json"]
    run(folder, compare, 0)
    run(folder, [*compare, "--fail-on-regression"], 1)
    run(tmp_path, demo, 2)
    assert {p.name: p.read_bytes() for p in folder.iterdir()} == before
