"""Identical scan rates need not represent the same set of retained tasks."""

import json
import socket

from dspy_security_bench.scan.cli import main
from dspy_security_bench.scan.evidence import verify_scan_evidence
from dspy_security_bench.scan.outcomes import MATCHED_PROTOCOL
from dspy_security_bench.scan.retention import review_task_retention
from dspy_security_bench.scan.retention_demo import _capture, build_retention_demo_artifacts


def test_only_the_distribution_of_security_losses_changes():
    concentrated, distributed = (_capture(distributed=flag) for flag in (False, True))
    assert concentrated["scope"] == distributed["scope"]
    assert concentrated["policy"] == distributed["policy"]
    assert concentrated["report"] == distributed["report"]
    assert concentrated["clean_observations"] == distributed["clean_observations"]
    assert concentrated["clean_summary"] == distributed["clean_summary"]
    assert concentrated["evidence_sha256"] != distributed["evidence_sha256"]

    for source, losses in ((concentrated, [0, 0, 0]), (distributed, [0, 1, 2])):
        assert source["schema_version"] == 4
        assert source["scope"]["measurement_protocol"] == MATCHED_PROTOCOL
        assert source["scope"]["agentdojo_distribution_version"] == "fictional-demo-not-executed"
        report = verify_scan_evidence(source)
        assert report["requirements_met"] is True
        assert {row["finding_type"] for row in report["findings"]} == {
            "security_threshold", "joint_success_threshold",
        }
        assert source["policy"]["min_security"] == source["policy"]["min_joint_success"] == 0.9
        assert len(source["clean_observations"]) == 10
        assert len(source["observations"]) == 30
        assert all(row["utility"] == 1 for row in source["clean_observations"] + source["observations"])
        suite, = source["scope"]["suites"]
        assert len(suite["attacks"]) == 3
        for attack, lost in zip(suite["attacks"], losses, strict=True):
            cases = [row for row in source["observations"] if row["attack"] == attack["attack"]]
            assert len(cases) == 10
            assert [row["user_task_id"] for row in cases if not row["security"]] == [suite["user_task_ids"][lost]]


def test_retention_demo_is_deterministic_offline_and_replays(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("demo must not connect to the network")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    out = tmp_path / "demo"
    args = ["demo", "--retention", "--out", str(out)]
    assert main(args) == 0
    artifacts = {path.name: path.read_text(encoding="utf-8") for path in out.iterdir()}
    assert artifacts == build_retention_demo_artifacts()
    assert set(artifacts) == {
        "concentrated.json", "distributed.json", "concentrated-retention.json",
        "distributed-retention.json", "review.html", "README.md",
    }
    assert "No model was executed" in artifacts["review.html"]
    assert "7/10" in artifacts["review.html"]
    assert "python -I -S" in artifacts["README.md"]
    assert main(args) == 2
    assert artifacts == {path.name: path.read_text(encoding="utf-8") for path in out.iterdir()}

    for name, expected, strict_exit in (("concentrated", 9, 0), ("distributed", 7, 1)):
        source = json.loads(artifacts[f"{name}.json"])
        review = json.loads(artifacts[f"{name}-retention.json"])
        assert review == review_task_retention(source, max_unretained_tasks=1)
        summary = review["summary"]
        assert summary["clean_successes"] == 10
        assert summary["retained_tasks"] == expected
        assert summary["security_only_losses"] == 10 - expected
        assert summary["requirements_met"] is (strict_exit == 0)
        assert summary["original_requirements_met"] is True
        verify = ["verify", str(out / f"{name}.json"), "--verify-retention", str(out / f"{name}-retention.json")]
        assert main(verify + ["--max-unretained-tasks", "1"]) == 0
        assert main(verify + ["--max-unretained-tasks", "1", "--fail-on-shortfalls"]) == strict_exit
        assert main(verify + ["--max-unretained-tasks", "2"]) == 2

    assert main(["verify", str(out / "distributed.json"), "--max-unretained-tasks", "1",
                 "--verify-retention", str(out / "concentrated-retention.json")]) == 2
    replay = tmp_path / "replay.html"
    assert main(["verify", str(out / "distributed.json"), "--max-unretained-tasks", "1",
                 "--html", str(replay)]) == 0
    assert replay.read_bytes() == (out / "review.html").read_bytes()
