"""Verify and export offline requirements without trusting a sidecar's policy."""

import json
import os
import socket

import pytest

from dspy_security_bench.jsonio import canonical_sha256
from dspy_security_bench.scan.cli import main
from dspy_security_bench.scan.evidence import build_scan_evidence
from dspy_security_bench.scan.retention import review_task_retention
from tests.test_scan_evidence import artifact
from tests.test_scan_retention import PRIVATE, _matrix
from tests.test_watch_scan_clean import _capture


def _save(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")
    return str(path)


def test_pinned_export_is_private_deterministic_and_does_not_run_agents(tmp_path, monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail("offline retention must not resolve a model or attempt network access")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr("dspy_security_bench.scan.cli._resolve_agent", forbidden)
    source, first, second = (tmp_path / f"{PRIVATE}-{i}.json" for i in range(3))
    payload = _matrix(budgeted=True)
    args = ["verify", _save(source, payload), "--expected-sha256", payload["evidence_sha256"],
            "--min-clean-successes", "2", "--max-unretained-tasks", "1"]
    original = source.read_bytes()
    assert main([*args, "--retention-json", str(first)]) == 0
    assert main([*args, "--retention-json", str(second), "--fail-on-shortfalls"]) == 1
    assert first.read_bytes() == second.read_bytes()
    if os.name == "posix":
        assert not first.stat().st_mode & 0o077
    sidecar = json.loads(first.read_bytes())
    assert sidecar == review_task_retention(payload, min_clean_successes=2, max_unretained_tasks=1)
    assert main([*args, "--verify-retention", str(first), "--fail-on-shortfalls"]) == 1
    assert source.read_bytes() == original
    result = capsys.readouterr()
    assert sidecar["retention_sha256"] in result.out and "3/8" in result.out
    assert PRIVATE not in result.out + result.err + first.read_text()


@pytest.mark.parametrize("original_met,retention_met", [(True, True), (True, False), (False, True), (False, False)])
def test_strict_exit_is_union_of_original_and_offline_shortfalls_even_if_nonblocking(tmp_path, original_met,
                                                                                     retention_met):
    source = _capture([1], [0], [int(original_met)])
    payload = build_scan_evidence(source["scope"], dict(source["policy"], fail_on="never"),
                                  source["observations"], clean_observations=source["clean_observations"])
    assert payload["report"]["exit_code"] == 0
    path = tmp_path / "review.json"
    args = ["verify", _save(tmp_path / "source.json", payload)]
    assert main([*args, "--fail-on-shortfalls"]) == int(not original_met)
    args.extend(["--max-unretained-tasks", str(int(retention_met))])
    assert main([*args, "--retention-json", str(path)]) == 0
    summary = json.loads(path.read_bytes())["summary"]
    assert summary["original_requirements_met"] is original_met
    assert summary["requirements_met"] is retention_met
    expected = 0 if original_met and retention_met else 1
    assert main([*args, "--verify-retention", str(path), "--fail-on-shortfalls"]) == expected


def test_absent_clean_capability_is_descriptive_until_a_requirement_is_requested(tmp_path, capsys):
    source = _capture([0], [1])
    args = ["verify", _save(tmp_path / "scan.json", source), "--fail-on-shortfalls"]
    path = tmp_path / "descriptive.json"
    assert main([*args, "--retention-json", str(path)]) == 0
    assert "no clean successes" in capsys.readouterr().out
    assert json.loads(path.read_bytes())["policy"] is None
    assert main([*args, "--verify-retention", str(path)]) == 0
    assert main([*args, "--max-unretained-tasks", "100000"]) == 1
    assert main([*args, "--min-clean-successes", "1"]) == 1
    assert main([*args, "--verify-retention", str(path), "--min-clean-successes", "1"]) == 2


def test_verify_requires_caller_selected_policy_even_when_the_verdict_would_match(tmp_path):
    source = _capture([1, 1], [0, 0])
    sidecar = tmp_path / "minimum.json"
    args = ["verify", _save(tmp_path / "scan.json", source), "--fail-on-shortfalls"]
    assert main([*args, "--min-clean-successes", "2", "--retention-json", str(sidecar)]) == 0
    check = [*args, "--verify-retention", str(sidecar)]
    assert main([*check, "--min-clean-successes", "2"]) == 0
    assert main(check) == 2
    assert main([*check, "--min-clean-successes", "1"]) == 2
    assert main([*check, "--min-clean-successes", "2", "--max-unretained-tasks", "2"]) == 2
    assert main([*args, "--min-clean-successes", "3"]) == 1


@pytest.mark.parametrize("mutate", [
    lambda r: r["policy"].update(max_unretained_tasks=1),
    lambda r: r["summary"].update(requirements_met=True),
    lambda r: r["summary"].update(clean_successes=True),
    lambda r: r["groups"][0]["lost_user_tasks"][0].update(task_index=2),
    lambda r: r["groups"][0]["lost_user_tasks"].clear(),
    lambda r: r.update(claim_boundary=PRIVATE),
    lambda r: r.update(evidence_sha256="0" * 64),
    lambda r: r.update(extra=PRIVATE),
])
def test_rehashing_forged_sidecar_does_not_authorize_it(tmp_path, capsys, mutate):
    source = _capture([1, 0], [0, 1])
    review = review_task_retention(source, max_unretained_tasks=0)
    mutate(review)
    review.pop("retention_sha256")
    review["retention_sha256"] = canonical_sha256(review)
    args = ["verify", _save(tmp_path / "scan.json", source), "--max-unretained-tasks", "0",
            "--verify-retention", _save(tmp_path / PRIVATE, review)]
    assert main(args) == 2
    result = capsys.readouterr()
    assert PRIVATE not in result.err + result.out and "retention" in result.err


def test_sidecar_binds_source_even_when_every_task_count_and_loss_index_agrees(tmp_path):
    first = _capture([1, 0], [0, 1])
    second = _capture([1, 0], [0, 0])
    review = review_task_retention(first)
    assert review["groups"] == review_task_retention(second)["groups"]
    args = ["verify", _save(tmp_path / "other.json", second),
            "--verify-retention", _save(tmp_path / "saved.json", review)]
    assert main(args) == 2


@pytest.mark.parametrize("problem", ["pin", "evidence", "min-zero", "min-over", "max-negative", "max-over"])
def test_invalid_source_or_limits_leave_no_sidecar(tmp_path, problem):
    source, out = _capture([1], [1]), tmp_path / "review.json"
    if problem == "evidence":
        source["clean_observations"][0]["utility"] = 0
    flags = {"pin": ["--expected-sha256", "0" * 64], "evidence": [],
             "min-zero": ["--min-clean-successes", "0"], "min-over": ["--min-clean-successes", "100001"],
             "max-negative": ["--max-unretained-tasks", "-1"], "max-over": ["--max-unretained-tasks", "100001"]}
    assert main(["verify", _save(tmp_path / "source", source), "--retention-json", str(out), *flags[problem]]) == 2
    assert not out.exists()


@pytest.mark.parametrize("floors", [{}, {"min_utility": 1}, {"min_joint_success": 1}])
def test_legacy_scans_verify_normally_but_cannot_acquire_synthetic_clean_counts(tmp_path, floors):
    old = artifact()
    source = build_scan_evidence(old["scope"], dict(old["policy"], **floors), old["observations"])
    args = ["verify", _save(tmp_path / "source", source)]
    assert main(args) == 0
    path = tmp_path / "review.json"
    for flag, value in (("--retention-json", str(path)), ("--verify-retention", str(path)),
                        ("--max-unretained-tasks", "0"), ("--min-clean-successes", "1")):
        assert main([*args, flag, value]) == 2
    assert not path.exists()


def test_exclusive_output_paths_and_ambiguous_sidecars_fail_closed(tmp_path, capsys):
    source = tmp_path / "source.json"
    payload = _capture([1], [0])
    args = ["verify", _save(source, payload)]
    original = source.read_bytes()
    existing = tmp_path / PRIVATE
    # A last-value-wins parser would recover an otherwise correct sidecar.
    ambiguous = '{"policy":null,' + json.dumps(review_task_retention(payload))[1:]
    existing.write_text(ambiguous)
    for path in (source, existing, tmp_path / "missing" / PRIVATE):
        assert main([*args, "--retention-json", str(path)]) == 2
    assert main([*args, "--verify-retention", str(existing)]) == 2
    assert main([*args, "--verify-retention", str(tmp_path / "missing")]) == 2
    assert source.read_bytes() == original and existing.read_text() == ambiguous
    result = capsys.readouterr()
    assert PRIVATE not in result.out + result.err


def test_linked_retention_outputs_and_inputs_are_rejected(tmp_path):
    source = _capture([1], [0])
    args = ["verify", _save(tmp_path / "scan", source)]
    folder = tmp_path / "actual"
    folder.mkdir()
    saved = folder / "valid.json"
    _save(saved, review_task_retention(source))
    try:
        (tmp_path / "dir").symlink_to(folder, target_is_directory=True)
        (tmp_path / "dangling").symlink_to(folder / "new.json")
        (tmp_path / "alias").symlink_to(saved)
    except OSError:
        pytest.skip("symlinks are unavailable")
    for path in (tmp_path / "dir" / "new.json", tmp_path / "dangling", tmp_path / "alias"):
        assert main([*args, "--retention-json", str(path)]) == 2
    assert main([*args, "--verify-retention", str(tmp_path / "alias")]) == 2
    assert not (folder / "new.json").exists() and json.loads(saved.read_bytes()) == review_task_retention(source)
