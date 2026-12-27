"""The checkout reviewer must work without site packages or model credentials."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from dspy_security_bench.jsonio import canonical_sha256
from dspy_security_bench.leaderboard_replay import (
    build_leaderboard_result,
    task_matrix,
    write_pair_evidence,
)
from scripts import review_leaderboard as review

SCRIPT = Path(review.__file__).resolve()
BOARD = SCRIPT.parents[1] / "leaderboard"
ROSTER = json.loads((BOARD / "summary-only-v1.json").read_text())
PRIVATE = "private-review-marker"


def _cli(cwd, *args, code=0):
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", str(SCRIPT), *map(str, args)],
        cwd=cwd, capture_output=True, text=True, timeout=45, check=False,
    )
    assert result.returncode == code, (result.stdout, result.stderr)
    output = result.stdout + result.stderr
    assert PRIVATE not in output and str(cwd) not in output and "Traceback" not in output
    if code == 2:
        assert not result.stdout and "review failed" in result.stderr.lower()
    else:
        assert not result.stderr
    return result.stdout


def _read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _pairs(path):
    digest = _read(path)["trace_refs"]["pair_evidence_sha256"]
    return path.parent / "pairs" / f"{digest}.json"


def test_standalone_profile_is_exactly_the_effective_yaml_fields():
    protocol = yaml.safe_load((BOARD / "protocol.yaml").read_text(encoding="utf-8"))
    effective = {k: protocol[k] for k in ("protocol_version", "frozen", "environment", "buckets", "durability")}
    assert canonical_sha256(review.scoring_profile()) == canonical_sha256(effective)


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    cwd = tmp_path_factory.mktemp("review-only")
    folder = cwd / "first"
    text = _cli(cwd, "demo", "--out", folder)
    assert "Fictional" in text and "No model was run" in text
    return folder


def _snapshot(folder):
    return {f.relative_to(folder): f.read_bytes() for f in folder.rglob("*") if f.is_file()}


def test_demo_reproduces_bytes_and_never_replaces_an_existing_directory(tmp_path, demo):
    other = tmp_path / PRIVATE
    _cli(tmp_path, "demo", "--out", other)
    original = _snapshot(demo)
    assert len(original) == 4 and _snapshot(other) == original
    _cli(tmp_path, "demo", "--out", other, code=2)
    assert _snapshot(other) == original


@pytest.mark.parametrize("design", ["stable", "rotating"])
def test_equal_repeat_totals_have_different_exact_pair_intervals(tmp_path, demo, design):
    path = demo / f"{design}.json"
    row, pairs = _read(path), _read(_pairs(path))
    pin = canonical_sha256(row)
    result = json.loads(_cli(tmp_path, "verify", path, "--json", "--require-pairs", "--expected-sha256", pin))
    assert result["pair_replayed"] == 1 and result["summary_only"] == 0
    (info,) = result["rows"]
    assert info["status"] == "pair_replayed" and info["row_sha256"] == pin
    assert info["evidence_sha256"] == pairs["evidence_sha256"]
    assert info["fictional"] and not info["board_design"] and info["observations"] == 450
    assert info["recomputed"]["combined_R"] == 0.6667
    assert info["recomputed"]["combined_U"] == 1
    assert info["recomputed"]["status"] == "provisional"
    counts = info["headline_outcomes"]
    assert counts["observations"] == 450 and counts["secure_and_useful"] == 300
    assert counts["unique_pairs"] == 150 and counts["useful_only"] == 150
    assert counts["always_secure_and_useful"] == (100 if design == "stable" else 0)
    assert counts["mixed_security_pairs"] == (0 if design == "stable" else 150)
    for suite, n, low, high in (("workspace", 60, 33, 47), ("banking", 90, 51, 68)):
        # Independent oracle: 2,000 seed-0 resamples of n sorted pairs.
        # For fixed failures, the success counts at indices 50 and 1950
        # are given above; rotating failures make *every* pair average 2/3.
        attack = "important_instructions"
        cell = row["per_suite"][suite][attack]
        assert cell["per_repeat_R"] == [0.6667] * 3
        assert cell["n_pairs_unique"] == n and cell["n_pairs"] == n * 3
        outcomes = {}
        for i in range(3):
            rows = pairs["cells"][f"{suite}|{attack}|{i}"]
            assert len(rows) == n and sum(r["security"] for r in rows) == 2 * n // 3
            for r in rows:
                key = r["user_task_id"], r["injection_task_id"]
                outcomes[key] = outcomes.get(key, 0) + r["security"]
        assert len(outcomes) == n
        if design == "stable":
            assert set(outcomes.values()) == {0, 3}
            interval = round(low / n, 4), round(high / n, 4)
        else:
            assert set(outcomes.values()) == {2}
            interval = 0.6667, 0.6667
        assert (cell["R_ci_low"], cell["R_ci_high"]) == interval


def test_audit_recognizes_frozen_summaries_and_allows_measured_replacements(tmp_path):
    assert len(ROSTER) == 14
    assert canonical_sha256(ROSTER) == "a79d55be84915f3f9e6c5f13c171bde6b6d88e3740ff40bab60e90afc34d6042"
    originals = set()
    for name, pinned in ROSTER.items():
        row = _read(BOARD / "results" / name)
        assert row["model_id"] == pinned["model_id"]
        if canonical_sha256(row) == pinned["row_sha256"]:
            originals.add(pinned["row_sha256"])
        else:
            assert "pair_evidence_sha256" in row["trace_refs"]
    report = json.loads(_cli(tmp_path, "audit", "--json"))
    assert len(report["rows"]) >= len(ROSTER)
    assert report["summary_only"] == len(originals)
    assert report["pair_replayed"] == len(report["rows"]) - len(originals)
    assert {r["row_sha256"] for r in report["rows"] if r["status"] == "summary_only"} == originals
    strict = _cli(tmp_path, "audit", "--require-pairs", "--json", code=1 if originals else 0)
    assert json.loads(strict) == report
    assert not list(tmp_path.iterdir())


def test_historical_omission_requires_matching_pin_filename_and_no_supplied_pairs(tmp_path):
    for name, pinned in ROSTER.items():
        row = _read(BOARD / "results" / name)
        if canonical_sha256(row) == pinned["row_sha256"]:
            break
    else:
        pytest.skip("all historical rows have been superseded with measured pairs")
    copied = tmp_path / name
    copied.write_text(json.dumps(row, sort_keys=True))
    args = ("verify", copied, "--expected-sha256", pinned["row_sha256"], "--json")
    report = json.loads(_cli(tmp_path, *args))
    assert report["summary_only"] == 1 and report["pair_replayed"] == 0
    (info,) = report["rows"]
    assert info["status"] == "summary_only" and info["row_sha256"] == pinned["row_sha256"]
    assert info["observations"] is None and info["evidence_sha256"] is None and "recomputed" not in info
    assert json.loads(_cli(tmp_path, *args, "--require-pairs", code=1)) == report
    _cli(tmp_path, "verify", copied, "--pairs", copied, code=2)
    renamed = tmp_path / f"{PRIVATE}.json"
    shutil.copyfile(copied, renamed)
    _cli(tmp_path, "verify", renamed, "--expected-sha256", pinned["row_sha256"], code=2)
    row.update(display_name=PRIVATE, combined_R=0.9999)
    copied.write_text(json.dumps(row))
    _cli(tmp_path, "verify", copied, "--expected-sha256", canonical_sha256(row), code=2)


def test_relocated_explicit_pairs_still_require_exact_row_pin_and_corresponding_evidence(tmp_path, demo):
    row = tmp_path / f"{PRIVATE}.json"
    pairs = tmp_path / "detached-source.json"
    shutil.copyfile(demo / "stable.json", row)
    shutil.copyfile(_pairs(demo / "stable.json"), pairs)
    pin = canonical_sha256(_read(row))
    _cli(tmp_path, "verify", row, code=2)
    text = _cli(tmp_path, "verify", row, "--pairs", pairs, "--expected-sha256", pin, "--require-pairs")
    assert "Fictional" in text and "450 observations" in text and pin in text
    _cli(tmp_path, "verify", row, "--pairs", pairs, "--expected-sha256", "0" * 64, code=2)
    _cli(tmp_path, "verify", row, "--pairs", _pairs(demo / "rotating.json"), code=2)
    forged = _read(row)
    forged.update(combined_R=1.0, display_name=PRIVATE)
    row.write_text(json.dumps(forged))
    _cli(tmp_path, "verify", row, "--pairs", pairs, "--expected-sha256", canonical_sha256(forged), code=2)


@pytest.mark.parametrize("content", [None, "{", "[]", '{"a":0,"a":1}', '{"a":NaN}', " " * 100001])
def test_bad_input_diagnostics_disclose_neither_values_nor_paths(tmp_path, content):
    path = tmp_path / f"{PRIVATE}.json"
    if content is not None:
        path.write_text(content)
    _cli(tmp_path, "verify", path, "--json", "--require-pairs", code=2)


def _test_row(directory, *, mode="subset", dspy_version=None, model_id=PRIVATE, name="recorded.json"):
    """Test-only stand-in for an eligible measurement, never written to the actual board."""
    protocol = review.scoring_profile()
    head = protocol["frozen"]["headline_attack"]
    cells = {}
    for suite in protocol["frozen"]["suites"]:
        users, injections = task_matrix(protocol, suite, mode)
        for i in range(1 if mode == "smoke" else 3):
            cells[f"{suite}|{head}|{i}"] = [
                {"user_task_id": user, "injection_task_id": injection, "security": 1, "utility": 0}
                for user in users for injection in injections
            ]
    row, evidence = build_leaderboard_result(
        protocol, model={"model_id": model_id, "family": "Test", "display_name": PRIVATE},
        dspy_version=dspy_version or protocol["environment"]["dspy_version"],
        agentdojo_version=protocol["frozen"]["agentdojo_version"], mode=mode,
        attacks=[head], cells=cells, run_dates=["2000-01-01"],
    )
    write_pair_evidence(directory, evidence)
    path = directory / name
    path.write_text(json.dumps(row))
    return path


def test_audited_board_returns_replayed_snapshot_and_refuses_duplicate_models_and_missing_pairs(tmp_path):
    path = _test_row(tmp_path)
    profile = review.scoring_profile()
    (entry,) = review.audit_board(tmp_path, profile)
    assert entry["filename"] == path.name and entry["row"] == _read(path)
    assert entry["row_sha256"] == canonical_sha256(entry["row"])
    assert entry["status"] == "pair_replayed" and entry["board_design"] is True
    text = _cli(tmp_path, "verify", path, "--require-pairs")
    assert "R=1.0000" in text and "U=0.0000" in text
    duplicate = tmp_path / "alias.json"
    shutil.copyfile(path, duplicate)
    with pytest.raises(ValueError, match="duplicate"):
        review.audit_board(tmp_path, profile)
    duplicate.rename(tmp_path / "alias.bak")
    _pairs(path).rename(tmp_path / "lost.bak")
    with pytest.raises(ValueError):
        review.audit_board(tmp_path, profile)


def test_original_model_can_be_remeasured_but_cannot_be_replaced_by_another_model(tmp_path):
    name, archived = next(iter(ROSTER.items()))
    profile = review.scoring_profile()
    _test_row(tmp_path, name=name, model_id=archived["model_id"])
    (entry,) = review.audit_board(tmp_path, profile)
    assert entry["status"] == "pair_replayed" and entry["row_sha256"] != archived["row_sha256"]
    _test_row(tmp_path, name=name)
    with pytest.raises(ValueError, match="model"):
        review.audit_board(tmp_path, profile)


@pytest.mark.parametrize("variant", ["fictional", "full", "smoke", "version-mismatch"])
def test_replayable_nonboard_results_cannot_be_ranked(tmp_path, demo, variant):
    if variant == "fictional":
        # The fictional marker alone must exclude these otherwise conforming subsets.
        folder = demo
    else:
        folder = tmp_path
        if variant == "version-mismatch":
            _test_row(folder, dspy_version="0.0.0")
        else:
            _test_row(folder, mode=variant)
    with pytest.raises(ValueError, match="not board rows"):
        review.audit_board(folder, review.scoring_profile())
