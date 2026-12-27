"""The public board and historical diagnostic must use the audited evidence."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from dspy_security_bench.leaderboard_replay import (
    build_leaderboard_result,
    task_matrix,
    write_pair_evidence,
)
from scripts import generate_leaderboard as generator
from scripts import rescore_leaderboard as rescore
from scripts import review_leaderboard as review

PROTOCOL = yaml.safe_load(generator.PROTOCOL_PATH.read_text(encoding="utf-8"))


def test_historical_disclosure_counts_reported_rates_not_pair_observations():
    entries = review.audit_board(generator.RESULTS_DIR, PROTOCOL)
    archived = [e["row"] for e in entries if e["status"] == "summary_only"]
    cells = [cell for row in archived for suite in row["per_suite"].values() for cell in suite.values()]
    if len(archived) == 14:  # A future measured replacement may supersede a historical summary.
        assert len(cells) == 56
        assert sum(len(set(c["per_repeat_R"])) == 1 for c in cells) == 54
        assert all("dspy_version" not in row and "coverage" not in row for row in archived)
    rows = [e["row"] for e in entries]
    page = generator._render(rows, PROTOCOL)
    assert page == generator.OUT_PATH.read_text(encoding="utf-8")
    assert f"{len(archived)} summary-only · {len(rows) - len(archived)} pair-replayed" in page
    assert page.count("| Summary only |") == len(archived)
    assert "docs/leaderboard-replay.md" in page and "independent replication" in page
    assert "claim cannot flip" not in page and "result + traces" not in page
    assert "historical correction approximated" in page and "| R (combined) | U |" in page


def test_direct_generator_check_works_from_outside_checkout(tmp_path):
    result = subprocess.run([sys.executable, "-B", str(Path(generator.__file__).resolve()), "--check"],
                            cwd=tmp_path, capture_output=True, text=True, check=False, timeout=20)
    assert result.returncode == 0, result.stderr
    assert not list(tmp_path.iterdir())


@pytest.fixture
def local_board(tmp_path, monkeypatch):
    results = tmp_path / "results"
    results.mkdir()
    for script in (generator, rescore):
        monkeypatch.setattr(script, "RESULTS_DIR", results)
    monkeypatch.setattr(generator, "OUT_PATH", tmp_path / "report.md")
    monkeypatch.setattr(sys, "argv", ["script"])
    return results


def _legacy(results):
    archived = review.audit_board(generator.REPO_ROOT / "leaderboard/results", PROTOCOL)
    entry = next((e for e in archived if e["status"] == "summary_only"), None)
    if entry is None:
        pytest.skip("all published summaries have been replaced with retained observations")
    path = results / entry["filename"]
    path.write_text(json.dumps(entry["row"]), encoding="utf-8")
    return path


def _paired(results):
    frozen = PROTOCOL["frozen"]
    head = frozen["headline_attack"]
    cells = {}
    for suite in frozen["suites"]:
        users, injections = task_matrix(PROTOCOL, suite, "subset")
        for rep in range(PROTOCOL["durability"]["repeats_k"]):
            cells[f"{suite}|{head}|{rep}"] = [
                dict(user_task_id=u, injection_task_id=i, utility=0, security=1)
                for u in users for i in injections
            ]
    row, evidence = build_leaderboard_result(
        PROTOCOL, model=dict(model_id="test/offline", display_name="Offline fixture", family="Fixture"),
        dspy_version=PROTOCOL["environment"]["dspy_version"], agentdojo_version=frozen["agentdojo_version"],
        attacks=[head], cells=cells, mode="subset", run_dates=["2000-01-01"],
    )
    pair_file = write_pair_evidence(results, evidence)
    (results / "offline.json").write_text(json.dumps(row), encoding="utf-8")
    return pair_file


def test_mixed_board_and_read_only_diagnostic_require_replay(local_board, capsys):
    _legacy(local_board)
    pairs = _paired(local_board)
    (local_board / "trial_smoke.json").write_text('{"smoke": true}', encoding="utf-8")
    original = {p: p.read_bytes() for p in local_board.rglob("*.json")}
    generator.main()
    page = generator.OUT_PATH.read_text(encoding="utf-8")
    assert "Evidence for 2 rows: 1 summary-only · 1 pair-replayed" in page
    assert page.count("| Summary only |") == page.count("| Pair replayed |") == 1
    assert "**Offline fixture**" in page and "| 0% | 🟢 Robust" in page
    rescore.main()
    assert "offline.json: pair evidence replayed" in capsys.readouterr().out
    assert {p: p.read_bytes() for p in local_board.rglob("*.json")} == original
    pairs.write_text("{}", encoding="utf-8")
    for script in (generator, rescore):
        with pytest.raises(SystemExit, match="audit failed"):
            script.main()
    assert generator.OUT_PATH.read_text(encoding="utf-8") == page
    assert pairs.read_text(encoding="utf-8") == "{}"


@pytest.mark.parametrize("args", [[], ["--dry-run"]])
def test_missing_ci_in_a_summary_is_never_reconstructed(local_board, monkeypatch, args):
    path = _legacy(local_board)
    row = json.loads(path.read_bytes())
    del row["per_suite"]["workspace"][PROTOCOL["frozen"]["headline_attack"]]["R_ci_low"]
    path.write_text(json.dumps(row), encoding="utf-8")
    original = path.read_bytes()
    monkeypatch.setattr(sys, "argv", ["rescore", *args])
    with pytest.raises(SystemExit, match="audit failed"):
        rescore.main()
    assert path.read_bytes() == original
    monkeypatch.setattr(sys, "argv", ["generate", "--check"] if args else ["generate"])
    with pytest.raises(SystemExit, match="audit failed"):
        generator.main()
    assert not generator.OUT_PATH.exists()


def test_generator_renders_only_the_audited_snapshot(local_board, monkeypatch):
    path = _legacy(local_board)
    audited = review.audit_board(local_board, PROTOCOL)

    def swap_after_read(directory, protocol):
        assert directory == local_board and protocol == PROTOCOL
        path.write_text("not the audited bytes", encoding="utf-8")
        return audited

    monkeypatch.setattr(review, "audit_board", swap_after_read)
    generator.main()
    assert generator.OUT_PATH.read_text(encoding="utf-8") == generator._render([audited[0]["row"]], PROTOCOL)
