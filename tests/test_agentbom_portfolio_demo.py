"""The synthetic portfolio walkthrough must reproduce real recipient decisions."""

import json
import os
from pathlib import Path

import pytest

from dspy_security_bench.supplychain import portfolio_demo
from dspy_security_bench.supplychain.portfolio import review_portfolio_pack


def _files(folder: Path) -> dict[str, bytes]:
    return {
        p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()
    }


def test_demo_replays_under_one_policy_and_roster(tmp_path):
    demo = tmp_path / "exercise"
    portfolio_demo.write_portfolio_demo(demo)
    inputs, packs = demo / "inputs", demo / "packs"
    readme = (demo / "README.md").read_text(encoding="utf-8")
    assert "Synthetic" in readme and "independent trusted channel" in readme
    assert "--expected-manifest-file-sha256" in readme and "--expected-policy-file-sha256" in readme
    baseline = _files(inputs / "satisfied")
    for case, decision, evaluated, findings, code in (
        ("findings", "owner_review_required", 2, 1, 1),
        ("incomplete", "input_invalid", 1, 0, 2),
        ("satisfied", "requirements_met", 2, 0, 0),
    ):
        sources, pack = inputs / case, packs / case
        assert (
            f"python -I -S /trusted/reviewer.pyz verify packs/{case} "
            f"--manifest inputs/{case}/manifest.json --policy inputs/policy.json "
            f"--source-root inputs/{case} --fail-on-findings --json"
        ) in readme
        assert (pack / "review.html").is_file()
        files = _files(sources)
        assert files.keys() == baseline.keys()
        assert {name for name in files if files[name] != baseline[name]} == (
            set() if case == "satisfied" else {"spdx.json"}
        )
        args = (pack, sources / "manifest.json", inputs / "policy.json", sources)
        replay = review_portfolio_pack(*args)
        assert replay["verified"] and replay["exit_code"] == 0
        result = review_portfolio_pack(*args, fail_on_findings=True)
        assert result["verified"] and result["decision"] == decision and result["exit_code"] == code
        assert not result["supplier_authenticated"] and not result["approval_granted"]
        summary = result["summary"]
        assert summary["evaluated"] == evaluated and summary["suppliers"] == 2
        assert summary["input_invalid"] == 2 - evaluated
        assert summary["finding_count"] == findings and summary["complete"] == (evaluated == 2)
    findings_file = packs / "findings/suppliers/fictional-candidate/policy.report.json"
    assert json.loads(findings_file.read_bytes())["findings"][0]["field"] == "ai_limitation"
    incomplete = json.loads((packs / "incomplete/portfolio.json").read_bytes())
    candidate = next(
        row for row in incomplete["suppliers"] if row["supplier_id"] == "fictional-candidate"
    )
    assert candidate["finding_count"] is None
    assert candidate["error_code"] == "unsupported_or_invalid_disclosure"


def test_demo_is_deterministic_private_and_never_overwrites(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    first, second = Path("private-path-canary"), Path("second")
    portfolio_demo.write_portfolio_demo(first)
    expected = _files(first)
    with pytest.raises(ValueError):
        portfolio_demo.write_portfolio_demo(first)
    portfolio_demo.write_portfolio_demo(second)
    assert expected == _files(first) == _files(second)
    assert all(b"private-path-canary" not in raw for raw in expected.values())
    for path in (first, *first.rglob("*")):
        assert not path.is_symlink()
        if os.name == "posix":
            assert path.stat().st_mode & 0o077 == 0


def test_demo_rejects_linked_parent_and_dangling_destination(tmp_path):
    parent, link, dangling = tmp_path / "real", tmp_path / "linked", tmp_path / "dangling"
    parent.mkdir()
    try:
        link.symlink_to(parent, target_is_directory=True)
        dangling.symlink_to(parent / "new", target_is_directory=True)
    except OSError:
        pytest.skip("symlinks unavailable")
    for target in (link / "new", dangling):
        with pytest.raises(ValueError):
            portfolio_demo.write_portfolio_demo(target)
    assert not list(parent.iterdir())


@pytest.mark.parametrize("case", ["findings", "incomplete", "satisfied"])
def test_demo_withholds_walkthrough_on_unexpected_replay(tmp_path, monkeypatch, case):
    def wrong_result(pack, *args, **kwargs):
        result = review_portfolio_pack(pack, *args, **kwargs)
        if pack.name == case:
            # Exit 2 by itself cannot distinguish invalid input from failed verification.
            result.update(verified=False, summary=None, exit_code=2)
        return result

    monkeypatch.setattr(portfolio_demo, "review_portfolio_pack", wrong_result)
    with pytest.raises(ValueError, match="unexpected synthetic"):
        portfolio_demo.write_portfolio_demo(tmp_path / "demo")
    assert not (tmp_path / "demo/README.md").exists()
