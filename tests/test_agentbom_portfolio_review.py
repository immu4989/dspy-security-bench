"""Recipient-side replay is not a disclosure pass, even with a correct pin."""

import hashlib
import json
from pathlib import Path

import pytest

from dspy_security_bench.jsonio import canonical_sha256
from dspy_security_bench.supplychain import portfolio
from dspy_security_bench.supplychain.cli import main

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
PRIVATE = "private-owner-canary"


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _handoff(tmp_path, *, missing=0, satisfied=False):
    manifest = json.loads((EXAMPLES / "ai-supplier-portfolio.json").read_bytes())
    policy = json.loads((EXAMPLES / "ai-bom-disclosure-policy.json").read_bytes())
    policy["owner"] = PRIVATE
    manifest["suppliers"][0]["supplier_id"] = PRIVATE
    for entry in manifest["suppliers"][:missing]:
        entry["spdx_source"] = f"{PRIVATE}.json"
    if satisfied:
        policy["cyclonedx"]["required_model_fields"].remove("considerations.environmentalConsiderations")
        policy["cyclonedx"]["required_dataset_fields"].remove("contents")
        policy["spdx"]["required_ai_fields"].remove("ai_energyConsumption")
        policy["spdx"]["required_dataset_fields"].remove("dataset_sensor")
    folder = tmp_path / PRIVATE
    roster, rules = tmp_path / "roster.json", tmp_path / "rules.json"
    roster.write_bytes((json.dumps(manifest, indent=2) + "\n").encode())
    rules.write_bytes((json.dumps(policy, indent=2) + "\n").encode())
    portfolio.write_portfolio_pack(folder, manifest, policy, EXAMPLES)
    return folder, roster, rules


def _args(folder, roster, rules):
    return ["verify-ai-portfolio", str(folder), "--manifest", str(roster),
            "--policy", str(rules), "--source-root", str(EXAMPLES)]


@pytest.mark.parametrize("missing,satisfied,decision,findings,codes", [
    (0, True, "requirements_met", 0, (0, 0, 0, 0)),
    (0, False, "owner_review_required", 8, (0, 0, 1, 1)),
    (1, False, "input_invalid", 4, (0, 2, 2, 2)),
    (2, False, "input_invalid", 0, (0, 2, 2, 2)),
])
def test_replay_and_enforcement_are_separate(tmp_path, capsys, missing, satisfied, decision, findings, codes):
    folder, roster, rules = _handoff(tmp_path, missing=missing, satisfied=satisfied)
    args = _args(folder, roster, rules)
    assert main(args) == 0
    out, err = capsys.readouterr()
    assert not err and PRIVATE not in out and str(tmp_path) not in out
    assert f"{2 - missing}/2 evaluated" in out and f"decision={decision}" in out
    assert "enforcement=replay_only" in out and "this is not approval" in out
    flags = [[], ["--require-complete"], ["--fail-on-findings"], ["--require-complete", "--fail-on-findings"]]
    for extra, code in zip(flags, codes, strict=True):
        assert main([*args, *extra, "--json"]) == code
        out, err = capsys.readouterr()
        assert not err and PRIVATE not in out and str(tmp_path) not in out
        report = json.loads(out)
        assert report["verified"] and report["exit_code"] == code and report["decision"] == decision
        assert report["reason"] == "recomputed" and report["summary"]["input_invalid"] == missing
        assert report["summary"]["finding_count"] == findings
        assert report["summary"]["complete"] is (missing == 0)
        assert not report["supplier_authenticated"] and not report["approval_granted"]
        assert report["pins"] == {"manifest": "not_requested", "policy": "not_requested"}


@pytest.mark.parametrize("role", ["manifest", "policy"])
@pytest.mark.parametrize("variant", ["matched", "formatting", "bad-case", "empty", "canonical"])
def test_independent_file_pins_precede_supplier_intake(tmp_path, monkeypatch, capsys, role, variant):
    folder, roster, rules = _handoff(tmp_path)
    path = {"manifest": roster, "policy": rules}[role]
    pin = _digest(path)
    if variant == "formatting":
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
    elif variant == "bad-case":
        pin = pin.upper()
    elif variant == "empty":
        pin = ""
    elif variant == "canonical":
        pin = canonical_sha256(json.loads(path.read_bytes()))
    if variant != "matched":
        def forbidden(*_):
            pytest.fail("rejected pin must stop before reading any supplier inputs or pack files")

        monkeypatch.setattr(portfolio, "build_portfolio_artifacts", forbidden)
        monkeypatch.setattr(portfolio, "_compare_pack", forbidden)
    code = 0 if variant == "matched" else 2
    assert main([*_args(folder, roster, rules), f"--expected-{role}-file-sha256", pin, "--json"]) == code
    out, err = capsys.readouterr()
    assert not err and PRIVATE not in out and (not pin or pin not in out)
    report = json.loads(out)
    assert report["verified"] is (code == 0)
    if not code:
        assert report["pins"][role] == "matched"
        assert report["pins"]["manifest" if role == "policy" else "policy"] == "not_requested"
    else:
        assert report["summary"] is None and report["decision"] == "not_evaluated"
        assert report["pins"][role] == ("invalid" if variant in {"bad-case", "empty"} else "mismatch")


def test_both_pins_and_summary_use_same_snapshots_once(tmp_path, monkeypatch):
    folder, roster, rules = _handoff(tmp_path)
    read, build = portfolio.read_json_snapshot, portfolio.build_portfolio_artifacts
    reads, builds = [], []

    def replace_after_read(path, maximum):
        reads.append(path)
        raw, parsed = read(path, maximum)
        path.write_bytes(b"{}")
        return raw, parsed

    def count_builds(*args):
        builds.append(True)
        return build(*args)

    monkeypatch.setattr(portfolio, "read_json_snapshot", replace_after_read)
    monkeypatch.setattr(portfolio, "build_portfolio_artifacts", count_builds)
    result = portfolio.review_portfolio_pack(
        folder, roster, rules, EXAMPLES, expected_manifest_file_sha256=_digest(roster),
        expected_policy_file_sha256=_digest(rules), fail_on_findings=True,
    )
    assert result["pins"] == {"manifest": "matched", "policy": "matched"}
    assert result["verified"] and result["exit_code"] == 1
    assert result["summary"]["finding_count"] == 8
    assert reads == [roster, rules] and builds == [True]


@pytest.mark.parametrize("kind", ["roster", "policy", "output", "extra", "linked-member", "linked-root"])
def test_invalid_inputs_or_pack_withhold_decisions_and_diagnostics(tmp_path, capsys, kind):
    folder, roster, rules = _handoff(tmp_path)
    if kind in ("roster", "policy"):
        (rules if kind == "policy" else roster).write_text('{"private-owner-canary": 1}')
    elif kind == "output":
        (folder / "review.html").write_text(PRIVATE)
    elif kind == "extra":
        (folder / PRIVATE).write_text(PRIVATE)
    else:
        member = folder if kind == "linked-root" else folder / "portfolio.json"
        actual = tmp_path / "real"
        member.rename(actual)
        try:
            member.symlink_to(actual, target_is_directory=actual.is_dir())
        except OSError:
            pytest.skip("links unavailable")
    args = _args(folder, roster, rules)
    assert main(args) == 2
    out, err = capsys.readouterr()
    assert not out and "not verified" in err and PRIVATE not in err and str(tmp_path) not in err
    assert main([*args, "--json", "--fail-on-findings"]) == 2
    out, err = capsys.readouterr()
    assert not err and PRIVATE not in out and str(tmp_path) not in out
    report = json.loads(out)
    assert not report["verified"] and report["summary"] is None
    assert report["decision"] == "not_evaluated" and report["exit_code"] == 2
