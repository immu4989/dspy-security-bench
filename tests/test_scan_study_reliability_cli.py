"""End-to-end recipient decisions for the offline repeated-task review."""

import json
import os
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

from dspy_security_bench.scan.cli import main
from dspy_security_bench.scan.study_bundle import build_study_bundle
from dspy_security_bench.scan.study_reliability_demo import _bundle
from tests.test_scan_study import rehash

BUNDLE = "PRIVATE-bundle.json"
REVIEW = ["study", "reliability", BUNDLE, "--min-successful-trials", "1"]
STRICT = "--fail-on-shortfalls"
REPORTS = ["--json", "result.json", "--html", "page.html", "--junit", "PRIVATE-results.xml"]


@pytest.fixture
def review(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    bundle = _bundle("concentrated")
    Path(BUNDLE).write_text(json.dumps(bundle), encoding="utf-8")
    return bundle


def _repack(plan, source, complete=4):
    """Retain the same reviewed plan while changing only the evidence roster."""
    roster, evidence = [], {}
    for i, trial in enumerate(source["study"]["trials"]):
        name = trial["trial_id"]
        if i >= complete:
            roster.append({"trial_id": name, "status": "execution_error" if i == 3 else "missing"})
        else:
            digest = trial["evidence_sha256"]
            evidence[name] = source["sources"][digest]
            roster.append({"trial_id": name, "status": "complete", "evidence_sha256": digest})
    return build_study_bundle(plan, roster, evidence)


def _check_views(capsys, *, met, failed, skipped=()):
    report = json.loads(Path("result.json").read_bytes())
    html = Path("page.html").read_text(encoding="utf-8")
    xml = ET.parse("PRIVATE-results.xml")
    output, err = capsys.readouterr()
    assert not err and report["summary"]["requirements_met"] is met
    assert ("Requirements met" if met else "Requirements not met") in html
    assert report["reliability_sha256"] in html and report["reliability_sha256"] in output
    properties = {p.get("name"): p.get("value") for p in xml.iter("property")}
    assert properties["review_digest"] == report["reliability_sha256"]
    assert properties["requirements_met"] == str(met).lower()
    cases = {node.get("name").split(".")[1]: node for node in xml.iter("testcase")}
    assert set(cases) == {"coverage", "original_study", "task_minimum"}
    assert {name for name, case in cases.items() if case.find("failure") is not None} == set(failed)
    assert {name for name, case in cases.items() if case.find("skipped") is not None} == set(skipped)
    for path in REPORTS[1::2]:
        content = Path(path).read_text(encoding="utf-8")
        for marker in ("PRIVATE", "case-0", "trial-001", "fictional-"):
            assert marker not in content and marker not in output
        if os.name == "posix":
            assert not Path(path).stat().st_mode & 0o077
    return report["summary"], html, output


@pytest.mark.parametrize("allowance", [0, 2])
@pytest.mark.parametrize("strict", [False, True])
def test_pinned_outputs_agree_independent_of_exit_enforcement(review, capsys, allowance, strict):
    pins = ["--expected-plan-sha256", review["study"]["plan"]["plan_sha256"],
            "--expected-bundle-sha256", review["bundle_sha256"]]
    args = [*REVIEW, *pins, "--max-failing-tasks", str(allowance)]
    met = allowance == 2
    assert main([*args, *REPORTS, *([STRICT] if strict else [])]) == int(strict and not met)
    summary, _, output = _check_views(capsys, met=met, failed=[] if met else ["task_minimum"])
    assert "28/40" in output and summary["below_minimum"] == 2 and summary["original_requirements_met"]
    assert main([*args, "--verify", "result.json", STRICT]) == int(not met)


@pytest.mark.parametrize("complete", [0, 2, 3])
def test_incomplete_roster_is_not_a_task_gate_even_with_generous_allowances(review, capsys, complete):
    bundle = _repack(review["study"]["plan"], review, complete)
    Path(BUNDLE).write_text(json.dumps(bundle), encoding="utf-8")
    cmd = [*REVIEW, "--max-failing-tasks", "10"]
    assert main(cmd) == 0
    assert main([*cmd, *REPORTS, STRICT]) == 1
    summary, html, output = _check_views(capsys, met=False, failed=["coverage", "original_study"],
                                        skipped=["task_minimum"])
    assert summary["task_requirement_met"] is None and summary["execution_error_trials"] == 1
    assert summary["missing_trials"] == 3 - complete
    assert "Incomplete roster" in html and "Not assessed" in html
    assert "unavailable (incomplete roster)" in output
    if not complete:
        assert summary["unresolved"] == 10 and "No completed trials" in output


def test_different_valid_observations_under_same_plan_invalidate_the_saved_report(review):
    plan = review["study"]["plan"]
    args = [*REVIEW, "--expected-plan-sha256", plan["plan_sha256"]]
    assert main([*args, "--json", "prior.json", STRICT]) == 1
    rotated = _repack(plan, _bundle("rotated"))
    assert rotated["study"]["summary"] == review["study"]["summary"]
    assert rotated["study"]["cases"] == review["study"]["cases"]
    Path(BUNDLE).write_text(json.dumps(rotated), encoding="utf-8")
    assert main([*args, STRICT]) == 0
    assert main([*args, "--verify", "prior.json", "--html", "stale.html"]) == 2
    assert main([*args, "--expected-bundle-sha256", review["bundle_sha256"], "--html", "stale.html"]) == 2
    assert not Path("stale.html").exists()


@pytest.mark.parametrize("mismatch", ["minimum", "allowance", "rehash"])
def test_saved_report_does_not_supply_its_own_policy_or_task_history(review, mismatch):
    args = [*REVIEW, "--max-failing-tasks", "2"]
    assert main([*args, "--json", "relaxed.json", STRICT]) == 0
    if mismatch == "minimum":
        args = [*REVIEW[:3], "--max-failing-tasks", "2"]
    elif mismatch == "allowance":
        args = REVIEW
    else:
        path = Path("relaxed.json")
        report = json.loads(path.read_bytes())
        report["groups"][0]["tasks"][0]["outcomes"].reverse()
        rehash(report, "reliability_sha256")
        path.write_text(json.dumps(report), encoding="utf-8")
    assert main([*args, "--verify", "relaxed.json", *REPORTS[2:]]) == 2
    assert not any(Path(p).exists() for p in REPORTS[3::2])


@pytest.mark.parametrize("problem", ["plan", "bundle", "occupied", "duplicate", "malformed", "render",
                                     "bad-minimum", "bad-allowance", "invalid-source"])
def test_intake_errors_publish_nothing_and_hide_private_values(review, capsys, monkeypatch, problem):
    args = [*REVIEW, *REPORTS]
    if problem in ("plan", "bundle"):
        args += [f"--expected-{problem}-sha256", "0" * 64]
    elif problem == "occupied":
        Path(REPORTS[-1]).write_bytes(b"PRIVATE-existing")
    elif problem == "duplicate":
        Path(BUNDLE).write_bytes(b'{"PRIVATE":1,"PRIVATE":2}')
    elif problem == "malformed":
        Path(BUNDLE).write_bytes(b"PRIVATE-invalid")
    elif problem == "render":
        def fail(*args, **kwargs):
            raise ValueError("PRIVATE-render")

        monkeypatch.setattr("dspy_security_bench.scan.junit.render_study_reliability_junit", fail)
    elif problem == "bad-minimum":
        args[4] = "5"
    elif problem == "bad-allowance":
        args += ["--max-failing-tasks", "-1"]
    else:
        source = next(iter(review["sources"].values()))
        source["observations"][0]["utility"] ^= 1
        rehash(review, "bundle_sha256")
        Path(BUNDLE).write_text(json.dumps(review), encoding="utf-8")
    originals = {p.name: p.read_bytes() for p in Path.cwd().iterdir()}
    assert main(args) == 2
    out, err = capsys.readouterr()
    assert not out and err and "PRIVATE" not in err and "fictional-" not in err
    assert {p.name: p.read_bytes() for p in Path.cwd().iterdir()} == originals


@pytest.mark.parametrize("alias", ["café", "CAFÉ", "cafe\u0301", "sub/../café", BUNDLE])
def test_output_collisions_stop_before_input_read(review, monkeypatch, alias):
    def forbidden(*args, **kwargs):
        pytest.fail("must reject output conflicts before opening evidence")

    Path("sub").mkdir()
    monkeypatch.setattr("dspy_security_bench.scan.study_reliability.read_json_object", forbidden)
    assert main([*REVIEW, "--json", "café", "--html", "page.html", "--junit", alias]) == 2
    assert not Path("café").exists() and not Path("page.html").exists()
    assert json.loads(Path(BUNDLE).read_bytes()) == review
