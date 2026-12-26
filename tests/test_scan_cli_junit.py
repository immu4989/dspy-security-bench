"""JUnit is a verified review output, not a switch for enforcing the gate."""

import json
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

from dspy_security_bench.jsonio import canonical_sha256
from dspy_security_bench.scan import junit
from dspy_security_bench.scan.cli import main
from dspy_security_bench.scan.config import GateSpec
from dspy_security_bench.scan.evidence import build_scan_evidence, evidence_policy
from tests.test_watch_scan_clean import _capture

PIN = "a" * 64
VERIFY = ["verify", "after.json"]
COMPARE = ["compare", "before.json", "after.json"]
ALLOWANCES = ["--max-new-utility-failures", "1", "--max-new-joint-failures", "1",
              "--max-new-clean-failures", "0"]


@pytest.fixture
def captures(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    policy = evidence_policy(GateSpec(min_utility=1, min_joint_success=1), "never")
    captures = {}
    for name, values in (("before.json", [1, 1]), ("after.json", [1, 0])):
        raw = _capture(values, values)
        payload = build_scan_evidence(raw["scope"], policy, raw["observations"],
                                      clean_observations=raw["clean_observations"], scan_plan_sha256=PIN)
        Path(name).write_text(json.dumps(payload), encoding="utf-8")
        captures[name] = payload
    return captures


def _counts(path):
    root = ET.parse(path).getroot()
    assert root.tag == "testsuites"
    return len(root.findall("testsuite/testcase")), len(root.findall("testsuite/testcase/failure"))


@pytest.mark.parametrize("name,extra,code,failures", [
    ("before.json", ["--fail-on-shortfalls"], 0, 0),
    ("after.json", [], 0, 2),
    ("after.json", ["--fail-on-shortfalls"], 1, 2),
])
def test_verify_exports_even_nonblocking_shortfalls_without_changing_exit(captures, name, extra, code, failures):
    source = captures[name]
    assert source["report"]["passed"] is True
    args = ["verify", name, "--expected-sha256", source["evidence_sha256"], "--expected-plan-sha256", PIN]
    assert main([*args, *extra, "--html", "scan.html", "--junit", "scan.xml"]) == code
    assert _counts("scan.xml") == (3, failures)
    assert Path("scan.xml").read_bytes() == junit.render_scan_junit(source, source["report"], scope="scan.xml")
    assert Path("scan.html").is_file()


def test_compare_and_saved_replay_use_the_callers_allowances_and_exit_policy(captures):
    args = [*COMPARE, *ALLOWANCES, "--before-sha256", captures["before.json"]["evidence_sha256"],
            "--after-sha256", captures["after.json"]["evidence_sha256"]]
    assert main([*args, "--json", "delta.json", "--html", "delta.html", "--junit", "delta.xml"]) == 0
    report = json.loads(Path("delta.json").read_bytes())
    assert _counts("delta.xml") == (4, 1)
    assert Path("delta.xml").read_bytes() == junit.render_comparison_junit(report, scope="delta.xml")
    assert main([*args, "--verify", "delta.json", "--junit", "replayed.xml", "--html", "replayed.html",
                 "--fail-on-regression"]) == 1
    assert _counts("replayed.xml") == (4, 1)
    assert Path("replayed.html").read_bytes() == Path("delta.html").read_bytes()
    # A relaxed caller policy is valid for a new comparison, not replay of the original.
    relaxed = [*COMPARE, *ALLOWANCES[:-1], "1"]
    assert main([*relaxed, "--verify", "delta.json", "--junit", "invalid.xml", "--html", "invalid.html"]) == 2
    assert not Path("invalid.xml").exists() and not Path("invalid.html").exists()
    assert main([*relaxed, "--junit", "relaxed.xml", "--fail-on-regression"]) == 0
    assert _counts("relaxed.xml") == (4, 0)


def _files():
    return {p: p.read_bytes() for p in Path.cwd().rglob("*") if p.is_file()}


@pytest.mark.parametrize("args", [
    [*VERIFY, "--expected-sha256", "0" * 64],
    [*VERIFY, "--expected-plan-sha256", "0" * 64],
    [*VERIFY, "--expected-plan-sha256", PIN, "--reviewed-plan", "before.json"],
    [*COMPARE, "--before-sha256", "0" * 64, "--json", "delta.json"],
    [*COMPARE, "--after-sha256", "0" * 64, "--json", "delta.json"],
    [*COMPARE, "--verify", "after.json"],
])
def test_invalid_pins_or_replay_write_no_formats(captures, args):
    before = _files()
    assert main([*args, "--junit", "result.xml", "--html", "result.html"]) == 2
    assert _files() == before


@pytest.mark.parametrize("args", [VERIFY, [*COMPARE, "--json", "result.json"]])
def test_rehashed_false_verdict_cannot_create_reports(captures, args):
    source = captures["after.json"]
    source["report"]["requirements_met"] = True
    del source["evidence_sha256"]
    source["evidence_sha256"] = canonical_sha256(source)
    Path("after.json").write_text(json.dumps(source))
    before = _files()
    assert main([*args, "--junit", "result.xml", "--html", "result.html"]) == 2
    assert _files() == before


@pytest.mark.parametrize("args", [VERIFY, [*COMPARE, "--json", "result.json"]])
@pytest.mark.parametrize("xml,html", [
    ("after.json", "result.html"), ("result.xml", "before.json"),
    ("missing/result.xml", "result.html"), ("result.html", "result.html"),
    ("sub/../result.html", "result.html"), ("RESULT.HTML", "result.html"),
])
def test_output_preflight_never_creates_a_partial_set(captures, args, xml, html):
    Path("sub").mkdir()
    before = _files()
    assert main([*args, "--html", html, "--junit", xml]) == 2
    assert _files() == before and not Path("missing").exists()


def test_junit_cannot_alias_comparison_json_or_a_dangling_link(captures):
    args = [*COMPARE, "--html", "result.html", "--json", "result.json", "--junit"]
    before = _files()
    assert main([*args, "result.json"]) == 2
    assert _files() == before
    try:
        Path("link.xml").symlink_to("target.xml")
    except OSError:
        pytest.skip("symlink creation unavailable")
    assert main([*args, "link.xml"]) == 2
    assert _files() == before and Path("link.xml").is_symlink()


@pytest.mark.parametrize("args,renderer", [
    (VERIFY, "render_scan_junit"),
    ([*COMPARE, "--json", "result.json"], "render_comparison_junit"),
])
def test_renderer_failure_precedes_every_write(captures, monkeypatch, args, renderer):
    def fail(*args, **kwargs):
        raise ValueError("projection unavailable")

    monkeypatch.setattr(junit, renderer, fail)
    before = _files()
    assert main([*args, "--html", "result.html", "--junit", "result.xml"]) == 2
    assert _files() == before
