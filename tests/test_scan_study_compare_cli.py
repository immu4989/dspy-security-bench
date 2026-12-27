"""Exercise recipient decisions through the real scan command, with no agent execution."""

import json
from xml.etree import ElementTree as ET

import pytest

from dspy_security_bench.scan.cli import main
from scripts.report_pytest_failures import report_failures

DEMO = ["study", "demo", "--compare", "--out", "input"]
COMPARE = ["study", "compare", "input/before.json", "input/after.json"]
OUTPUT = ["--json", "result.json", "--html", "review.html", "--junit", "review.xml"]
STRICT = "--fail-on-regression"
RELAXED = [arg for axis in ("utility", "joint", "security", "clean") for arg in (f"--max-{axis}-declines", "1")]


@pytest.fixture
def replay(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(DEMO) == 0
    return tmp_path


def test_matching_pins_reports_and_annotation_ids(replay, capsys):
    pins = []
    for side in ("before", "after"):
        bundle = json.loads((replay / f"input/{side}.json").read_bytes())
        pins.extend([f"--{side}-sha256", bundle["bundle_sha256"]])
    assert main([*COMPARE, *pins, *OUTPUT, STRICT]) == 1
    report = json.loads((replay / "result.json").read_bytes())
    assert report == json.loads((replay / "input/comparison.json").read_bytes())
    assert report["comparison_sha256"] in (replay / "review.html").read_text(encoding="utf-8")
    output = capsys.readouterr().out
    assert "secure_and_useful: 8/12 -> 8/12; declines=1" in output
    assert "case-0" not in output
    xml = (replay / "review.xml").read_bytes()
    assert b"case-0" not in xml and b"fictional" not in xml and b"review.xml" not in xml
    assert ET.fromstring(xml).find(".//property[@name='review_digest']").get("value") == report["comparison_sha256"]
    report_failures(replay / "review.xml")
    assert capsys.readouterr().out.count("::error title=Repeated upgrade - ") == 4


def test_verify_cannot_silently_adopt_someone_elses_allowances(replay):
    assert main([*COMPARE, *RELAXED, STRICT, "--json", "relaxed.json"]) == 0
    verify = [*COMPARE, "--verify", "relaxed.json"]
    assert main([*verify, "--html", "bad.html", "--junit", "bad.xml"]) == 2
    assert not (replay / "bad.html").exists() and not (replay / "bad.xml").exists()
    assert main([*verify, *RELAXED, STRICT]) == 0
    assert main([*COMPARE, "--verify", "input/comparison.json"]) == 0
    assert main([*COMPARE, "--verify", "input/comparison.json", STRICT]) == 1


def test_coverage_failure_does_not_count_as_a_case_regression(replay, capsys):
    assert main(["study", "demo", "--out", "incomplete"]) == 0
    assert main(["study", "bundle", "incomplete/manifest.json", "--out", "partial.json"]) == 0
    cmd = ["study", "compare", "partial.json", "partial.json"]
    assert main(cmd) == 0
    assert main([*cmd, *OUTPUT, STRICT]) == 1
    summary = json.loads((replay / "result.json").read_bytes())["summary"]
    assert not summary["comparable"] and not summary["axes"]
    assert "no case changes assessed" in capsys.readouterr().out
    xml = ET.parse(replay / "review.xml")
    failed, = xml.findall(".//testcase[failure]")
    assert ".coverage." in failed.get("name")
    assert len(xml.findall(".//testcase[skipped]")) == 3
    assert "Comparison incomplete" in (replay / "review.html").read_text(encoding="utf-8")


@pytest.mark.parametrize("problem", [
    "before-pin", "after-pin", "alias", "occupied", "duplicate-key", "render", "tampered", "limit",
])
def test_errors_publish_no_new_reports(replay, monkeypatch, capsys, problem):
    args = [*COMPARE, *OUTPUT]
    if problem.endswith("-pin"):
        args += ["--" + problem.replace("-pin", "-sha256"), "0" * 64]
    elif problem == "alias":
        args[-1] = "REVIEW.HTML"
    elif problem == "occupied":
        (replay / "review.xml").write_bytes(b"PRIVATE-keep")
    elif problem == "duplicate-key":
        (replay / COMPARE[2]).write_bytes(b'{"PRIVATE":1,"PRIVATE":2}')
    elif problem == "tampered":
        path = replay / COMPARE[3]
        source = json.loads(path.read_bytes())
        source["study"]["cases"][0]["security"]["successes"] = 2
        path.write_text(json.dumps(source))
    elif problem == "limit":
        args += ["--max-clean-declines", "-1"]
    elif problem == "render":
        def fail(*args, **kwargs):
            raise ValueError("PRIVATE-raw-error")

        monkeypatch.setattr("dspy_security_bench.scan.junit.render_study_comparison_junit", fail)
    assert main(args) == 2
    assert "PRIVATE" not in capsys.readouterr().err
    assert not (replay / "result.json").exists() and not (replay / "review.html").exists()
    if problem == "occupied":
        assert (replay / "review.xml").read_bytes() == b"PRIVATE-keep"
    else:
        assert not (replay / "review.xml").exists() and not (replay / "REVIEW.HTML").exists()
