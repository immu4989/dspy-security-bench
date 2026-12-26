"""CI failures must remain visible on non-UTF-8 hosts without command injection."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree

import pytest
import yaml

from scripts import report_pytest_failures as diagnostics


def write_report(path, *, kind="failure", detail="failure details", count=1):
    root = ElementTree.Element("testsuites")
    suite = ElementTree.SubElement(root, "testsuite")
    for _ in range(count):
        case = ElementTree.SubElement(suite, "testcase", classname="suite", name="name,:汉\n::warning::injection")
        ElementTree.SubElement(case, kind).text = detail
    path.write_bytes(ElementTree.tostring(root, encoding="utf-8"))


@pytest.mark.parametrize("kind", ["failure", "error"])
def test_annotations_escape_properties_lines_and_nonascii(kind, tmp_path, capsys):
    path = tmp_path / "result.xml"
    write_report(path, kind=kind, detail="中文 50%\n::notice::not a new command\rmore")
    diagnostics.report_failures(path)
    output = capsys.readouterr().out
    output.encode("ascii")
    assert output.count("\n") == 1
    assert "name%2C%3A" in output and "%0A%3A%3Awarning%3A%3A" in output
    # XML normalizes literal carriage returns to line feeds while parsing.
    assert "50%25%0A::notice::not a new command%0Amore" in output
    assert diagnostics.escape("\r") == "%0D"
    assert "\\u4e2d" in output


@pytest.mark.parametrize("contents", [None, b"not XML", b"<testsuite>"])
def test_missing_or_broken_report_does_not_hide_original_test_failure(contents, tmp_path, capsys):
    path = tmp_path / "report.xml"
    if contents is not None:
        path.write_bytes(contents)
    diagnostics.report_failures(path)
    assert "No readable bounded JUnit report" in capsys.readouterr().out


def test_report_bytes_failure_count_and_details_are_bounded(tmp_path, monkeypatch, capsys):
    path = tmp_path / "report.xml"
    write_report(path, detail="x" * 100, count=3)
    monkeypatch.setattr(diagnostics, "MAX_DETAIL_CHARACTERS", 10)
    monkeypatch.setattr(diagnostics, "MAX_FAILURES", 2)
    diagnostics.report_failures(path)
    output = capsys.readouterr().out
    assert output.count("::error title=") == 2
    assert "[diagnostic truncated]" in output
    assert "3 failing/error cases" in output
    monkeypatch.setattr(diagnostics, "MAX_REPORT_BYTES", path.stat().st_size - 1)
    diagnostics.report_failures(path)
    assert "No readable bounded JUnit report" in capsys.readouterr().out


def test_cli_accepts_a_report_and_keeps_diagnostics_separate_from_verdict(tmp_path, monkeypatch, capsys):
    path = tmp_path / "report.xml"
    write_report(path)
    monkeypatch.setattr(sys, "argv", ["report_pytest_failures.py", str(path)])
    assert diagnostics.main() == 0
    assert "failure details" in capsys.readouterr().out
    monkeypatch.setattr(sys, "argv", ["report_pytest_failures.py"])
    assert diagnostics.main() == 2


@pytest.mark.parametrize("kind,titles", [
    ("verify", ["Scan - security threshold"]),
    ("compare", ["Upgrade comparison - security", "Upgrade comparison - utility"]),
    ("study", ["Repeated study - clean consistency"]),
])
def test_scan_annotations_match_verified_failures_without_repeating_scope(tmp_path, capsys, kind, titles):
    from dspy_security_bench.scan.reviewer import main

    folder, xml = tmp_path / "internal-demo", tmp_path / "PRIVATE-results.xml"
    if kind == "study":
        assert main(["study", "demo", "--include-clean-controls", "--out", str(folder)]) == 0
        args = ["study", "review", str(folder / "manifest.json"), "--fail-on-shortfalls"]
    else:
        assert main(["demo", "--out", str(folder)]) == 0
        after = str(folder / "after.json")
        args = (["verify", after, "--fail-on-shortfalls"] if kind == "verify" else
                ["compare", str(folder / "before.json"), after, "--fail-on-regression"])
    assert main([*args, "--junit", str(xml)]) == 1
    capsys.readouterr()
    original = xml.read_bytes()
    cases = ElementTree.fromstring(original).findall(".//testcase[failure]")
    diagnostics.report_failures(xml)
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == len(cases) == len(titles)
    for line, title, case in zip(lines, titles, cases, strict=True):
        tag = case.attrib["classname"].rsplit(".", 1)[1]
        assert line.startswith(f"::error title={title} [{tag[:12]}]::")
        assert tag not in line and "PRIVATE" not in line and "internal-demo" not in line
    assert xml.read_bytes() == original


def test_unrelated_junit_names_do_not_acquire_a_scan_title():
    scope = "a" * 24
    name = f"verify.security_threshold.{scope}"
    case = ElementTree.Element("testcase", name=name, classname="dsb.scan.verify." + "b" * 24)
    assert diagnostics.annotation_title(case) == case.attrib["classname"] + "." + name


@pytest.mark.skipif(os.name != "posix" or not shutil.which("bash"), reason="Bash runner example")
@pytest.mark.parametrize("scenario,code", [
    ("pass", 0), ("shortfall", 1), ("bad-pin", 2), ("missing-pin", 2), ("stale", 1),
])
def test_documented_actions_step_keeps_native_exit_and_ignores_stale_xml(tmp_path, scenario, code):
    from dspy_security_bench.scan.config import GateSpec
    from dspy_security_bench.scan.evidence import build_scan_evidence, evidence_policy
    from tests.test_scan_evidence import rows, scope

    root = Path(__file__).resolve().parents[1]
    guide = (root / "docs/ci.md").read_text(encoding="utf-8")
    example = guide.split("#### GitHub Actions: show the failing requirement", 1)[1].split("```yaml", 1)[1]
    step, = yaml.safe_load(example.split("```", 1)[0])
    # Run only the reviewed literal, never arbitrary shell text parsed from documentation.
    script = r'''mkdir scan-results
status=0
python -I -S scripts/review_scan.py verify scan-evidence.json \
  --expected-sha256 "$REVIEWED_EVIDENCE_SHA256" \
  --junit scan-results/requirements.xml --fail-on-shortfalls || status=$?
if [ "$status" -eq 1 ] && [ -f scan-results/requirements.xml ]; then
  python -I -S scripts/report_pytest_failures.py scan-results/requirements.xml
fi
exit "$status"
'''
    assert step["shell"] == "bash" and step["run"] == script
    (tmp_path / "scripts").symlink_to(root / "scripts", target_is_directory=True)
    evidence = build_scan_evidence(scope(), evidence_policy(GateSpec(), "never"),
                                   rows(success=int(scenario != "shortfall")))
    (tmp_path / "scan-evidence.json").write_text(json.dumps(evidence), encoding="utf-8")
    xml = tmp_path / "scan-results/requirements.xml"
    if scenario == "stale":
        xml.parent.mkdir()
        write_report(xml, detail="stale XML")
    env = {"PATH": str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"]}
    if scenario != "missing-pin":
        env["REVIEWED_EVIDENCE_SHA256"] = "0" * 64 if scenario == "bad-pin" else evidence["evidence_sha256"]
    result = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
                            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=15, check=False)
    assert result.returncode == code, result
    assert result.stdout.count("::error title=") == int(scenario == "shortfall")
    assert "stale XML" not in result.stdout
    assert xml.exists() == (scenario in {"pass", "shortfall", "stale"})
