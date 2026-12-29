"""Run the reliability walkthrough and CI job exactly as documented, without a shell."""

import json
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]


def _commands(guide, heading):
    text = (ROOT / "docs" / guide).read_text(encoding="utf-8")
    section = text.split(heading + "\n", 1)[1].split("\n#", 1)[0]
    for line in section.replace("\\\n", "").splitlines():
        if line.startswith("python "):
            args = shlex.split(line)
            assert args[:5] == ["python", "-I", "-S", "scripts/review_scan.py", "study"]
            yield [sys.executable, "-I", "-S", str(ROOT / args[3]), *args[4:]]


def _run(directory, args, expected):
    result = subprocess.run(args, cwd=directory, capture_output=True, text=True, timeout=20)
    assert result.returncode == expected, (args, result.stdout, result.stderr)


def test_reliability_guide_and_pinned_ci_job(tmp_path):
    commands = _commands("scan-studies.md", "## Which tasks never succeed?")
    for args, code in zip(commands, (0, 0, 0, 1, 1), strict=True):
        _run(tmp_path, args, code)

    trials = tmp_path / "trials"
    assert (trials / "review.html").is_file()
    failures = ET.parse(trials / "tasks.xml").findall(".//testcase[failure]")
    assert [node.attrib["name"].split(".")[1] for node in failures] == ["task_minimum"]
    for name, misses in (
        ("concentrated-reliability", 2),
        ("rotated-reliability", 0),
        ("rotated-two", 4),
    ):
        summary = json.loads((trials / f"{name}.json").read_bytes())["summary"]
        assert summary["original_requirements_met"] and summary["successful_task_trials"] == 28
        assert summary["below_minimum"] == misses

    # Use the same rotated evidence to check the CI example with an explicit two-trial floor.
    shutil.copyfile(trials / "rotated.json", tmp_path / "study-bundle.json")
    bundle = json.loads((trials / "rotated.json").read_bytes())
    pins = {
        "$REVIEWED_STUDY_PLAN_SHA256": bundle["study"]["plan"]["plan_sha256"],
        "$REVIEWED_BUNDLE_SHA256": bundle["bundle_sha256"],
    }
    (command,) = _commands("ci.md", "#### Check repeated tasks in CI")
    assert pins.keys() <= set(command)
    _run(tmp_path, [pins.get(arg, arg) for arg in command], 1)
    assert (tmp_path / "reliability.json").read_bytes() == (
        trials / "rotated-two.json"
    ).read_bytes()
    assert ET.parse(tmp_path / "reliability.xml").getroot().get("failures") == "1"
