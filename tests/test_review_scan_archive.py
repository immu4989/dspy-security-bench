"""Build a portable reviewer from trusted sources; exercise it outside the checkout."""

import hashlib
import json
import os
import runpy
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[1]
BUILDER = "scripts/build_scan_reviewer.py"
# Independent of the builder's own allowlist. Adding a live CLI, agent or
# another package to the distribution must be a deliberate review decision.
SOURCES = {
    "LICENSE", "NOTICE", "dspy_security_bench/intervals.py", "dspy_security_bench/jsonio.py",
    "dspy_security_bench/outputio.py", "dspy_security_bench/tool_limits.py",
    *(f"dspy_security_bench/scan/{name}.py" for name in (
        "__init__", "calibration_review", "compare", "compare_html", "config", "demo", "evidence", "evidence_html",
        "gate", "junit", "outcomes", "plan_reference", "policy_html", "policy_review", "preflight",
        "retention", "retention_demo", "reviewer", "study", "study_bundle", "study_compare",
        "study_compare_demo", "study_compare_html",
        "study_demo", "study_html", "study_reliability", "study_reliability_demo", "study_reliability_html",
    )),
}


def _run(cwd, program, *args, code=0, flags=("-I", "-S")):
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG")
           if k in os.environ}
    env["PYTHONPATH"] = str(cwd)
    result = subprocess.run(
        [sys.executable, *flags, str(program), *args], cwd=cwd, env=env,
        capture_output=True, text=True, timeout=20, check=False,
    )
    assert result.returncode == code, (args, result.stdout, result.stderr)
    assert "Traceback" not in result.stderr
    return result


def _build(directory, *, root=ROOT, name="reviewer.pyz"):
    path = directory / name
    result = _run(directory, root / BUILDER, "--out", name)
    assert hashlib.sha256(path.read_bytes()).hexdigest() in result.stdout
    return path


def test_retention_round_trip_in_isolated_archive(tmp_path):
    path = _build(tmp_path)
    _run(tmp_path, path, "demo", "--retention", "--out", "teaching")
    for prefix, code in (("concentrated", 0), ("distributed", 1)):
        args = ["verify", f"teaching/{prefix}.json", "--verify-retention",
                f"teaching/{prefix}-retention.json", "--fail-on-shortfalls"]
        _run(tmp_path, path, *args, "--max-unretained-tasks", "1", "--junit", f"{prefix}.xml", code=code)
        assert ET.parse(tmp_path / f"{prefix}.xml").getroot().get("failures") == str(code)
        _run(tmp_path, path, *args, "--max-unretained-tasks", "3", "--html", "wrong.html", code=2)
        assert not (tmp_path / "wrong.html").exists()
    _run(tmp_path, path, "calibrate", "--out", "no-execution", code=2)
    assert not (tmp_path / "no-execution").exists()


def test_archive_is_reproducible_from_only_reviewed_sources(tmp_path, monkeypatch):
    first = _build(tmp_path)
    checkout = tmp_path / "different checkout"
    for name in SOURCES | {BUILDER, "scripts/reviewer_archive.py", "scripts/review_scan.py"}:
        target = checkout / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, target)
        target.chmod(0o755)
        os.utime(target, (1_000_000_000, 1_000_000_000))
    for name in (".env", "dspy_security_bench/scan/cli.py", "dspy_security_bench/agents/private.py",
                 "dspy_security_bench/scan/untracked.py", "dspy_security_bench/scan/nested/project.py"):
        target = checkout / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"raise RuntimeError('synthetic-private-input')")
    other = _build(tmp_path, root=checkout, name="another name.pyz")
    assert first.read_bytes() == other.read_bytes()
    with zipfile.ZipFile(first) as archive:
        expected = SOURCES | {"__main__.py", "dspy_security_bench/__init__.py"}
        assert archive.namelist() == sorted(expected)
        assert archive.read("dspy_security_bench/__init__.py") == b""
        assert archive.read("__main__.py") == (ROOT / "scripts/review_scan.py").read_bytes()
        assert b"Apache License" in archive.read("LICENSE")
        for name in SOURCES:
            assert archive.read(name) == (ROOT / name).read_bytes()
        for info in archive.infolist():
            # Fixed DOS epoch and Unix creator/mode even on a Windows builder.
            assert info.date_time == (1980, 1, 1, 0, 0, 0)
            assert info.create_system == 3 and info.external_attr == 0o100644 << 16
            assert info.compress_type == zipfile.ZIP_STORED

    # Simulate Windows' ZipInfo default even when CI runs on Unix, where
    # omitting the explicit create_system assignment would otherwise pass.
    original_init = zipfile.ZipInfo.__init__

    def dos_init(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        self.create_system = 0

    monkeypatch.setattr(zipfile.ZipInfo, "__init__", dos_init)
    build = runpy.run_path(str(ROOT / BUILDER))["build"]
    assert build(checkout) == first.read_bytes()


@pytest.mark.parametrize("flags", [("-I",), ("-S",)])
def test_builder_and_archive_require_both_isolation_flags(tmp_path, flags):
    path = _build(tmp_path)
    for program, args in ((ROOT / BUILDER, ["--out", "unsafe.pyz"]), (path, ["demo", "--out", "unsafe"])):
        result = _run(tmp_path, program, *args, flags=flags, code=2)
        assert "-I -S" in result.stderr
    assert not (tmp_path / "unsafe.pyz").exists() and not (tmp_path / "unsafe").exists()


def test_no_overwrite_or_live_dispatch_from_shadow_directory(tmp_path):
    path = _build(tmp_path)
    original = path.read_bytes()
    _run(tmp_path, ROOT / BUILDER, "--out", path.name, code=2)
    assert path.read_bytes() == original
    for name in ("json.py", "xml.py", "sitecustomize.py", "dspy_security_bench/__init__.py", "local_runner.py"):
        shadow = tmp_path / name
        shadow.parent.mkdir(exist_ok=True)
        shadow.write_text("open('imported', 'w').close()\nraise RuntimeError('unexpected import')\n")
    _run(tmp_path, path, "demo", "--out", "demo")
    review = (tmp_path / "demo/review.html").read_bytes()
    _run(tmp_path, path, "verify", "demo/before.json", "--junit", "original.xml")
    original_xml = (tmp_path / "original.xml").read_bytes()
    _run(tmp_path, path, "--agent", "local_runner:build", "--evidence-json", "live.json", code=2)
    _run(tmp_path, path, "--integration-root", ".", code=2)
    assert not (tmp_path / "imported").exists() and not (tmp_path / "live.json").exists()
    _run(tmp_path, path, "verify", "demo/before.json", "--html", "demo/review.html", "--junit", "blocked.xml", code=2)
    assert (tmp_path / "demo/review.html").read_bytes() == review
    assert not (tmp_path / "blocked.xml").exists()
    _run(tmp_path, path, "verify", "demo/after.json", "--html", "blocked.html", "--junit", "original.xml", code=2)
    assert (tmp_path / "original.xml").read_bytes() == original_xml
    assert not (tmp_path / "blocked.html").exists()
    _run(tmp_path, path, "verify", "demo/before.json", "--expected-sha256", "0" * 64,
         "--html", "invalid.html", "--junit", "invalid.xml", code=2)
    assert not (tmp_path / "invalid.html").exists() and not (tmp_path / "invalid.xml").exists()


def test_archive_junit_identities_survive_changed_outcomes(tmp_path):
    path = _build(tmp_path)
    _run(tmp_path, path, "demo", "--out", "demo")
    identities = []
    for name, failures in (("before", 0), ("after", 2)):
        run = tmp_path / name
        run.mkdir()
        _run(run, path, "compare", "../demo/before.json", f"../demo/{name}.json", "--junit", "trends.xml")
        raw = (run / "trends.xml").read_bytes()
        assert not any(label in raw for label in (b"fictional-agent-not-a-model", b"before.json", b"trends.xml"))
        root = ET.fromstring(raw)
        assert len(root.findall("testsuite/testcase/failure")) == failures
        identities.append({(c.attrib["classname"], c.attrib["name"]) for c in root.findall("testsuite/testcase")})
    assert len(identities[0]) == 2 and identities[0] == identities[1]


def test_offline_archive_matches_native_commands_and_frozen_demo(tmp_path, monkeypatch):
    from dspy_security_bench.scan.cli import main as scan

    path = _build(tmp_path)
    native, portable = tmp_path / "native", tmp_path / "recipient"
    native.mkdir()
    portable.mkdir()
    commands = [
        (0, ["demo", "--out", "demo"]),
        (0, ["verify", "demo/before.json", "--html", "before.html", "--junit", "before.xml"]),
        (1, ["verify", "demo/after.json", "--fail-on-shortfalls", "--junit", "after.xml"]),
        (1, ["compare", "demo/before.json", "demo/after.json", "--verify", "demo/comparison.json",
             "--html", "compared.html", "--fail-on-regression", "--junit", "compared.xml"]),
        (0, ["policy", "init", "demo/before.json", "--out", "policy.json"]),
        (0, ["policy", "review", "demo/before.json", "--policy", "policy.json",
             "--out", "review.json", "--html", "policy.html"]),
        (0, ["study", "demo", "--include-clean-controls", "--out", "study"]),
        (1, ["study", "review", "study/manifest.json", "--verify", "study/study.json",
             "--fail-on-shortfalls", "--junit", "study.xml"]),
        (0, ["study", "bundle", "study/manifest.json", "--out", "bundle.json"]),
        (1, ["study", "verify-bundle", "bundle.json", "--html", "study.html", "--fail-on-shortfalls",
             "--junit", "bundle.xml"]),
        (0, ["study", "demo", "--compare", "--out", "upgrade"]),
        (0, ["study", "demo", "--reliability", "--out", "reliability"]),
        (1, ["study", "reliability", "reliability/concentrated.json", "--min-successful-trials", "1",
             "--verify", "reliability/concentrated-reliability.json", "--html", "reliability.html",
             "--junit", "reliability.xml", "--fail-on-shortfalls"]),
        (1, ["study", "compare", "upgrade/before.json", "upgrade/after.json",
             "--verify", "upgrade/comparison.json", "--html", "upgrade.html", "--junit", "upgrade.xml",
             "--fail-on-regression"]),
    ]
    for code, args in commands:
        with monkeypatch.context() as scoped:
            scoped.chdir(native)
            assert scan(args) == code
        _run(portable, path, *args, code=code)

    def files(folder):
        return {p.relative_to(folder): p.read_bytes() for p in folder.rglob("*") if p.is_file()}

    assert files(native) == files(portable)
    for name, tests, failures in (("before", 1, 1), ("after", 1, 1), ("compared", 2, 2),
                                  ("study", 3, 1), ("bundle", 3, 1), ("upgrade", 5, 4), ("reliability", 3, 1)):
        root = ET.parse(portable / f"{name}.xml").getroot()
        assert root.tag == "testsuites"
        assert len(root.findall("testsuite/testcase")) == tests
        assert len(root.findall("testsuite/testcase/failure")) == failures
    for name in ("before.json", "after.json", "comparison.json"):
        assert (portable / "demo" / name).read_text(encoding="utf-8") == (
            ROOT / "site/scan-review" / name
        ).read_text(encoding="utf-8")
    assert (portable / "study.html").read_bytes() == (portable / "study/review.html").read_bytes()

    # Repeat from the archive under an audit hook: isolation alone does not
    # prevent the standard library from opening a socket or launching a client.
    audited = tmp_path / "audited"
    audited.mkdir()
    program = """
import json, sys
attempts = []
def offline(event, args):
    if event.startswith("socket.") or event in ("os.system", "subprocess.Popen"):
        attempts.append(event)
        raise RuntimeError("unexpected external access")
sys.addaudithook(offline)
sys.path.insert(0, sys.argv[1])
from dspy_security_bench.scan.reviewer import main
for code, args in json.loads(sys.argv[2]):
    assert main(args) == code
assert not attempts, attempts
"""
    _run(audited, "-c", program, str(path), json.dumps(commands))
    assert files(audited) == files(portable)
