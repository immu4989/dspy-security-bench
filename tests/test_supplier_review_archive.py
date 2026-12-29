"""Exercise the supplier reviewer on a recipient machine outside the checkout."""

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from dspy_security_bench.supplychain.cli import main as bom

ROOT = Path(__file__).resolve().parents[1]
BUILDER = "scripts/build_supplier_reviewer.py"
LAUNCHER = "scripts/review_suppliers.py"
# Independent of the builder: adding code to the portable tool requires review.
SOURCES = {
    "LICENSE",
    "NOTICE",
    "dspy_security_bench/jsonio.py",
    "dspy_security_bench/outputio.py",
    *(
        f"dspy_security_bench/supplychain/{name}.py"
        for name in (
            "aibom_policy",
            "intake",
            "mlbom",
            "portfolio",
            "portfolio_cli",
            "portfolio_demo",
            "portfolio_html",
            "proof",
            "spdxai",
        )
    ),
}
MARKERS = {"dspy_security_bench/__init__.py", "dspy_security_bench/supplychain/__init__.py"}


def _run(cwd, program, *args, code=0, flags=("-I", "-S")):
    env = {
        k: os.environ[k]
        for k in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR")
        if k in os.environ
    }
    result = subprocess.run(
        [sys.executable, *flags, program, *args],
        cwd=cwd,
        env={**env, "PYTHONPATH": str(cwd)},
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == code, (args, result.stdout, result.stderr)
    assert "Traceback" not in result.stderr
    return result


@pytest.fixture(scope="module")
def reviewer(tmp_path_factory):
    folder = tmp_path_factory.mktemp("trusted")
    path = folder / "reviewer.pyz"
    result = _run(folder, ROOT / BUILDER, "--out", path)
    assert hashlib.sha256(path.read_bytes()).hexdigest() in result.stdout
    return path


def _checkout(folder):
    for name in SOURCES | {BUILDER, LAUNCHER, "scripts/reviewer_archive.py"}:
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, path)
        os.utime(path, (1_000_000_000, 1_000_000_000))


def test_reproducible_reviewed_members_only(tmp_path, reviewer):
    checkout = tmp_path / "other checkout"
    _checkout(checkout)
    for name in (
        ".env",
        "examples/local.json",
        "dspy_security_bench/supplychain/cli.py",
        "dspy_security_bench/supplychain/__init__.py",
        "dspy_security_bench/mission/loader.py",
        "dspy_security_bench/supplychain/__pycache__/local.pyc",
    ):
        path = checkout / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"raise RuntimeError('ambient-file-canary')")
    copy = tmp_path / "another name.pyz"
    _run(tmp_path, checkout / BUILDER, "--out", copy)
    assert copy.read_bytes() == reviewer.read_bytes()
    with zipfile.ZipFile(reviewer) as archive:
        assert archive.namelist() == sorted(SOURCES | MARKERS | {"__main__.py"})
        assert archive.read("__main__.py") == (ROOT / LAUNCHER).read_bytes()
        for marker in MARKERS:
            assert archive.read(marker) == b""
        for name in SOURCES:
            assert archive.read(name) == (ROOT / name).read_bytes()
        for info in archive.infolist():
            assert info.date_time == (1980, 1, 1, 0, 0, 0)
            assert info.compress_type == zipfile.ZIP_STORED
            assert info.create_system == 3 and info.external_attr == 0o100644 << 16


@pytest.mark.parametrize("flags", [("-I",), ("-S",)])
def test_each_entry_point_requires_both_flags(tmp_path, reviewer, flags):
    for program, args in (
        (ROOT / BUILDER, ["--out", "unsafe.pyz"]),
        (ROOT / LAUNCHER, ["demo", "--out", "unsafe"]),
        (reviewer, ["demo", "--out", "unsafe"]),
    ):
        assert "-I -S" in _run(tmp_path, program, *args, flags=flags, code=2).stderr
    assert not list(tmp_path.iterdir())


def test_builder_never_overwrites(tmp_path):
    existing = tmp_path / "existing.pyz"
    existing.write_bytes(b"keep")
    _run(tmp_path, ROOT / BUILDER, "--out", existing, code=2)
    assert existing.read_bytes() == b"keep"


def test_linked_source_and_output_paths_are_refused(tmp_path, reviewer):
    checkout, real = tmp_path / "checkout", tmp_path / "real"
    real.mkdir()
    _checkout(checkout)
    source = checkout / "dspy_security_bench/supplychain/proof.py"
    original = source.with_suffix(".original")
    source.rename(original)
    try:
        source.symlink_to(original)
        (tmp_path / "linked").symlink_to(real, target_is_directory=True)
        (tmp_path / "dangling.pyz").symlink_to(real / "new.pyz")
    except OSError:
        pytest.skip("symlinks unavailable")
    _run(tmp_path, checkout / BUILDER, "--out", "from-link.pyz", code=2)
    _run(tmp_path, ROOT / BUILDER, "--out", "dangling.pyz", code=2)
    _run(tmp_path, ROOT / BUILDER, "--out", "linked/reviewer.pyz", code=2)
    _run(tmp_path, reviewer, "demo", "--out", "linked/demo", code=2)
    examples = ROOT / "examples"
    _run(
        tmp_path,
        reviewer,
        "create",
        "--out-dir",
        "linked/pack",
        "--manifest",
        examples / "ai-supplier-portfolio.json",
        "--policy",
        examples / "ai-bom-disclosure-policy.json",
        "--source-root",
        examples,
        code=2,
    )
    assert not (tmp_path / "from-link.pyz").exists() and not list(real.iterdir())


def _files(folder):
    return {p.relative_to(folder): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


def test_demo_and_readme_work_from_untrusted_directory(tmp_path, reviewer):
    for name in (
        "json.py",
        "sitecustomize.py",
        "dspy_security_bench/__init__.py",
        "local_runner.py",
    ):
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.write_text("open('imported', 'w').close()\nraise RuntimeError('shadow import')\n")
    (tmp_path / ".dspy-security-bench.yaml").write_text("agent: {import: 'local_runner:build'}\n")
    _run(tmp_path, ROOT / LAUNCHER, "demo", "--out", "source")
    _run(tmp_path, reviewer, "demo", "--out", "portable")
    assert not (tmp_path / "imported").exists()
    demo = tmp_path / "portable"
    assert _files(demo) == _files(tmp_path / "source")
    lines = (demo / "README.md").read_text(encoding="utf-8").splitlines()
    commands = [shlex.split(line) for line in lines if line.startswith("python ")]
    expected = [(1, "owner_review_required"), (2, "input_invalid"), (0, "requirements_met")]
    for command, (code, decision) in zip(commands, expected, strict=True):
        assert command[:4] == ["python", "-I", "-S", "/trusted/reviewer.pyz"]
        result = json.loads(_run(demo, reviewer, *command[4:], code=code).stdout)
        assert result["verified"] and result["decision"] == decision and result["exit_code"] == code


def test_real_intake_and_pinned_replay_match_installed_cli(tmp_path, reviewer, capsys):
    examples = ROOT / "examples"
    roster, policy = (
        examples / "ai-supplier-portfolio.json",
        examples / "ai-bom-disclosure-policy.json",
    )
    common = [
        "--manifest",
        str(roster),
        "--policy",
        str(policy),
        "--source-root",
        str(examples),
        "--fail-on-findings",
    ]
    native, portable = tmp_path / "native", tmp_path / "portable"
    assert bom(["intake-ai-portfolio", "--out-dir", str(native), *common]) == 1
    create = ["create", "--out-dir", str(portable), *common]
    assert _run(tmp_path, reviewer, *create, code=1).stdout == capsys.readouterr().out
    _run(tmp_path, reviewer, *create, code=2)
    assert _files(native) == _files(portable)
    verify = [
        *common,
        "--json",
        "--expected-manifest-file-sha256",
        hashlib.sha256(roster.read_bytes()).hexdigest(),
        "--expected-policy-file-sha256",
        hashlib.sha256(policy.read_bytes()).hexdigest(),
    ]
    assert bom(["verify-ai-portfolio", str(native), *verify]) == 1
    result = _run(tmp_path, reviewer, "verify", portable, *verify, code=1)
    assert result.stdout == capsys.readouterr().out
    assert json.loads(result.stdout)["pins"] == {"manifest": "matched", "policy": "matched"}
    (portable / "review.html").write_text("changed-review-canary")
    rejected = _run(tmp_path, reviewer, "verify", portable, *verify, code=2)
    assert not rejected.stderr and "changed-review-canary" not in rejected.stdout
    report = json.loads(rejected.stdout)
    assert not report["verified"] and report["reason"] == "pack_mismatch"
    assert report["decision"] == "not_evaluated" and report["summary"] is None


def test_archive_commands_attempt_no_network_or_process_access(tmp_path, reviewer):
    # Isolation flags alone still allow sockets and process creation. Track even
    # attempted operations that the command catches and translates into a result.
    program = """
import runpy, sys
events = []
def guard(event, args):
    if event.startswith("socket.") or event in (
        "subprocess.Popen", "os.system", "os.posix_spawn", "os.exec", "os.fork",
    ):
        events.append(event)
        raise RuntimeError("unexpected external access")
sys.addaudithook(guard)
archive = sys.argv[1]
def invoke(expected, *args):
    sys.argv = [archive, *args]
    try:
        runpy.run_path(archive, run_name="__main__")
    except SystemExit as exc:
        assert exc.code == expected, exc.code
    else:
        raise AssertionError("launcher did not propagate an exit code")
invoke(0, "demo", "--out", "demo")
common = ["--manifest", "demo/inputs/findings/manifest.json", "--policy", "demo/inputs/policy.json",
          "--source-root", "demo/inputs/findings", "--fail-on-findings"]
invoke(1, "create", "--out-dir", "new", *common)
invoke(1, "verify", "new", *common, "--json")
assert not events, events
"""
    _run(tmp_path, "-c", program, reviewer)
