"""Locked release environments and exact rebuilding; no model/provider calls."""

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest
import yaml
from packaging.requirements import Requirement

from scripts import check_distribution_contents as inventory
from scripts.build_scan_reviewer import INPUTS as REVIEWER_INPUTS
from scripts.build_scan_reviewer import build
from scripts.build_supplier_reviewer import INPUTS as SUPPLIER_INPUTS
from scripts.build_supplier_reviewer import build as build_suppliers

ROOT = Path(__file__).resolve().parents[1]


def _release_bash(platform=sys.platform):
    """Use Git for Windows Bash, never the unrelated System32 WSL launcher."""
    if platform == "win32":
        git = shutil.which("git")
        if git:
            executable = Path(git).resolve()
            for root in (executable.parent, *list(executable.parents)[1:3]):
                candidate = root / "bin" / "bash.exe"
                if candidate.is_file():
                    return str(candidate)
        raise RuntimeError("release syntax checks require Bash from Git for Windows")
    executable = shutil.which("bash")
    if not executable:
        raise RuntimeError("release syntax checks require Bash")
    return executable


def _check_release_bash_syntax(script):
    # Text-mode stdin translates LF to CRLF on Windows, breaking Bash syntax.
    subprocess.run([_release_bash(), "--noprofile", "--norc", "-n"],
                   input=script.encode("utf-8"), check=True, timeout=5)


def locked_requirements():
    text = (ROOT / "scripts/release-tools.lock").read_text()
    result = {}
    for line in text.replace("\\\n", " ").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        requirement, *hashes = line.split("--hash=")
        parsed = Requirement(requirement.strip())
        assert len(parsed.specifier) == 1 and next(iter(parsed.specifier)).operator == "=="
        assert not parsed.url and not parsed.extras and hashes
        assert all(re.fullmatch(r"sha256:[0-9a-f]{64}", h.strip()) for h in hashes)
        assert parsed.name not in result
        result[parsed.name] = parsed
    return result


def test_release_tool_lock_has_exact_hashed_requirements_and_declared_roots():
    locked = locked_requirements()
    roots = [Requirement(line) for line in (ROOT / "scripts/release-tools.in").read_text().splitlines()
             if line.strip() and not line.startswith("#")]
    assert {r.name for r in roots} == {"build", "hatchling", "twine"}
    assert all(locked[r.name].specifier == r.specifier for r in roots)
    assert "/private/" not in (ROOT / "scripts/release-tools.lock").read_text()


def test_fresh_rebuild_is_a_required_readonly_release_gate():
    workflow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
    jobs = workflow["jobs"]
    assert jobs["attest"]["needs"] == ["build-and-verify", "rebuild"]
    rebuild = jobs["rebuild"]
    assert rebuild["needs"] == "build-and-verify" and rebuild["permissions"] == {"contents": "read"}
    steps = rebuild["steps"]
    assert any(s.get("uses", "").startswith("actions/checkout@") for s in steps)
    assert any(s.get("uses") == "./.github/actions/build-release" for s in steps)
    assert any("--compare-to rebuilt-dist" in s.get("run", "") for s in steps)
    assert not any(s.get("continue-on-error") for s in steps)
    action = yaml.safe_load((ROOT / ".github/actions/build-release/action.yml").read_text())
    script = action["runs"]["steps"][0]["run"]
    assert 'test ! -e "$tools_env"' in script and 'test ! -e "$RELEASE_OUT_DIR"' in script
    assert "uv venv --python 3.12.13" in script
    assert "--require-hashes --only-binary :all: scripts/release-tools.lock" in script
    assert 'uv pip check --python "$tool_python"' in script
    assert "-I -m build --no-isolation" in script and "--skip-dependency-check" not in script
    assert "-I -m twine check --strict" in script
    assert "SOURCE_DATE_EPOCH" in script and "TZ=UTC PYTHONHASHSEED=0" in script
    assert script.index("uv pip sync") < script.index("-I -m build") < script.index("-I -m twine")
    _check_release_bash_syntax(script)


@pytest.mark.parametrize("git_subdir", ["cmd", "bin", "mingw64/bin"])
def test_windows_syntax_check_selects_git_bash_not_wsl(tmp_path, monkeypatch, git_subdir):
    git = tmp_path / git_subdir / "git.exe"
    git.parent.mkdir(parents=True, exist_ok=True)
    git.write_bytes(b"synthetic executable path; not executed")
    bash = tmp_path / "bin/bash.exe"
    bash.parent.mkdir(parents=True, exist_ok=True)
    bash.write_bytes(b"synthetic executable path; not executed")
    monkeypatch.setattr(shutil, "which", lambda name: str(git) if name == "git" else pytest.fail("WSL lookup"))
    assert _release_bash("win32") == str(bash.resolve())


def test_missing_git_bash_is_a_failure_not_a_skipped_gate(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    with pytest.raises(RuntimeError, match="Git for Windows"):
        _release_bash("win32")


def test_shell_stdin_is_exact_utf8_without_platform_newline_translation(monkeypatch):
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: calls.append((args, kwargs)))
    _check_release_bash_syntax("# synthetic café\nif true; then\n  :\nfi\n")
    assert calls[0][1]["input"] == b"# synthetic caf\xc3\xa9\nif true; then\n  :\nfi\n"
    assert not calls[0][1].get("text")
    assert calls[0][1]["check"] is True
    assert calls[0][0][0][-1] == "-n"


def test_actual_bash_syntax_gate_rejects_invalid_shell():
    with pytest.raises(subprocess.CalledProcessError):
        _check_release_bash_syntax("if true; then\n")


def test_real_locked_tool_environment_and_two_source_tree_builds(tmp_path):
    executable = os.environ.get("DSB_RELEASE_TOOLS_PYTHON")
    if not executable:
        if os.environ.get("DSB_REQUIRE_RELEASE_BUILD") == "1":
            pytest.fail("mandatory locked release tool environment is missing")
        pytest.skip("separate hash-installed release environment required")
    # Check the actual tool runtime, not this test process's development packages.
    code = (
        "import json,importlib.metadata as m,sys,re;from packaging.markers import default_environment;"
        "print(json.dumps({'python':sys.version_info[:3],'environment':default_environment(),"
        "'packages':{re.sub(r'[-_.]+','-',d.metadata['Name'].lower()):d.version for d in m.distributions()}}))"
    )
    import json
    actual = json.loads(subprocess.check_output([executable, "-I", "-c", code], timeout=10))
    assert actual["python"] == [3, 12, 13]
    expected = {name: str(next(iter(req.specifier))).removeprefix("==")
                for name, req in locked_requirements().items()
                if req.marker is None or req.marker.evaluate(actual["environment"])}
    assert actual["packages"] == expected
    tracked = set(subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().rstrip("\0").split("\0"))
    captured = {name: (ROOT / name).read_bytes() for name in tracked}
    source_hashes = {name: hashlib.sha256(raw).hexdigest() for name, raw in captured.items()}
    version = re.search(r'^version = "([0-9.]+)"$', captured["pyproject.toml"].decode(), re.M).group(1)
    results = []
    env = {**os.environ, "SOURCE_DATE_EPOCH": "1795132800", "TZ": "UTC", "PYTHONHASHSEED": "0"}
    for label in ("first", "second-longer-path"):
        source = tmp_path / label
        source.mkdir()
        for name, raw in captured.items():
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        output = tmp_path / (label + "-dist")
        process = subprocess.run([executable, "-I", "-m", "build", "--no-isolation", "--outdir", str(output)],
                                 cwd=source, env=env, capture_output=True, timeout=120)
        assert process.returncode == 0, process.stdout.decode() + process.stderr.decode()
        subprocess.run([executable, "-I", "-m", "twine", "check", "--strict", *map(str, output.iterdir())],
                       check=True, capture_output=True, timeout=30)
        results.append(inventory.audited_digests(output, tracked, version, source_hashes))
    assert results[0] == results[1]

    # A byte-identical pair of releases could still both omit a reviewer input.
    # Rebuild from the audited sdist alone, writing only the known input paths.
    with tarfile.open(next(output.glob("*.tar.gz"))) as archive:
        members = {m.name.partition("/")[2]: m for m in archive if m.isfile()}
        for kind, inputs, assemble in (("scan", REVIEWER_INPUTS, build),
                                       ("supplier", SUPPLIER_INPUTS, build_suppliers)):
            recipient = tmp_path / ("disconnected-" + kind)
            builder = f"scripts/build_{kind}_reviewer.py"
            for name in (builder, "scripts/reviewer_archive.py", *inputs):
                target = recipient / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.extractfile(members[name]).read())
            subprocess.run([executable, "-I", "-S", builder, "--out", "reviewer.pyz"],
                           cwd=recipient, check=True, capture_output=True, timeout=20)
            assert (recipient / "reviewer.pyz").read_bytes() == assemble(ROOT)


def test_real_build_excludes_private_recovery_without_vcs_ignore_rules(tmp_path):
    executable = os.environ.get("DSB_RELEASE_TOOLS_PYTHON")
    if not executable:
        if os.environ.get("DSB_REQUIRE_RELEASE_BUILD") == "1":
            pytest.fail("mandatory locked release tools are missing")
        pytest.skip("locked release environment required")
    source, output = tmp_path / "source", tmp_path / "dist"
    source.mkdir()
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    # Exercise the real project's explicit archive exclusions independently of
    # both Git and the generated directory's normal ignore marker.
    assert "[tool.hatch.build]\n" not in project
    project = project.replace("[tool.hatch.build.targets.wheel]",
                              "[tool.hatch.build]\nignore-vcs = true\n\n[tool.hatch.build.targets.wheel]")
    (source / "pyproject.toml").write_text(project, encoding="utf-8")
    for name in ("README.md", "LICENSE", "NOTICE"):
        (source / name).write_bytes((ROOT / name).read_bytes())
    package = source / "dspy_security_bench"
    package.mkdir()
    (package / "__init__.py").write_bytes(b"# Synthetic packaging fixture\n")
    (package / "data").mkdir()
    (package / "data/public.json").write_bytes(b'{"synthetic":"public"}\n')
    marker = b"SYNTHETIC_PRIVATE_RECOVERY_MUST_NOT_SHIP"
    for name in (".dsb-runtime-root/previous", "nested/.dsb-runtime-local/recovery.json",
                 "dspy_security_bench/.dsb-runtime-package/candidate",
                 "dspy_security_bench/data/.dsb-runtime-nested/previous",
                 "dspy_security_bench/data/.dsb-runtime-private-note"):
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(marker)
    result = subprocess.run([executable, "-I", "-m", "build", "--no-isolation", "--outdir", str(output)],
                            cwd=source, capture_output=True, timeout=120)
    assert result.returncode == 0, result.stdout.decode() + result.stderr.decode()
    wheel, = output.glob("*.whl")
    sdist, = output.glob("*.tar.gz")
    direct_output = tmp_path / "direct-wheel"
    result = subprocess.run([executable, "-I", "-m", "build", "--wheel", "--no-isolation", "--outdir", str(direct_output)],
                            cwd=source, capture_output=True, timeout=120)
    assert result.returncode == 0, result.stdout.decode() + result.stderr.decode()
    direct_wheel, = direct_output.glob("*.whl")
    for candidate in (wheel, direct_wheel):
        with zipfile.ZipFile(candidate) as archive:
            assert "dspy_security_bench/data/public.json" in archive.namelist()
            for name in archive.namelist():
                assert ".dsb-runtime-" not in name
                assert marker not in archive.read(name)
    with tarfile.open(sdist) as archive:
        assert any(member.name.endswith("/dspy_security_bench/data/public.json") for member in archive.getmembers())
        for member in archive.getmembers():
            assert ".dsb-runtime-" not in member.name
            assert marker not in archive.extractfile(member).read()


@pytest.mark.parametrize("package", ["hatchling", "packaging"])
def test_real_installer_rejects_wrong_direct_and_transitive_hashes(tmp_path, package):
    executable = os.environ.get("DSB_RELEASE_TOOLS_PYTHON")
    uv = shutil.which(os.environ.get("DSB_RELEASE_UV", "uv"))
    if not executable or not uv:
        if os.environ.get("DSB_REQUIRE_RELEASE_BUILD") == "1":
            pytest.fail("mandatory locked-tool installer fixtures are missing")
        pytest.skip("pinned uv and populated hash-verified release cache required")
    runtime = subprocess.check_output([uv, "--version"], text=True, timeout=10)
    assert runtime.split()[1] == "0.12.3"
    original = (ROOT / "scripts/release-tools.lock").read_text().replace("\\\n", " ")
    block = re.search(r"^" + package + r"==[^\n]+", original, re.M).group()
    altered = re.sub(r"--hash=sha256:[0-9a-f]{64}", "--hash=sha256:" + "0" * 64, block)
    assert altered != block
    lock = tmp_path / "wrong.lock"
    lock.write_text(original.replace(block, altered))
    environment = tmp_path / "empty-tools"
    subprocess.run([uv, "venv", "--python", executable, str(environment)], check=True,
                   capture_output=True, timeout=20)
    python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    result = subprocess.run([uv, "pip", "sync", "--offline", "--python", str(python),
                             "--require-hashes", "--only-binary", ":all:", str(lock)],
                            capture_output=True, text=True, timeout=60)
    assert result.returncode != 0 and "hash mismatch" in result.stderr.lower(), result.stderr
