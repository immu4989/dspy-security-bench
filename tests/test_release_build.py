"""Locked release environments and exact rebuilding; no model/provider calls."""

import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from packaging.requirements import Requirement

from scripts import check_distribution_contents as inventory

ROOT = Path(__file__).resolve().parents[1]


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
    subprocess.run(["bash", "-n"], input=script, text=True, check=True, timeout=5)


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
