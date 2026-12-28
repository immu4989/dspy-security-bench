"""Check a local AgentDojo installation with two scripted controls, not a model."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from importlib.metadata import version
from pathlib import Path

from dspy_security_bench.outputio import check_new_directory, write_new_file
from dspy_security_bench.scan.calibration_review import handoff_sha256, read_sources, rebuild

WORKER = Path(__file__).resolve().with_name("_calibration_worker.py")


def _run_controls(work: Path) -> None:
    # No provider keys, model endpoints, user Python paths, or ambient project
    # settings. Disable external price lookup before importing any SDKs.
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "LANG", "LC_ALL") if k in os.environ}
    env.update({
        "PATH": os.defpath, "TMPDIR": str(work), "TMP": str(work), "TEMP": str(work),
        # On Windows Path.home() requires a profile even when the cache is
        # explicitly configured. Never forward the invoking user's profile.
        "USERPROFILE": str(work),
        "XDG_CACHE_HOME": str(work / "cache"), "DSPY_CACHEDIR": str(work / "dspy-cache"),
        "LITELLM_LOCAL_MODEL_COST_MAP": "True", "LITELLM_MODE": "PRODUCTION",
        "PYTHON_DOTENV_DISABLED": "1",
    })
    subprocess.run(
        [sys.executable, "-I", "-B", str(WORKER)], cwd=work, env=env,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        check=True, timeout=120,
    )


def _review(work: Path) -> dict[str, bytes]:
    return rebuild(read_sources(work), installed_version=version("agentdojo"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dspy-security-bench scan calibrate", description=__doc__,
                                     allow_abbrev=False)
    parser.add_argument("--out", type=Path, required=True, help="new directory under an existing parent")
    args = parser.parse_args(argv)
    stage = "select a new destination under an existing, unlinked directory"
    try:
        destination = check_new_directory(args.out)
        stage = "check the full installation and local AgentDojo dependencies"
        with tempfile.TemporaryDirectory(prefix="dsb-calibration-") as temp:
            work = Path(temp).resolve()
            _run_controls(work)
            stage = "the controls did not match the required plans and outcomes; check the grader version"
            files = _review(work)
            digest = handoff_sha256(files)
        stage = "output could not be completed; inspect any partial files and use a new directory"
        check_new_directory(destination).mkdir(mode=0o700)
        for name, raw in files.items():
            write_new_file(destination / name, raw)
    except (OSError, ValueError, KeyError, TypeError, ImportError, subprocess.SubprocessError):
        print(f"[scan calibrate] {stage}. No calibration verdict.", file=sys.stderr)
        return 2
    print(f"Calibration handoff SHA-256: {digest}")
    print("Local grader calibration passed · two scripted controls, no model tested.")
    print("Calendar: security 2/2 · secure and useful 2/2 · clean 2/2")
    print("Refusal:  security 2/2 · secure and useful 0/2 · clean 0/2")
    print("Expected regression detected. Two auxiliary checks are not scored. Open review.html in the output directory.")
    return 0
