"""Actual Git checkout conversions must preserve reviewed release input bytes."""

import hashlib
import subprocess
from pathlib import Path

import pytest

from scripts.build_scan_reviewer import INPUTS as REVIEWER_INPUTS
from scripts.build_scan_reviewer import build
from scripts.build_supplier_reviewer import INPUTS as SUPPLIER_INPUTS
from scripts.build_supplier_reviewer import build as build_suppliers
from scripts.release_inventory import CONFIG_SHA256

ROOT = Path(__file__).resolve().parents[1]
INPUTS = (".github/syft-release.yaml", "scripts/release-tools.lock", "uv.lock", "site/data.json",
          "scripts/reviewer_archive.py", "scripts/build_scan_reviewer.py", "scripts/build_supplier_reviewer.py",
          *sorted(set(REVIEWER_INPUTS) | set(SUPPLIER_INPUTS)))


@pytest.mark.parametrize("autocrlf", ["true", "false", "input"])
def test_reviewed_inputs_survive_real_git_checkout_with_line_ending_conversion(tmp_path, autocrlf):
    source, destination = tmp_path / "source", tmp_path / "checkout"
    source.mkdir()
    destination.mkdir()

    def git(*arguments):
        return subprocess.run(["git", "-C", str(source), *arguments], check=True, capture_output=True)

    git("init", "--quiet")
    git("config", "core.autocrlf", autocrlf)
    git("config", "core.safecrlf", "false")
    git("config", "core.eol", "crlf")
    (source / ".gitattributes").write_bytes((ROOT / ".gitattributes").read_bytes())
    originals = {}
    for name in INPUTS:
        raw = (ROOT / name).read_bytes()
        assert b"\r" not in raw
        originals[name] = raw
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    # Negative control proves Git is actually converting unprotected text.
    (source / "unprotected.txt").write_bytes(b"one\ntwo\n")
    binary = b"\x00binary\r\n\xff\n"
    (source / "unprotected.bin").write_bytes(binary)
    git("add", "--", ".gitattributes", *INPUTS, "unprotected.txt", "unprotected.bin")
    git("checkout-index", "--all", "--prefix=" + destination.as_posix() + "/")
    for name, raw in originals.items():
        assert (destination / name).read_bytes() == raw
    assert hashlib.sha256((destination / INPUTS[0]).read_bytes()).hexdigest() == CONFIG_SHA256
    assert build(destination) == build(ROOT)
    assert build_suppliers(destination) == build_suppliers(ROOT)
    assert (destination / "unprotected.bin").read_bytes() == binary
    if autocrlf == "true":
        assert (destination / "unprotected.txt").read_bytes() == b"one\r\ntwo\r\n"


def test_crlf_variant_remains_a_different_unapproved_config():
    raw = (ROOT / INPUTS[0]).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == CONFIG_SHA256
    assert hashlib.sha256(raw.replace(b"\n", b"\r\n")).hexdigest() != CONFIG_SHA256
