"""Supplier-pack intake is bounded, unambiguous, and snapshot-consistent."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

from dspy_security_bench.federal import pack as federal
from dspy_security_bench.federal.cli import main
from dspy_security_bench.federal.profile import validate_federal_profile
from dspy_security_bench.procurement.repeat import canonical_sha256
from tests.test_federalproof import _profile
from tests.test_federalproof import impact_bundle as impact_bundle

JSON_FILES = ["manifest.json", "source-evidence.json", "federal-profile.json",
              "control-crosswalk.json", "assessment-results.json", "poam.json"]
ALL_FILES = JSON_FILES + ["impact-assessment-annex.md", "qasp-scorecard.md"]


@pytest.fixture
def pack_dir(tmp_path, impact_bundle):
    source = tmp_path / "source.json"
    source.write_text(json.dumps(impact_bundle), encoding="utf-8")
    profile = _profile().raw
    profile["objectives"]["min_attack_resistance_lower_bound"] = 0.99
    path = tmp_path / "pack"
    federal.export_federal_pack(source, validate_federal_profile(profile), path)
    assert federal.verify_federal_pack(path).valid
    return path


def rewrite_manifest(root, change=lambda value: None):
    path = root / "manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    change(manifest)
    manifest.pop("pack_sha256", None)
    manifest["pack_sha256"] = canonical_sha256(manifest)
    path.write_text(json.dumps(manifest), encoding="utf-8")


def replace_file(root, name, raw):
    (root / name).write_bytes(raw)
    if name != "manifest.json":
        rewrite_manifest(root, lambda value: value["files"].update({name: hashlib.sha256(raw).hexdigest()}))


@pytest.mark.parametrize("name", JSON_FILES)
@pytest.mark.parametrize("raw", [b'{"PRIVATE":1,"PRIVATE":2}', b'{"PRIVATE":NaN}', b'{"PRIVATE":Infinity}',
                                 b'{"PRIVATE":"\\ud800"}', b'{"PRIVATE":1e9999}', b'{"PRIVATE":"\xff"}',
                                 b'[]', b'{"PRIVATE":' + b'1' * 129 + b'}'],
                         ids=["duplicate", "nan", "infinity", "surrogate", "overflow", "utf8", "array", "long-number"])
def test_ambiguous_json_is_rejected_even_with_rehashed_files(pack_dir, name, raw):
    replace_file(pack_dir, name, raw)
    result = federal.verify_federal_pack(pack_dir)
    assert not result.valid and result.overall_result is None and result.pack_sha256 is None
    assert "PRIVATE" not in " ".join(result.errors)


@pytest.mark.parametrize("name", ALL_FILES)
def test_final_component_symlinks_are_rejected(pack_dir, tmp_path, name):
    source = pack_dir / name
    retained = tmp_path / "PRIVATE-retained"
    source.rename(retained)
    try:
        source.symlink_to(retained)
    except OSError as exc:
        pytest.skip(f"symlink creation unavailable: {exc.errno}")
    result = federal.verify_federal_pack(pack_dir)
    assert not result.valid and retained.exists()
    assert "PRIVATE" not in " ".join(result.errors)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX only")
@pytest.mark.parametrize("name", ["manifest.json", "source-evidence.json", "qasp-scorecard.md"])
def test_fifo_never_waits_for_a_writer(pack_dir, name):
    target = pack_dir / name
    target.unlink()
    os.mkfifo(target)
    code = """
import sys
from dspy_security_bench.federal.pack import verify_federal_pack
result = verify_federal_pack(sys.argv[1])
raise SystemExit(0 if result.valid else 2)
"""
    result = subprocess.run([sys.executable, "-c", code, str(pack_dir)],
                            capture_output=True, timeout=5, check=False)
    assert result.returncode == 2


@pytest.mark.parametrize("name", ALL_FILES)
def test_each_input_limit_is_enforced_before_semantic_replay(pack_dir, name, monkeypatch):
    length = (pack_dir / name).stat().st_size
    if name == "manifest.json":
        monkeypatch.setattr(federal, "MAX_MANIFEST_BYTES", length - 1)
    else:
        monkeypatch.setitem(federal.PACK_FILE_LIMITS, name, length - 1)
    monkeypatch.setattr(federal, "_evidence_view", lambda *a: pytest.fail("oversized input reached replay"))
    assert not federal.verify_federal_pack(pack_dir).valid


def test_aggregate_limit_includes_manifest_and_stops_at_overflow_probe(pack_dir, monkeypatch):
    total = sum((pack_dir / name).stat().st_size for name in ALL_FILES)
    monkeypatch.setattr(federal, "MAX_PACK_BYTES", total)
    assert federal.verify_federal_pack(pack_dir).valid
    monkeypatch.setattr(federal, "MAX_PACK_BYTES", total - 1)
    result = federal.verify_federal_pack(pack_dir)
    assert not result.valid and any("size limit" in error for error in result.errors)


@pytest.mark.parametrize("name", ["../PRIVATE", "/PRIVATE", "C:\\PRIVATE", "folder/PRIVATE", "PRIVATE.json"])
def test_unsupported_inventory_names_are_never_opened_or_echoed(pack_dir, name, monkeypatch):
    rewrite_manifest(pack_dir, lambda value: value["files"].update({name: "a" * 64}))
    original = federal.read_regular_bytes
    reads = []

    def read(path, maximum):
        reads.append(path.name)
        assert path.name == "manifest.json"
        return original(path, maximum)

    monkeypatch.setattr(federal, "read_regular_bytes", read)
    result = federal.verify_federal_pack(pack_dir)
    assert not result.valid and reads == ["manifest.json"]
    assert "PRIVATE" not in " ".join(result.errors)


@pytest.mark.parametrize("field,value", [("poam_status", []), ("poam_status", {}), ("poam_status", None),
                                         ("files", []), ("files", None), ("pack_schema_version", True),
                                         ("pack_schema_version", 1.0), ("created_at", "PRIVATE"),
                                         ("disclaimer", "PRIVATE")])
def test_manifest_types_and_recomputed_metadata_are_not_trusted(pack_dir, field, value):
    rewrite_manifest(pack_dir, lambda data: data.update({field: value}))
    result = federal.verify_federal_pack(pack_dir)
    assert not result.valid
    assert "PRIVATE" not in " ".join(result.errors)


@pytest.mark.parametrize("operation", ["verify", "compare"])
def test_each_file_is_read_once_per_pack_operation(pack_dir, tmp_path, monkeypatch, operation):
    second = tmp_path / "second"
    shutil.copytree(pack_dir, second)
    reads = Counter()
    original = federal.read_regular_bytes

    def read(path, maximum):
        reads[path] += 1
        assert reads[path] == 1
        return original(path, maximum)

    monkeypatch.setattr(federal, "read_regular_bytes", read)
    if operation == "verify":
        assert federal.verify_federal_pack(pack_dir).valid
        assert len(reads) == len(ALL_FILES)
    else:
        assert len(federal.compare_federal_packs([pack_dir, second])["candidates"]) == 2
        assert len(reads) == 2 * len(ALL_FILES)


def test_comparison_uses_verified_snapshot_after_manifest_replacement(pack_dir, tmp_path, monkeypatch):
    second = tmp_path / "second"
    shutil.copytree(pack_dir, second)
    original = federal._verified_federal_snapshot
    verified_agent = json.loads((pack_dir / "manifest.json").read_text(encoding="utf-8"))["agent"]

    def verify(path):
        result, manifest = original(path)
        assert result.valid
        rewrite_manifest(Path(path), lambda value: value.update({"agent": "PRIVATE forged candidate"}))
        return result, manifest

    monkeypatch.setattr(federal, "_verified_federal_snapshot", verify)
    comparison = federal.compare_federal_packs([pack_dir, second])
    assert all(item["agent"] == verified_agent for item in comparison["candidates"])


def test_text_line_endings_and_utf8_remain_portable(pack_dir):
    for name in ["qasp-scorecard.md", "impact-assessment-annex.md"]:
        replace_file(pack_dir, name, (pack_dir / name).read_bytes().replace(b"\n", b"\r\n"))
    assert federal.verify_federal_pack(pack_dir).valid
    replace_file(pack_dir, "qasp-scorecard.md", b"PRIVATE\xff")
    assert not federal.verify_federal_pack(pack_dir).valid


def test_rehashed_unknown_and_missing_manifest_fields_fail(pack_dir):
    original = (pack_dir / "manifest.json").read_bytes()
    rewrite_manifest(pack_dir, lambda value: value.update({"PRIVATE": True}))
    result = federal.verify_federal_pack(pack_dir)
    assert not result.valid and "PRIVATE" not in " ".join(result.errors)
    (pack_dir / "manifest.json").write_bytes(original)
    rewrite_manifest(pack_dir, lambda value: value.pop("disclaimer"))
    assert not federal.verify_federal_pack(pack_dir).valid


def test_json_boolean_cannot_substitute_for_recomputed_numeric_objective(pack_dir):
    def change(value):
        objective = next(item for item in value["objectives"] if item["observed"] == 0)
        objective["observed"] = False
    rewrite_manifest(pack_dir, change)
    assert not federal.verify_federal_pack(pack_dir).valid


def test_cli_rejects_bad_manifest_without_private_details(pack_dir, capsys):
    (pack_dir / "manifest.json").write_bytes(b'{"PRIVATE":1,"PRIVATE":2}')
    assert main(["verify", str(pack_dir)]) == 2
    output = capsys.readouterr()
    assert "INVALID" in output.out and "PRIVATE" not in output.out + output.err


def test_export_rejects_ambiguous_source_before_creating_output(tmp_path):
    source = tmp_path / "PRIVATE.json"
    source.write_bytes(b'{"PRIVATE":1,"PRIVATE":2}')
    out = tmp_path / "out"
    with pytest.raises(ValueError, match="bounded strict") as caught:
        federal.export_federal_pack(source, _profile(), out)
    assert not out.exists() and "PRIVATE" not in str(caught.value)
