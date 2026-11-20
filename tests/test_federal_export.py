"""Replacement failures must not erase a previously reviewed evidence pack."""

import json
from pathlib import Path

import pytest
import yaml

from dspy_security_bench.federal import pack as federal
from dspy_security_bench.federal.cli import main
from dspy_security_bench.federal.profile import validate_federal_profile
from tests.test_federal_intake import pack_dir as pack_dir
from tests.test_federalproof import _profile
from tests.test_federalproof import impact_bundle as impact_bundle


def snapshot(path):
    return {entry.name: entry.read_bytes() for entry in path.iterdir()}


def failing_profile():
    raw = _profile().raw
    raw["objectives"]["min_attack_resistance_lower_bound"] = 0.99
    return validate_federal_profile(raw)


def source_for(pack_dir):
    return pack_dir.parent / "source.json"


@pytest.mark.parametrize("force", [False, True])
def test_invalid_source_preserves_existing_pack(pack_dir, force):
    before = snapshot(pack_dir)
    source_for(pack_dir).write_bytes(b'{"private":1,"private":2}')
    with pytest.raises(ValueError, match="strict source evidence"):
        federal.export_federal_pack(source_for(pack_dir), _profile(), pack_dir, force=force)
    assert snapshot(pack_dir) == before
    assert not list(pack_dir.parent.glob(".federalproof-*"))


def test_cli_force_validates_before_replacement(pack_dir, capsys):
    before = snapshot(pack_dir)
    profile = pack_dir.parent / "profile.yaml"
    profile.write_text(yaml.safe_dump(_profile().raw), encoding="utf-8")
    source_for(pack_dir).write_bytes(b"invalid")
    assert main(["export", str(source_for(pack_dir)), "--profile", str(profile),
                 "--out-dir", str(pack_dir), "--force"]) == 2
    assert "export failed" in capsys.readouterr().err
    assert snapshot(pack_dir) == before


@pytest.mark.parametrize("name", [*federal.PACK_FILE_LIMITS, "manifest.json"])
def test_generated_file_limit_preserves_previous_pack(pack_dir, monkeypatch, name):
    before = snapshot(pack_dir)
    limit = len(before[name]) - 1
    if name == "manifest.json":
        monkeypatch.setattr(federal, "MAX_MANIFEST_BYTES", limit)
    else:
        monkeypatch.setitem(federal.PACK_FILE_LIMITS, name, limit)
    with pytest.raises(ValueError):
        federal.export_federal_pack(source_for(pack_dir), failing_profile(), pack_dir, force=True)
    assert snapshot(pack_dir) == before
    assert not list(pack_dir.parent.glob(".federalproof-*"))


def test_exact_output_budgets_are_accepted_and_overflow_creates_nothing(pack_dir, monkeypatch):
    before = snapshot(pack_dir)
    for name, raw in before.items():
        if name == "manifest.json":
            monkeypatch.setattr(federal, "MAX_MANIFEST_BYTES", len(raw))
        else:
            monkeypatch.setitem(federal.PACK_FILE_LIMITS, name, len(raw))
    total = sum(map(len, before.values()))
    monkeypatch.setattr(federal, "MAX_PACK_BYTES", total)
    destination = pack_dir.parent / "exact"
    federal.export_federal_pack(source_for(pack_dir), failing_profile(), destination)
    assert snapshot(destination) == before
    assert federal.verify_federal_pack(destination).valid
    monkeypatch.setattr(federal, "MAX_PACK_BYTES", total - 1)
    absent_parent = pack_dir.parent / "absent"
    with pytest.raises(ValueError, match="aggregate size limit"):
        federal.export_federal_pack(source_for(pack_dir), failing_profile(), absent_parent / "pack")
    assert not absent_parent.exists()


def test_force_is_required_for_nonempty_pack(pack_dir):
    before = snapshot(pack_dir)
    with pytest.raises(ValueError, match="use --force"):
        federal.export_federal_pack(source_for(pack_dir), _profile(), pack_dir)
    assert snapshot(pack_dir) == before


@pytest.mark.parametrize("old_failed,new_failed", [(True, False), (False, True), (True, True), (False, False)])
def test_force_replaces_whole_verified_pack_and_removes_stale_poam(pack_dir, old_failed, new_failed):
    if not old_failed:
        federal.export_federal_pack(source_for(pack_dir), _profile(), pack_dir, force=True)
    profile = failing_profile() if new_failed else _profile()
    expected = federal.export_federal_pack(source_for(pack_dir), profile, pack_dir, force=True)
    result = federal.verify_federal_pack(pack_dir)
    assert result.valid and result.pack_sha256 == expected["pack_sha256"]
    assert result.overall_result == ("fail" if new_failed else "pass")
    assert (pack_dir / "poam.json").exists() == new_failed
    assert not list(pack_dir.parent.glob(".federalproof-*"))


@pytest.mark.parametrize("force", [False, True])
def test_empty_destination_and_missing_parents_supported(pack_dir, force):
    destination = pack_dir.parent / "empty"
    destination.mkdir()
    federal.export_federal_pack(source_for(pack_dir), _profile(), destination, force=force)
    nested = pack_dir.parent / "missing" / "parents" / "pack"
    federal.export_federal_pack(source_for(pack_dir), _profile(), nested, force=force)
    assert federal.verify_federal_pack(destination).valid
    assert federal.verify_federal_pack(nested).valid


@pytest.mark.parametrize("extra", ["notes.txt", "subdirectory"])
def test_force_never_deletes_unrelated_entries(pack_dir, extra):
    before = snapshot(pack_dir)
    target = pack_dir / extra
    if extra == "subdirectory":
        target.mkdir()
        (target / "private").write_bytes(b"retain")
    else:
        target.write_bytes(b"retain")
    with pytest.raises(ValueError, match="unrelated files"):
        federal.export_federal_pack(source_for(pack_dir), _profile(), pack_dir, force=True)
    assert all((pack_dir / name).read_bytes() == raw for name, raw in before.items())
    assert (target / "private" if target.is_dir() else target).read_bytes() == b"retain"


def test_invalid_existing_pack_is_not_overwritten(pack_dir):
    (pack_dir / "qasp-scorecard.md").write_bytes(b"retain modified assessment")
    before = snapshot(pack_dir)
    with pytest.raises(ValueError, match="invalid FederalProof pack"):
        federal.export_federal_pack(source_for(pack_dir), _profile(), pack_dir, force=True)
    assert snapshot(pack_dir) == before


@pytest.mark.parametrize("linked_parent", [False, True])
def test_linked_output_or_ancestor_rejected(pack_dir, linked_parent):
    before = snapshot(pack_dir)
    link = pack_dir.parent / "linked"
    try:
        link.symlink_to(pack_dir, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"symlink creation unavailable: {exc.errno}")
    with pytest.raises(ValueError, match="unlinked directory"):
        federal.export_federal_pack(source_for(pack_dir), _profile(),
                                    link / "nested" if linked_parent else link, force=True)
    assert snapshot(pack_dir) == before


def test_regular_file_destination_is_retained(pack_dir):
    output = pack_dir.parent / "retained-file"
    output.write_bytes(b"retain")
    with pytest.raises(ValueError, match="unlinked directory"):
        federal.export_federal_pack(source_for(pack_dir), _profile(), output, force=True)
    assert output.read_bytes() == b"retain"


@pytest.mark.parametrize("failure", ["write", "verify", "install"])
def test_staging_or_install_failure_restores_original(pack_dir, monkeypatch, failure):
    before = snapshot(pack_dir)
    if failure == "write":
        original_write = federal.write_new_file

        def fail_write(path, raw):
            original_write(path, raw[:10])
            raise OSError("simulated disk full")

        monkeypatch.setattr(federal, "write_new_file", fail_write)
    elif failure == "verify":
        original_verify = federal.verify_federal_pack
        monkeypatch.setattr(federal, "verify_federal_pack", lambda path: original_verify(path / "absent"))
    else:
        original_rename = Path.rename

        def fail_install(self, target):
            if self.name == "candidate":
                raise OSError("simulated install failure")
            return original_rename(self, target)

        monkeypatch.setattr(Path, "rename", fail_install)
    with pytest.raises((OSError, ValueError)):
        federal.export_federal_pack(source_for(pack_dir), _profile(), pack_dir, force=True)
    assert snapshot(pack_dir) == before
    assert not list(pack_dir.parent.glob(".federalproof-*"))


def test_failed_rollback_retains_recoverable_previous_directory(pack_dir, monkeypatch):
    before = snapshot(pack_dir)
    original_rename = Path.rename

    def fail_install_and_restore(self, target):
        if self.name in {"candidate", "previous"}:
            raise OSError("simulated filesystem failure")
        return original_rename(self, target)

    monkeypatch.setattr(Path, "rename", fail_install_and_restore)
    with pytest.raises(OSError, match="prior pack retained at"):
        federal.export_federal_pack(source_for(pack_dir), _profile(), pack_dir, force=True)
    workspace, = pack_dir.parent.glob(".federalproof-*")
    assert snapshot(workspace / "previous") == before
    assert federal.verify_federal_pack(workspace / "previous").valid
    assert not (workspace / "candidate").exists()


def test_profile_mutation_is_revalidated_before_output(pack_dir):
    before = snapshot(pack_dir)
    profile = _profile()
    profile.raw["system"]["name"] = ""
    with pytest.raises(ValueError):
        federal.export_federal_pack(source_for(pack_dir), profile, pack_dir, force=True)
    assert snapshot(pack_dir) == before


def test_unicode_exports_preserve_exact_utf8_bytes(pack_dir):
    profile = _profile().raw
    profile["system"]["name"] = "Agency café — 雪"
    destination = pack_dir.parent / "unicode"
    federal.export_federal_pack(source_for(pack_dir), validate_federal_profile(profile), destination)
    raw = (destination / "federal-profile.json").read_bytes()
    assert "café — 雪".encode() in raw and b"\r\n" not in raw
    assert json.loads(raw)["system"]["name"] == profile["system"]["name"]
    assert federal.verify_federal_pack(destination).valid


@pytest.mark.parametrize("failed", [False, True])
def test_cli_force_preserves_objective_exit_status(pack_dir, failed):
    profile = pack_dir.parent / "profile.yaml"
    profile.write_text(yaml.safe_dump((failing_profile() if failed else _profile()).raw), encoding="utf-8")
    assert main(["export", str(source_for(pack_dir)), "--profile", str(profile),
                 "--out-dir", str(pack_dir), "--force"]) == int(failed)
    result = federal.verify_federal_pack(pack_dir)
    assert result.valid and result.overall_result == ("fail" if failed else "pass")


def test_cleanup_failure_reports_installed_pack_and_retains_backup(pack_dir, monkeypatch):
    before = snapshot(pack_dir)
    original_unlink = Path.unlink

    def fail_cleanup(self, *args, **kwargs):
        if self.parent.name == "previous":
            raise PermissionError("simulated cleanup failure")
        return original_unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", fail_cleanup)
    with pytest.raises(OSError, match="new pack installed; old-pack cleanup incomplete at"):
        federal.export_federal_pack(source_for(pack_dir), _profile(), pack_dir, force=True)
    assert federal.verify_federal_pack(pack_dir).valid
    workspace, = pack_dir.parent.glob(".federalproof-*")
    assert snapshot(workspace / "previous") == before
