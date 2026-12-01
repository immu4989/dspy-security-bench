"""Disposable signing-key fixtures: no overwrite, restrictive creation, bounded reads."""

import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from dspy_security_bench.mission import commons
from dspy_security_bench.mission.cli import main


def link(path, target, *, directory=False):
    try:
        path.symlink_to(target, target_is_directory=directory)
    except OSError:
        pytest.skip("symlink creation unavailable")


@pytest.mark.parametrize("kind", ["same", "nested", "reverse-nested", "parent-traversal"])
def test_conflicting_targets_fail_before_key_generation_or_directories(tmp_path, monkeypatch, kind):
    private, public = tmp_path / "new" / "private.pem", tmp_path / "new" / "public.pem"
    if kind == "same":
        public = private
    elif kind == "nested":
        public = private / "public.pem"
    elif kind == "reverse-nested":
        private = public / "private.pem"
    else:
        public = tmp_path / "new" / ".." / "public.pem"
    monkeypatch.setattr(commons, "_crypto", lambda: pytest.fail("invalid paths reached key generation"))
    with pytest.raises(ValueError, match="distinct new paths"):
        commons.generate_ed25519_keypair(private, public)
    assert not (tmp_path / "new").exists()


@pytest.mark.parametrize("slot", ["private", "public"])
@pytest.mark.parametrize("kind", ["file", "directory", "link", "dangling"])
def test_existing_outputs_are_never_overwritten(tmp_path, monkeypatch, kind, slot):
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    target = private if slot == "private" else public
    linked = tmp_path / "linked"
    if kind == "file":
        target.write_bytes(b"KEEP")
    elif kind == "directory":
        target.mkdir()
    else:
        if kind == "link":
            linked.write_bytes(b"KEEP")
        link(target, linked)
    monkeypatch.setattr(commons, "_crypto", lambda: pytest.fail("existing output reached crypto"))
    with pytest.raises(FileExistsError):
        commons.generate_ed25519_keypair(private, public)
    assert not (public if slot == "private" else private).exists()
    if kind == "file":
        assert target.read_bytes() == b"KEEP"
    elif kind == "link":
        assert linked.read_bytes() == b"KEEP"
    elif kind == "dangling":
        assert target.is_symlink() and not linked.exists()


@pytest.mark.parametrize("kind", ["linked-parent", "file-parent"])
def test_invalid_parent_is_rejected_before_any_output(tmp_path, monkeypatch, kind):
    parent = tmp_path / "PRIVATE"
    actual = tmp_path / "actual"
    actual.mkdir()
    if kind == "linked-parent":
        link(parent, actual, directory=True)
    else:
        parent.write_bytes(b"KEEP")
    monkeypatch.setattr(commons, "_crypto", lambda: pytest.fail("invalid parent reached crypto"))
    with pytest.raises(ValueError) as error:
        commons.generate_ed25519_keypair(tmp_path / "private.pem", parent / "public.pem")
    assert "PRIVATE" not in str(error.value)
    assert not (tmp_path / "private.pem").exists()
    assert list(actual.iterdir()) == []


def test_nested_new_directories_and_key_pair_round_trip(tmp_path):
    private, public = tmp_path / "keys" / "secret" / "private.pem", tmp_path / "keys" / "public.pem"
    assert commons.generate_ed25519_keypair(private, public) == (private, public)
    envelope = commons.sign_mission_pack("source-twin", private, signer="synthetic")
    assert commons.verify_signed_mission_pack(envelope) == ()
    if os.name == "posix":
        for directory in (tmp_path / "keys", private.parent):
            assert stat.S_IMODE(directory.stat().st_mode) & 0o077 == 0
        for path in (private, public):
            assert stat.S_IMODE(path.stat().st_mode) & 0o077 == 0


@pytest.mark.skipif(os.name != "posix", reason="POSIX creation modes, not Windows ACLs")
def test_permissions_are_restrictive_at_open_even_with_permissive_umask(tmp_path, monkeypatch):
    real_open = os.open
    captured = []

    def capture(path, flags, mode=0o777, **kwargs):
        descriptor = real_open(path, flags, mode, **kwargs)
        if flags & os.O_CREAT:
            captured.append((flags, mode, stat.S_IMODE(os.fstat(descriptor).st_mode)))
        return descriptor

    monkeypatch.setattr(os, "open", capture)
    mask = os.umask(0)
    try:
        commons.generate_ed25519_keypair(tmp_path / "private", tmp_path / "public")
    finally:
        os.umask(mask)
    assert len(captured) == 2
    assert all(flags & os.O_EXCL and mode == actual == 0o600 for flags, mode, actual in captured)


@pytest.mark.parametrize("slot", [0, 1])
def test_late_collision_never_overwrites_and_partial_state_is_explicit(tmp_path, monkeypatch, slot):
    private, public = tmp_path / "private", tmp_path / "public"
    original = commons.write_new_file
    calls = []

    def collide(path, raw):
        if len(calls) == slot:
            path.write_bytes(b"KEEP late arrival")
        calls.append(path)
        original(path, raw)

    monkeypatch.setattr(commons, "write_new_file", collide)
    with pytest.raises(ValueError, match="partial files/directories may remain"):
        commons.generate_ed25519_keypair(private, public)
    assert (private, public)[slot].read_bytes() == b"KEEP late arrival"
    if slot == 0:
        assert not public.exists()
    else:
        assert private.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")


def test_second_write_failure_retains_new_private_key_and_never_reports_success(tmp_path, monkeypatch, capsys):
    private, public = tmp_path / "private", tmp_path / "public"
    original = commons.write_new_file

    def fail_second(path, raw):
        if path == public:
            raise OSError("PRIVATE filesystem detail")
        original(path, raw)

    monkeypatch.setattr(commons, "write_new_file", fail_second)
    assert main(["keygen", "--private-key", str(private), "--public-key", str(public)]) == 2
    output = capsys.readouterr()
    assert output.out == "" and "PRIVATE" not in output.err and "partial" in output.err
    assert private.exists() and not public.exists()


@pytest.mark.parametrize("kind", ["missing", "directory", "link", "oversize", "malformed", "public"])
def test_key_intake_is_bounded_ordinary_and_diagnostic_safe(tmp_path, kind):
    key = tmp_path / "PRIVATE.pem"
    if kind == "directory":
        key.mkdir()
    elif kind == "link":
        target = tmp_path / "target"
        target.write_bytes(b"PRIVATE malformed")
        link(key, target)
    elif kind == "oversize":
        key.write_bytes(b"x" * (commons.MAX_PRIVATE_KEY_BYTES + 1))
    elif kind == "malformed":
        key.write_bytes(b"PRIVATE malformed")
    elif kind == "public":
        commons.generate_ed25519_keypair(tmp_path / "private", key)
    with pytest.raises(ValueError, match="bounded ordinary-file") as error:
        commons.sign_mission_pack("source-twin", key, signer="synthetic")
    assert "PRIVATE" not in str(error.value)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX only")
def test_fifo_key_does_not_wait_for_a_writer(tmp_path):
    key = tmp_path / "PRIVATE"
    os.mkfifo(key)
    result = subprocess.run([sys.executable, "-c",
                             "from dspy_security_bench.mission.cli import main;import sys;sys.exit(main(sys.argv[1:]))",
                             "sign", "source-twin", "--private-key", str(key), "--signer", "test",
                             "--out", str(tmp_path / "envelope.json")], capture_output=True, text=True, timeout=5)
    assert result.returncode == 2 and "PRIVATE" not in result.stderr
    assert not (tmp_path / "envelope.json").exists()


def test_private_file_is_captured_once_before_path_replacement(tmp_path, monkeypatch):
    key = tmp_path / "private"
    commons.generate_ed25519_keypair(key, tmp_path / "public")
    original = commons.read_regular_bytes
    calls = []

    def capture(path, maximum):
        calls.append((path, maximum))
        raw = original(path, maximum)
        path.write_bytes(b"PRIVATE replacement")
        return raw

    monkeypatch.setattr(commons, "read_regular_bytes", capture)
    envelope = commons.sign_mission_pack("source-twin", key, signer="synthetic")
    assert commons.verify_signed_mission_pack(envelope) == ()
    assert calls == [(key, commons.MAX_PRIVATE_KEY_BYTES)]


def test_overflow_is_rejected_before_crypto_parser(tmp_path, monkeypatch):
    key = tmp_path / "key"
    key.write_bytes(b"x" * 101)
    monkeypatch.setattr(commons, "MAX_PRIVATE_KEY_BYTES", 100)
    private, public, serialization, invalid = commons._crypto()
    monkeypatch.setattr(serialization, "load_pem_private_key", lambda *a, **k: pytest.fail("overflow reached parser"))
    with pytest.raises(ValueError, match="bounded ordinary-file"):
        commons.sign_mission_pack("source-twin", key, signer="synthetic")


def test_relative_and_absolute_same_output_is_rejected(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError, match="distinct new paths"):
        commons.generate_ed25519_keypair(Path("same.pem"), tmp_path / "same.pem")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("name", ["CON", "con.pem", "NUL", "COM1.pem", "LPT9", "COM¹", "CONOUT$",
                                 "private:stream", "private.", "private ", "private\n", "private?", "private*"])
def test_nonportable_device_or_stream_names_fail_before_key_generation(tmp_path, monkeypatch, name):
    monkeypatch.setattr(commons, "_crypto", lambda: pytest.fail("unsafe name reached key generation"))
    with pytest.raises(ValueError, match="distinct new paths"):
        commons.generate_ed25519_keypair(tmp_path / name, tmp_path / "public.pem")
    assert list(tmp_path.iterdir()) == []


def test_existing_parent_permissions_are_not_changed(tmp_path):
    before = stat.S_IMODE(tmp_path.stat().st_mode)
    commons.generate_ed25519_keypair(tmp_path / "private", tmp_path / "public")
    assert stat.S_IMODE(tmp_path.stat().st_mode) == before


def test_encrypted_private_key_is_rejected_without_disclosing_parser_details(tmp_path):
    private_type, _, serialization, _ = commons._crypto()
    raw = private_type.generate().private_bytes(serialization.Encoding.PEM,
                                               serialization.PrivateFormat.PKCS8,
                                               serialization.BestAvailableEncryption(b"synthetic-only"))
    key = tmp_path / "PRIVATE.pem"
    key.write_bytes(raw)
    with pytest.raises(ValueError, match="bounded ordinary-file") as error:
        commons.sign_mission_pack("source-twin", key, signer="synthetic")
    assert "PRIVATE" not in str(error.value)


def test_unavailable_key_backend_cannot_create_directories_or_leak_details(tmp_path, monkeypatch, capsys):
    from cryptography.exceptions import UnsupportedAlgorithm
    _, public, serialization, invalid = commons._crypto()

    class Unsupported:
        @staticmethod
        def generate():
            raise UnsupportedAlgorithm("PRIVATE backend detail")

    monkeypatch.setattr(commons, "_crypto", lambda: (Unsupported, public, serialization, invalid))
    assert main(["keygen", "--private-key", str(tmp_path / "new" / "private"),
                 "--public-key", str(tmp_path / "new" / "public")]) == 2
    output = capsys.readouterr()
    assert "PRIVATE" not in output.err and not output.out
    assert list(tmp_path.iterdir()) == []


def test_partial_new_file_is_retained_and_retry_does_not_overwrite(tmp_path, monkeypatch):
    private, public = tmp_path / "private", tmp_path / "public"
    original = commons.write_new_file

    def partial(path, raw):
        original(path, raw[:20])
        raise OSError("PRIVATE interrupted write")

    monkeypatch.setattr(commons, "write_new_file", partial)
    with pytest.raises(ValueError, match="partial files/directories may remain"):
        commons.generate_ed25519_keypair(private, public)
    retained = private.read_bytes()
    assert len(retained) == 20 and not public.exists()
    with pytest.raises(FileExistsError):
        commons.generate_ed25519_keypair(private, public)
    assert private.read_bytes() == retained


@pytest.mark.parametrize("workflow", ["quorum", "ledger"])
def test_owned_demo_temp_aliases_are_resolved_without_relaxing_user_paths(tmp_path, monkeypatch, workflow):
    from dspy_security_bench.ledger import cli as ledger_cli
    from dspy_security_bench.quorum import cli as quorum_cli
    actual, alias = tmp_path / "actual-temp", tmp_path / "temp-alias"
    actual.mkdir()
    link(alias, actual, directory=True)
    original_temp = tempfile.TemporaryDirectory
    calls = []

    def aliased_temp(*args, **kwargs):
        kwargs["dir"] = str(alias)
        return original_temp(*args, **kwargs)

    def capture(private, public):
        assert private.parent == private.parent.resolve(strict=True)
        calls.append(private)
        return commons.generate_ed25519_keypair(private, public)

    monkeypatch.setattr(tempfile, "TemporaryDirectory", aliased_temp)
    monkeypatch.setattr(quorum_cli, "generate_ed25519_keypair", capture)
    monkeypatch.setattr(ledger_cli, "generate_ed25519_keypair", capture)
    command = quorum_cli.main if workflow == "quorum" else ledger_cli.main
    assert command(["demo", "--out-dir", str(tmp_path / "output")]) == 0
    assert calls and list(actual.iterdir()) == []
    # Only internally owned demo paths are normalized: caller aliases still fail.
    with pytest.raises(ValueError, match="ordinary local directories"):
        commons.generate_ed25519_keypair(alias / "private", alias / "public")
