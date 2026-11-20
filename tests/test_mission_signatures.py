"""Fail-closed Ed25519 verification, including hash-consistent empty forgeries."""

import base64
import copy
import hashlib
import json
import os
import subprocess
import sys
from importlib.resources import files

import pytest

from dspy_security_bench.mission import commons
from dspy_security_bench.mission.cli import main
from dspy_security_bench.mission.loader import canonical_sha256


@pytest.fixture
def signed(tmp_path):
    # Disposable fixture keys; never used as an organizational trust anchor.
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    commons.generate_ed25519_keypair(private, public)
    return commons.sign_mission_pack("source-twin", private, signer="synthetic-test")


def rehash(envelope):
    unsigned = {key: value for key, value in envelope.items() if key != "envelope_sha256"}
    envelope["envelope_sha256"] = canonical_sha256(unsigned)
    return envelope


@pytest.mark.parametrize("empty", ["key", "signature", "both"])
def test_empty_crypto_material_cannot_pass_with_consistent_hashes(signed, empty):
    if empty in {"key", "both"}:
        signed["public_key_spki_base64"] = ""
        signed["public_key_sha256"] = hashlib.sha256(b"").hexdigest()
    if empty in {"signature", "both"}:
        signed["signature_base64"] = ""
    assert commons.verify_signed_mission_pack(rehash(signed))


def test_valid_signature_is_verified_and_input_is_not_modified(signed):
    before = copy.deepcopy(signed)
    assert commons.verify_signed_mission_pack(signed) == ()
    assert signed == before


@pytest.mark.parametrize("length", [1, 32, 63, 65, 1024])
def test_signature_requires_exact_64_byte_length(signed, length):
    signed["signature_base64"] = base64.b64encode(b"x" * length).decode()
    assert commons.verify_signed_mission_pack(rehash(signed))


@pytest.mark.parametrize("field", ["public_key_spki_base64", "signature_base64"])
@pytest.mark.parametrize("value", [None, 1, [], {}, "PRIVATE bad encoding", "\ud800", "A" * 1500])
def test_invalid_encoding_types_and_lengths_fail_without_source_text(signed, field, value):
    signed[field] = value
    errors = commons.verify_signed_mission_pack(signed)
    assert errors and "PRIVATE" not in " ".join(errors)


@pytest.mark.parametrize("field", ["public_key_spki_base64", "signature_base64"])
def test_noncanonical_padding_bits_are_rejected_even_when_decoded_bytes_match(signed, field):
    text = signed[field]
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    index = len(text.rstrip("=")) - 1
    changed = text[:index] + alphabet[alphabet.index(text[index]) + 1] + text[index + 1:]
    assert base64.b64decode(changed) == base64.b64decode(text)
    signed[field] = changed
    assert commons.verify_signed_mission_pack(rehash(signed))


def test_rehashed_payload_forgery_still_requires_a_valid_signature(signed):
    signed["payload"]["description"] = "PRIVATE substituted mission"
    signed["payload_sha256"] = canonical_sha256(signed["payload"])
    assert "MissionPack Ed25519 signature is invalid" in commons.verify_signed_mission_pack(rehash(signed))


def test_a_different_valid_public_key_cannot_verify_the_signature(signed):
    _, _, serialization, _ = commons._crypto()
    private_type, _, _, _ = commons._crypto()
    public = private_type.generate().public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    signed["public_key_spki_base64"] = base64.b64encode(public).decode()
    signed["public_key_sha256"] = hashlib.sha256(public).hexdigest()
    assert "MissionPack Ed25519 signature is invalid" in commons.verify_signed_mission_pack(rehash(signed))


def test_valid_length_random_signature_does_not_verify(signed):
    signed["signature_base64"] = base64.b64encode(bytes(64)).decode()
    assert "MissionPack Ed25519 signature is invalid" in commons.verify_signed_mission_pack(rehash(signed))


@pytest.mark.parametrize("key", [b"PRIVATE not DER", bytes(44), bytes(1025)])
def test_public_key_must_be_a_valid_bounded_ed25519_spki(signed, key):
    signed["public_key_spki_base64"] = base64.b64encode(key).decode()
    signed["public_key_sha256"] = hashlib.sha256(key).hexdigest()
    errors = commons.verify_signed_mission_pack(rehash(signed))
    assert errors and "PRIVATE" not in " ".join(errors)


@pytest.mark.parametrize("version", [True, 1.0, "1", [], {}])
def test_rehashed_envelope_version_requires_exact_integer(signed, version):
    signed["schema_version"] = version
    assert commons.verify_signed_mission_pack(rehash(signed))


@pytest.mark.parametrize("value", [None, [], "source-twin", "/PRIVATE/local.yaml"])
def test_payload_never_dispatches_to_file_or_builtin_loading(signed, monkeypatch, value):
    signed["payload"] = value
    monkeypatch.setattr(commons, "load_mission_pack", lambda *a: pytest.fail("nonobject payload dispatched"))
    errors = commons.verify_signed_mission_pack(rehash(signed))
    assert errors and "PRIVATE" not in " ".join(errors)


def test_missing_crypto_runtime_cannot_skip_verification(signed, monkeypatch):
    def unavailable():
        raise RuntimeError("PRIVATE runtime details")
    monkeypatch.setattr(commons, "_crypto", unavailable)
    errors = commons.verify_signed_mission_pack(signed)
    assert errors == ("MissionPack cryptographic verification is unavailable",)


@pytest.mark.parametrize("kind", ["cycle", "oversized", "bad-root", "non-json"])
def test_untrusted_mapping_is_bounded_before_hashing_or_crypto(signed, monkeypatch, kind):
    if kind == "cycle":
        signed["PRIVATE"] = signed
    elif kind == "oversized":
        signed["PRIVATE"] = "x" * (commons.MAX_ENVELOPE_BYTES + 1)
    elif kind == "bad-root":
        signed = []
    else:
        signed["PRIVATE"] = object()
    monkeypatch.setattr(commons, "_crypto", lambda: pytest.fail("invalid structure reached crypto"))
    monkeypatch.setattr(commons, "canonical_sha256", lambda *a: pytest.fail("invalid structure reached hashing"))
    assert commons.verify_signed_mission_pack(signed)


def test_cli_rejects_the_original_empty_signature_bypass_and_catalog_build(tmp_path, signed, capsys):
    signed["public_key_spki_base64"] = signed["signature_base64"] = ""
    signed["public_key_sha256"] = hashlib.sha256(b"").hexdigest()
    path = tmp_path / "forged.json"
    path.write_text(json.dumps(rehash(signed)))
    assert main(["verify-signature", str(path)]) == 2
    assert "verified Ed25519" not in capsys.readouterr().out
    with pytest.raises(ValueError, match="invalid signed MissionPack"):
        commons.build_mission_pack_catalog([path])


@pytest.mark.parametrize("raw", [b'{"PRIVATE":1,"PRIVATE":2}', b'{"PRIVATE":NaN}', b"[]", b"\xff"])
def test_signature_cli_uses_strict_bounded_content_omitting_intake(tmp_path, capsys, raw):
    path = tmp_path / "PRIVATE.json"
    path.write_bytes(raw)
    assert main(["verify-signature", str(path)]) == 2
    assert "PRIVATE" not in capsys.readouterr().err


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX only")
def test_signature_cli_rejects_named_pipe_without_waiting(tmp_path):
    path = tmp_path / "PRIVATE"
    os.mkfifo(path)
    result = subprocess.run([sys.executable, "-c",
                             "import sys;from dspy_security_bench.mission.cli import main;sys.exit(main(['verify-signature',sys.argv[1]]))",
                             str(path)], capture_output=True, text=True, timeout=5)
    assert result.returncode == 2 and "PRIVATE" not in result.stderr


def test_other_valid_key_algorithms_cannot_be_labeled_ed25519(signed):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    signed["public_key_spki_base64"] = base64.b64encode(key).decode()
    signed["public_key_sha256"] = hashlib.sha256(key).hexdigest()
    assert "invalid embedded MissionPack public key or signature" in commons.verify_signed_mission_pack(rehash(signed))


def test_extra_der_bytes_cannot_change_key_identity_without_rejection(signed):
    key = base64.b64decode(signed["public_key_spki_base64"]) + b"\0"
    signed["public_key_spki_base64"] = base64.b64encode(key).decode()
    signed["public_key_sha256"] = hashlib.sha256(key).hexdigest()
    assert commons.verify_signed_mission_pack(rehash(signed))


def test_backend_without_ed25519_support_returns_a_nonpassing_result(signed, monkeypatch):
    from cryptography.exceptions import UnsupportedAlgorithm
    private, public, _, invalid = commons._crypto()

    class Unsupported:
        @staticmethod
        def load_der_public_key(raw):
            raise UnsupportedAlgorithm("PRIVATE backend details")

    monkeypatch.setattr(commons, "_crypto", lambda: (private, public, Unsupported, invalid))
    assert commons.verify_signed_mission_pack(signed) == ("MissionPack cryptographic verification is unavailable",)


def test_signed_file_capture_is_reused_after_path_replacement(tmp_path, signed, monkeypatch):
    path = tmp_path / "pack.json"
    path.write_text(json.dumps(signed))
    original = commons.read_json_object
    calls = []

    def captured(target, maximum):
        calls.append((target, maximum))
        result = original(target, maximum)
        path.write_text('{"PRIVATE":"replacement"}')
        return result

    monkeypatch.setattr(commons, "read_json_object", captured)
    assert commons.verify_signed_mission_pack(commons.read_signed_mission_pack(path)) == ()
    assert calls == [(path, commons.MAX_ENVELOPE_BYTES)]


def test_oversized_signature_file_is_rejected_before_verification(tmp_path, monkeypatch):
    path = tmp_path / "PRIVATE.json"
    path.write_bytes(b"x" * 101)
    monkeypatch.setattr(commons, "MAX_ENVELOPE_BYTES", 100)
    with pytest.raises(ValueError, match="bounded strict JSON"):
        commons.read_signed_mission_pack(path)


def test_editor_schema_bounds_encodings_but_does_not_replace_crypto(signed):
    from jsonschema import Draft202012Validator
    schema = json.loads(files("dspy_security_bench").joinpath("schemas/signed-mission-pack.schema.json").read_text())
    validator = Draft202012Validator(schema)
    validator.validate(signed)
    for value in ("", "a" * 87, "a" * 89, "!" * 88):
        changed = {**signed, "signature_base64": value}
        assert list(validator.iter_errors(changed))
    # Correct shape is not a signature verification result.
    forged = rehash({**signed, "signature_base64": base64.b64encode(bytes(64)).decode()})
    validator.validate(forged)
    assert commons.verify_signed_mission_pack(forged)


@pytest.mark.parametrize("signer", ["x" * 20_001, "\ud800", "", [], None])
def test_signer_admission_precedes_key_loading(monkeypatch, signer):
    monkeypatch.setattr(commons, "_crypto", lambda: pytest.fail("invalid signer reached crypto/key loading"))
    with pytest.raises(ValueError):
        commons.sign_mission_pack("source-twin", "PRIVATE-unused-key", signer=signer)
