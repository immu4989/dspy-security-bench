"""Independent recipient constraints must never substitute for signature checks."""

import base64
import copy
import json
import os
import subprocess
import sys

import pytest

from dspy_security_bench.mission import commons
from dspy_security_bench.mission.cli import main
from dspy_security_bench.mission.loader import canonical_sha256


@pytest.fixture
def exchange(tmp_path):
    envelopes, paths, publics, privates = [], [], [], []
    for index, pack in enumerate(("source-twin", "benefits-assistance")):
        private, public = tmp_path / f"private-{index}", tmp_path / f"public-{index}"
        commons.generate_ed25519_keypair(private, public)
        envelope = commons.sign_mission_pack(pack, private, signer="synthetic publisher label")
        path = tmp_path / f"pack-{index}.json"
        path.write_text(json.dumps(envelope))
        envelopes.append(envelope)
        paths.append(path)
        publics.append(public)
        privates.append(private)
    return envelopes, paths, publics, privates, commons.build_mission_pack_catalog(paths)


def rehash_envelope(envelope):
    envelope["envelope_sha256"] = canonical_sha256({k: v for k, v in envelope.items() if k != "envelope_sha256"})
    return envelope


def test_independent_public_pem_fingerprint_matches_embedded_canonical_spki(exchange, capsys):
    envelopes, _, publics, _, _ = exchange
    expected = envelopes[0]["public_key_sha256"]
    assert commons.public_key_fingerprint(publics[0]) == expected
    assert main(["key-fingerprint", str(publics[0])]) == 0
    assert capsys.readouterr().out == expected + "\n"
    publics[0].write_bytes(b"\n" + publics[0].read_bytes().replace(b"\n", b"\r\n") + b"\n")
    assert commons.public_key_fingerprint(publics[0]) == expected


def test_both_envelope_pins_match_without_mutating_artifact(exchange):
    envelopes, _, publics, _, _ = exchange
    before = copy.deepcopy(envelopes[0])
    assert commons.verify_signed_mission_pack(envelopes[0],
        expected_public_key_sha256=commons.public_key_fingerprint(publics[0]),
        expected_payload_sha256=envelopes[0]["payload_sha256"]) == ()
    assert envelopes[0] == before and envelopes[0]["trust_status"] == "cryptographically_valid_unreviewed"


def test_valid_signature_under_another_key_does_not_satisfy_recipient_key_pin(exchange):
    envelopes, _, _, privates, _ = exchange
    substituted = commons.sign_mission_pack("source-twin", privates[1], signer=envelopes[0]["signer"])
    assert commons.verify_signed_mission_pack(substituted) == ()
    assert substituted["payload_sha256"] == envelopes[0]["payload_sha256"]
    assert commons.verify_signed_mission_pack(substituted, expected_public_key_sha256=envelopes[0]["public_key_sha256"]) == (
        "MissionPack public key does not match recipient expectation",)


def test_valid_signature_under_expected_key_does_not_satisfy_wrong_content_pin(exchange):
    envelopes, _, _, privates, _ = exchange
    changed = commons.sign_mission_pack("benefits-assistance", privates[0], signer="synthetic")
    assert commons.verify_signed_mission_pack(changed, expected_public_key_sha256=envelopes[0]["public_key_sha256"],
                                             expected_payload_sha256=envelopes[0]["payload_sha256"]) == (
        "MissionPack payload does not match recipient expectation",)


def test_matching_pins_cannot_bypass_actual_signature_verification(exchange):
    envelopes, _, _, _, _ = exchange
    envelope = envelopes[0]
    envelope["signature_base64"] = base64.b64encode(bytes(64)).decode()
    assert "MissionPack Ed25519 signature is invalid" in commons.verify_signed_mission_pack(rehash_envelope(envelope),
        expected_public_key_sha256=envelope["public_key_sha256"], expected_payload_sha256=envelope["payload_sha256"])


def test_signer_label_is_not_authenticated_by_key_or_payload_pins(exchange):
    envelopes, _, _, _, _ = exchange
    envelope = envelopes[0]
    envelope["signer"] = "Different unauthenticated display label"
    assert commons.verify_signed_mission_pack(rehash_envelope(envelope),
        expected_public_key_sha256=envelope["public_key_sha256"], expected_payload_sha256=envelope["payload_sha256"]) == ()


@pytest.mark.parametrize("expected", ["", "A" * 64, "0" * 63, "0" * 65, " " + "0" * 64, "PRIVATE", [], {}, True, 1])
@pytest.mark.parametrize("field", ["expected_public_key_sha256", "expected_payload_sha256"])
def test_malformed_envelope_expectations_fail_before_snapshot_or_crypto(monkeypatch, expected, field):
    monkeypatch.setattr(commons, "_pack_snapshot", lambda *a, **k: pytest.fail("invalid expectation reached input"))
    assert commons.verify_signed_mission_pack({}, **{field: expected})


def test_catalog_pin_and_key_allowlist_both_apply(exchange, tmp_path):
    envelopes, _, publics, _, catalog = exchange
    keys = [commons.public_key_fingerprint(path) for path in publics]
    assert commons.verify_mission_pack_catalog(catalog, tmp_path,
        expected_catalog_sha256=catalog["catalog_sha256"], allowed_public_key_sha256s=keys) == ()
    # A global allowlist is not a per-pack delegation or a quorum policy.
    for container in (list, tuple, set, frozenset):
        assert commons.verify_mission_pack_catalog(catalog, tmp_path, allowed_public_key_sha256s=container(keys)) == ()
    assert all(e["trust_status"] == "cryptographically_valid_unreviewed" for e in envelopes)


def test_catalog_pin_mismatch_stops_all_referenced_io(exchange, tmp_path, monkeypatch):
    _, _, _, _, catalog = exchange
    monkeypatch.setattr(commons, "read_regular_bytes", lambda *a: pytest.fail("mismatched catalog reached I/O"))
    assert commons.verify_mission_pack_catalog(catalog, tmp_path, expected_catalog_sha256="0" * 64) == (
        "MissionPack catalog does not match recipient expectation",)


def test_disallowed_later_entry_stops_even_first_referenced_read(exchange, tmp_path, monkeypatch):
    _, _, _, _, catalog = exchange
    first = catalog["entries"][0]["public_key_sha256"]
    monkeypatch.setattr(commons, "read_regular_bytes", lambda *a: pytest.fail("disallowed key reached I/O"))
    assert commons.verify_mission_pack_catalog(catalog, tmp_path, allowed_public_key_sha256s=[first]) == (
        "catalog entry 1: public key is not in recipient allowlist",)


@pytest.mark.parametrize("allowed", [[], (), set(), {}, "0" * 64, ["PRIVATE"], [None], [[]], [True],
                                   ["0" * 64] * 2, ["0" * 64] * 101])
def test_empty_malformed_or_duplicate_allowlist_is_not_equivalent_to_absence(monkeypatch, allowed):
    monkeypatch.setattr(commons, "_admit_catalog", lambda *a: pytest.fail("invalid allowlist reached catalog"))
    result = commons.verify_mission_pack_catalog({}, "unused", allowed_public_key_sha256s=allowed)
    assert result and "PRIVATE" not in " ".join(result)


@pytest.mark.parametrize("expected", ["", [], True, "A" * 64, "PRIVATE"])
def test_catalog_expectation_must_be_exact_lowercase_digest_before_admission(monkeypatch, expected):
    monkeypatch.setattr(commons, "_admit_catalog", lambda *a: pytest.fail("invalid pin reached catalog"))
    assert commons.verify_mission_pack_catalog({}, "unused", expected_catalog_sha256=expected)


def test_allowlist_is_detached_before_any_envelope_read(exchange, tmp_path, monkeypatch):
    _, _, publics, _, catalog = exchange
    allowed = [commons.public_key_fingerprint(path) for path in publics]
    original = commons.read_regular_bytes

    def capture(path, maximum):
        allowed.clear()
        return original(path, maximum)

    monkeypatch.setattr(commons, "read_regular_bytes", capture)
    assert commons.verify_mission_pack_catalog(catalog, tmp_path, allowed_public_key_sha256s=allowed) == ()


def test_matching_catalog_constraints_still_require_valid_signatures(exchange, tmp_path):
    _, paths, publics, _, catalog = exchange
    envelope = json.loads(paths[0].read_text())
    envelope["signature_base64"] = base64.b64encode(bytes(64)).decode()
    paths[0].write_text(json.dumps(rehash_envelope(envelope)))
    for entry in catalog["entries"]:
        if entry["envelope_file"] == paths[0].name:
            entry["envelope_sha256"] = envelope["envelope_sha256"]
    catalog["catalog_sha256"] = canonical_sha256({k: v for k, v in catalog.items() if k != "catalog_sha256"})
    result = commons.verify_mission_pack_catalog(catalog, tmp_path, expected_catalog_sha256=catalog["catalog_sha256"],
        allowed_public_key_sha256s=[commons.public_key_fingerprint(path) for path in publics])
    assert any("signature is invalid" in error for error in result)


def test_cli_dispatch_enforces_constraints_and_never_prints_matching_on_failure(exchange, tmp_path, capsys):
    envelopes, paths, publics, _, catalog = exchange
    key = commons.public_key_fingerprint(publics[0])
    assert main(["verify-signature", str(paths[0]), "--expected-public-key-sha256", key,
                 "--expected-payload-sha256", envelopes[0]["payload_sha256"]]) == 0
    assert "constraints matched" in capsys.readouterr().out
    assert main(["verify-signature", str(paths[0]), "--expected-public-key-sha256", "0" * 64]) == 2
    assert "constraints matched" not in capsys.readouterr().out
    target = tmp_path / "catalog.json"
    target.write_text(json.dumps(catalog))
    arguments = ["catalog-verify", str(target), "--expected-catalog-sha256", catalog["catalog_sha256"]]
    for public in publics:
        arguments.extend(["--allow-public-key-sha256", commons.public_key_fingerprint(public)])
    assert main(arguments) == 0
    assert "constraints matched" in capsys.readouterr().out
    arguments[-1] = "0" * 64
    assert main(arguments) == 2
    assert "constraints matched" not in capsys.readouterr().out


@pytest.mark.parametrize("kind", ["missing", "private", "malformed", "oversize", "multiple", "suffix", "prefix", "directory"])
def test_public_key_fingerprint_rejects_ambiguous_or_unsafe_inputs(exchange, tmp_path, capsys, kind):
    _, _, publics, privates, _ = exchange
    path = tmp_path / "PRIVATE.pem"
    if kind == "private":
        path.write_bytes(privates[0].read_bytes())
    elif kind == "malformed":
        path.write_bytes(b"PRIVATE malformed")
    elif kind == "oversize":
        path.write_bytes(b"x" * (commons.MAX_PUBLIC_KEY_FILE_BYTES + 1))
    elif kind == "multiple":
        path.write_bytes(publics[0].read_bytes() + publics[1].read_bytes())
    elif kind == "suffix":
        path.write_bytes(publics[0].read_bytes() + b"PRIVATE suffix")
    elif kind == "prefix":
        path.write_bytes(b"PRIVATE prefix" + publics[0].read_bytes())
    elif kind == "directory":
        path.mkdir()
    assert main(["key-fingerprint", str(path)]) == 2
    output = capsys.readouterr()
    assert not output.out and "PRIVATE" not in output.err


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX only")
def test_public_key_fifo_does_not_wait(tmp_path):
    path = tmp_path / "PRIVATE"
    os.mkfifo(path)
    result = subprocess.run([sys.executable, "-c",
                             "import sys;from dspy_security_bench.mission.cli import main;sys.exit(main(sys.argv[1:]))",
                             "key-fingerprint", str(path)], capture_output=True, text=True, timeout=5)
    assert result.returncode == 2 and "PRIVATE" not in result.stderr


def test_claimed_expected_fingerprint_cannot_hide_a_different_real_key(exchange):
    envelopes, _, _, privates, _ = exchange
    substituted = commons.sign_mission_pack("source-twin", privates[1], signer="synthetic")
    expected = envelopes[0]["public_key_sha256"]
    substituted["public_key_sha256"] = expected
    result = commons.verify_signed_mission_pack(rehash_envelope(substituted), expected_public_key_sha256=expected)
    assert "public_key_sha256 does not match the embedded public key" in result


def test_allowlisted_catalog_claim_cannot_hide_an_envelope_signed_by_another_key(exchange, tmp_path):
    _, _, publics, _, catalog = exchange
    expected = commons.public_key_fingerprint(publics[0])
    for entry in catalog["entries"]:
        entry["public_key_sha256"] = expected
    catalog["catalog_sha256"] = canonical_sha256({k: v for k, v in catalog.items() if k != "catalog_sha256"})
    result = commons.verify_mission_pack_catalog(catalog, tmp_path, expected_catalog_sha256=catalog["catalog_sha256"],
                                               allowed_public_key_sha256s=[expected])
    assert result and "public_key_sha256 does not match envelope" in " ".join(result)


def test_public_pem_is_captured_once_and_final_links_are_rejected(exchange, tmp_path, monkeypatch):
    envelopes, _, publics, _, _ = exchange
    original = commons.read_regular_bytes
    calls = []

    def capture(path, maximum):
        calls.append((path, maximum))
        raw = original(path, maximum)
        path.write_bytes(b"PRIVATE replacement")
        return raw

    monkeypatch.setattr(commons, "read_regular_bytes", capture)
    assert commons.public_key_fingerprint(publics[0]) == envelopes[0]["public_key_sha256"]
    assert calls == [(publics[0], commons.MAX_PUBLIC_KEY_FILE_BYTES)]
    monkeypatch.setattr(commons, "read_regular_bytes", original)
    alias = tmp_path / "alias"
    try:
        alias.symlink_to(publics[1])
    except OSError:
        pytest.skip("symlink creation unavailable")
    with pytest.raises(ValueError, match="ordinary-file"):
        commons.public_key_fingerprint(alias)


def test_other_public_key_algorithm_is_not_an_ed25519_fingerprint(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1()).public_key()
    path = tmp_path / "public.pem"
    path.write_bytes(key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    with pytest.raises(ValueError, match="Ed25519 public key"):
        commons.public_key_fingerprint(path)
