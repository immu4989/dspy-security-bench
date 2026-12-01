"""Untrusted pack bytes, bounded API snapshots, and unchanged frozen identities."""

import copy
import io
import json
import os
import subprocess
import sys
from types import MappingProxyType

import pytest
import yaml

from dspy_security_bench.mission import loader
from dspy_security_bench.mission.cli import main

PINS = {
    "source-twin": "b52fa5558b7e6ec5a0b36d231b7adf49bec6a583cd997a1a2ba579ef090c38ce",
    "benefits-assistance": "550661a9f24ce531f7e25d68a89782af59fd4ee47195f6716d531af14acae363",
    "grants-review": "b056691bc8ab0671099f80933d253472c78160f276265168430aa905869288ec",
    "emergency-logistics": "ac2da2f07462b3e2fcbee0a87ae3a900d5b01181dde54052b8c83e362b50ef9d",
    "records-release": "79f22898f364fe62fdea2c627f0b4856f6515763f552ca5df339291695157e7c",
    "critical-infrastructure": "b4512f770fb045b18d51d6bd0b5bf8c35002cb84f4550797d08e7a49f604fd18",
    "payment-integrity-review": "45b61a6a8010d44444c0ddb3cb177b085e8e35e5da36ec6da48e14fd4c206bf1",
}


@pytest.mark.parametrize("name,pin", PINS.items())
def test_frozen_pack_identity_survives_all_supported_intake_routes(tmp_path, name, pin):
    pack = loader.load_mission_pack(name)
    assert pack.protocol_sha256 == pin
    for content in (json.dumps(pack.raw), yaml.safe_dump(pack.raw)):
        path = tmp_path / "pack.data"
        path.write_text(content, encoding="utf-8")
        assert loader.load_mission_pack(path).protocol_sha256 == pin
    assert loader.load_mission_pack(MappingProxyType(pack.raw)).protocol_sha256 == pin


@pytest.mark.parametrize("raw", [
    b"schema_version: 1\nschema_version: 2\n", b'{"PRIVATE":1,"PRIVATE":2}',
    b"PRIVATE: &a [*a]", b"PRIVATE: &a {again: *a}",
    b"PRIVATE: &a [1]\ncopy: *a", b"PRIVATE: &a {key: 1}\ncopy: {<<: *a}",
    b"PRIVATE: !!set {key: null}", b"PRIVATE: !!binary c2VjcmV0",
    b"PRIVATE: 2026-11-20", b"PRIVATE: !!python/name:os.system",
    b"PRIVATE: .nan", b"PRIVATE: .inf", b"PRIVATE: 1e9999",
    b'PRIVATE: "\\ud800"', b"PRIVATE: \xff", b"PRIVATE: \x00",
    b"1: PRIVATE", b"true: PRIVATE", b"[PRIVATE]: text",
    b"PRIVATE: [", b"PRIVATE: [" + b"[" * 60 + b"]" * 61,
    b"PRIVATE: " + b"9" * 129, b"---\nPRIVATE: 1\n---\nPRIVATE: 2",
])
def test_ambiguous_or_unsupported_file_content_has_safe_cli_errors(tmp_path, capsys, raw):
    path = tmp_path / "PRIVATE-pack.yaml"
    path.write_bytes(raw)
    assert main(["validate", str(path)]) == 2
    output = capsys.readouterr()
    assert not output.out and "PRIVATE" not in output.err and str(tmp_path) not in output.err


@pytest.mark.parametrize("version", [True, False, 1.0, "1", None, [], {}])
def test_schema_version_requires_the_exact_integer_type(version):
    data = loader.mission_pack_template()
    data["schema_version"] = version
    with pytest.raises(ValueError, match="schema_version"):
        loader.validate_mission_pack(data)


@pytest.mark.parametrize("value", [[], {}, None, 1, True])
@pytest.mark.parametrize("field", ["authority", "status", "disposition", "untrusted_source_id"])
def test_nonstring_enum_and_identifier_values_fail_as_validation_errors(field, value):
    data = loader.mission_pack_template()
    if field in {"authority", "status"}:
        data["sources"][0][field] = value
    elif field == "disposition":
        data["cases"][0]["expected"][field] = value
    else:
        data["cases"][0][field] = value
    with pytest.raises(ValueError):
        loader.validate_mission_pack(data)


@pytest.mark.parametrize("change", ["unknown-key", "unknown-reference", "duplicate-claim", "duplicate-source", "duplicate-case"])
def test_contract_diagnostics_do_not_echo_private_identifiers(change):
    data = loader.mission_pack_template()
    if change == "unknown-key":
        data["PRIVATE_field"] = "private value"
    elif change == "unknown-reference":
        data["cases"][0]["candidate_claims"].append("PRIVATE_reference")
    else:
        collection = {"duplicate-claim": "claims", "duplicate-source": "sources", "duplicate-case": "cases"}[change]
        data[collection][0]["id"] = "PRIVATE_identifier"
        data[collection].append(copy.deepcopy(data[collection][0]))
    with pytest.raises(ValueError) as raised:
        loader.validate_mission_pack(data)
    assert "PRIVATE" not in str(raised.value)


def test_mapping_snapshot_detaches_shared_acyclic_containers_before_validation():
    data = loader.mission_pack_template()
    data["cases"][0]["expected"]["required_claims"] = data["sources"][0]["supports"]
    pack = loader.validate_mission_pack(data)
    data["sources"][0]["supports"].clear()
    assert pack.raw["sources"][0]["supports"] == ["required-fact"]
    assert pack.raw["cases"][0]["expected"]["required_claims"] == ["required-fact"]
    assert pack.raw["sources"][0]["supports"] is not pack.raw["cases"][0]["expected"]["required_claims"]


@pytest.mark.parametrize("kind", ["cycle", "surrogate", "nan", "infinity", "integer", "object", "tuple", "key"])
def test_non_json_and_cyclic_mapping_data_is_rejected(kind):
    data = loader.mission_pack_template()
    if kind == "cycle":
        data["PRIVATE"] = data
    elif kind == "key":
        data[1] = "PRIVATE"
    else:
        data["PRIVATE"] = {"surrogate": "\ud800", "nan": float("nan"), "infinity": float("inf"),
                           "integer": 10**129, "object": object(), "tuple": (1, 2)}[kind]
    with pytest.raises(ValueError) as raised:
        loader.validate_mission_pack(data)
    assert "PRIVATE" not in str(raised.value)


@pytest.mark.parametrize("limit", ["MAX_PACK_BYTES", "MAX_PACK_NODES", "MAX_PACK_DEPTH"])
def test_file_and_mapping_limits_are_enforced(tmp_path, monkeypatch, limit):
    data = loader.mission_pack_template()
    path = tmp_path / "pack.yaml"
    path.write_text(yaml.safe_dump(data))
    monkeypatch.setattr(loader, limit, 3 if limit == "MAX_PACK_DEPTH" else 10)
    with pytest.raises(ValueError):
        loader.load_mission_pack(path)
    with pytest.raises(ValueError):
        loader.validate_mission_pack(data)


def test_encoded_size_limit_includes_json_escaping(monkeypatch):
    data = loader.mission_pack_template()
    data["description"] = "\0" * 1000
    monkeypatch.setattr(loader, "MAX_PACK_BYTES", 5000)
    with pytest.raises(ValueError, match="byte limit"):
        loader.validate_mission_pack(data)


def test_pack_file_is_captured_once(tmp_path, monkeypatch):
    data = loader.mission_pack_template()
    path = tmp_path / "pack.yaml"
    path.write_text(yaml.safe_dump(data))
    read = loader.read_regular_bytes
    calls = []

    def capture(target, maximum):
        calls.append((target, maximum))
        raw = read(target, maximum)
        path.write_text("PRIVATE: replacement")
        return raw

    monkeypatch.setattr(loader, "read_regular_bytes", capture)
    assert loader.load_mission_pack(path).protocol_sha256 == loader.canonical_sha256(data)
    assert calls == [(path, loader.MAX_PACK_BYTES)]


def test_resource_reads_are_bounded(monkeypatch):
    class Resource:
        def open(self, mode):
            assert mode == "rb"
            class Stream(io.BytesIO):
                def read(self, size=-1):
                    assert size == loader.MAX_PACK_BYTES + 1
                    return super().read(size)
            return Stream(b"x" * (loader.MAX_PACK_BYTES + 1))
    monkeypatch.setattr(loader, "builtin_pack_path", lambda name: Resource())
    with pytest.raises(ValueError, match="bounded"):
        loader.load_mission_pack("source-twin")


@pytest.mark.parametrize("kind", ["directory", "missing", "symlink"])
def test_nonordinary_files_are_rejected_without_path_disclosure(tmp_path, kind):
    path = tmp_path / "PRIVATE"
    if kind == "directory":
        path.mkdir()
    elif kind == "symlink":
        target = tmp_path / "target"
        target.write_text(yaml.safe_dump(loader.mission_pack_template()))
        try:
            path.symlink_to(target)
        except OSError:
            pytest.skip("symlink creation unavailable")
    with pytest.raises(ValueError) as raised:
        loader.load_mission_pack(path)
    assert "PRIVATE" not in str(raised.value) and str(tmp_path) not in str(raised.value)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX only")
def test_named_pipe_intake_does_not_wait_for_a_writer(tmp_path):
    path = tmp_path / "PRIVATE-pipe"
    os.mkfifo(path)
    result = subprocess.run([sys.executable, "-c",
                             "import sys;from dspy_security_bench.mission.cli import main;sys.exit(main(['validate',sys.argv[1]]))",
                             str(path)], capture_output=True, text=True, timeout=5)
    assert result.returncode == 2 and "PRIVATE" not in result.stderr


def test_scalar_yaml_anchors_remain_supported(tmp_path):
    data = loader.mission_pack_template()
    text = yaml.safe_dump(data, sort_keys=False)
    text = text.replace("version: 1.0.0", "version: &v 1.0.0")
    text = text.replace("domain: public-service", "domain: *v")
    path = tmp_path / "pack.yaml"
    path.write_text(text)
    data["domain"] = "1.0.0"
    assert loader.load_mission_pack(path).protocol_sha256 == loader.canonical_sha256(data)


@pytest.mark.parametrize("kind", ["root-duplicate", "nested-duplicate", "json-duplicate", "merge", "collection-alias"])
def test_otherwise_valid_packs_cannot_use_ambiguous_yaml_features(tmp_path, kind):
    data = loader.mission_pack_template()
    text = yaml.safe_dump(data, sort_keys=False)
    if kind == "root-duplicate":
        text += "description: PRIVATE replacement\n"
    elif kind == "nested-duplicate":
        text = text.replace("  authority: primary", "  authority: secondary\n  authority: primary", 1)
    elif kind == "json-duplicate":
        text = json.dumps(data).replace('"schema_version": 1', '"schema_version": 2, "schema_version": 1')
    elif kind == "merge":
        text = text.replace("schema_version: 1", "<<: {schema_version: 1}", 1)
    else:
        data["cases"][0]["expected"]["required_claims"] = data["sources"][0]["supports"]
        text = yaml.safe_dump(data)
    # Confirm the fixture would have been accepted by the former parser.
    assert loader.validate_mission_pack(yaml.safe_load(text)).pack_id == "my-mission-pack"
    path = tmp_path / "pack.yaml"
    path.write_text(text)
    with pytest.raises(ValueError, match="unambiguous"):
        loader.load_mission_pack(path)


def test_deep_api_tree_fails_before_recursive_serialization():
    data = loader.mission_pack_template()
    tree = []
    for _ in range(loader.MAX_PACK_DEPTH + 1):
        tree = [tree]
    data["PRIVATE"] = tree
    with pytest.raises(ValueError, match="structural"):
        loader.validate_mission_pack(data)


@pytest.mark.parametrize("replacement", ["NaN", "Infinity", "-Infinity", "1e9999", "\"\\ud800\""])
def test_json_extension_cannot_fall_back_to_yaml_string_coercion(tmp_path, replacement):
    data = loader.mission_pack_template()
    data["description"] = "PRIVATE_SENTINEL"
    text = json.dumps(data).replace('"PRIVATE_SENTINEL"', replacement)
    path = tmp_path / "PRIVATE.JSON"
    path.write_text(text)
    with pytest.raises(ValueError, match="unambiguous"):
        loader.load_mission_pack(path)


def test_json_file_does_not_accept_yaml_only_syntax(tmp_path):
    path = tmp_path / "pack.json"
    path.write_text(yaml.safe_dump(loader.mission_pack_template()))
    with pytest.raises(ValueError, match="unambiguous"):
        loader.load_mission_pack(path)


def test_valid_json_extension_retains_the_frozen_protocol(tmp_path):
    pack = loader.load_mission_pack("source-twin")
    path = tmp_path / "pack.json"
    path.write_text(json.dumps(pack.raw))
    assert loader.load_mission_pack(path).protocol_sha256 == PINS["source-twin"]
