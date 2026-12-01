"""Catalog admission precedes traversal; metadata and signatures remain separate."""

import base64
import copy
import json
import os
import subprocess
import sys
from importlib.resources import files
from types import MappingProxyType

import pytest

from dspy_security_bench.mission import commons
from dspy_security_bench.mission.cli import main
from dspy_security_bench.mission.loader import canonical_sha256


def rehash(catalog):
    catalog["catalog_sha256"] = canonical_sha256({k: v for k, v in catalog.items() if k != "catalog_sha256"})
    return catalog


@pytest.fixture
def collection(tmp_path):
    private_type, _, serialization, _ = commons._crypto()
    # Public deterministic fixture material, never an operational key.
    key = private_type.from_private_bytes(bytes(range(32)))
    private = tmp_path / "fixture.pem"
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    paths = []
    for pack, filename in (("source-twin", "source.json"), ("benefits-assistance", "benefits.json")):
        path = tmp_path / filename
        path.write_text(json.dumps(commons.sign_mission_pack(pack, private, signer="synthetic-catalog-fixture")))
        paths.append(path)
    return commons.build_mission_pack_catalog(paths), paths


def no_reads(monkeypatch):
    monkeypatch.setattr(commons, "read_regular_bytes", lambda *a: pytest.fail("invalid catalog reached referenced I/O"))


def test_round_trip_is_detached_and_canonically_sorted(collection, tmp_path):
    catalog, paths = collection
    before = copy.deepcopy(catalog)
    assert commons.verify_mission_pack_catalog(MappingProxyType(catalog), tmp_path) == ()
    assert catalog == before
    assert commons.build_mission_pack_catalog(list(reversed(paths))) == catalog
    # Generated independently by the committed pre-hardening implementation.
    assert catalog["catalog_sha256"] == "86d3f12c71d9037a502348fab9e6e607f2f3a731db80f30bcaed0daed1f670f3"
    assert [e["pack_id"] for e in catalog["entries"]] == sorted(e["pack_id"] for e in catalog["entries"])


@pytest.mark.parametrize("field", ["pack_id", "version", "name", "domain", "license", "signer",
                                 "public_key_sha256", "payload_sha256", "envelope_sha256", "envelope_file", "review_status"])
@pytest.mark.parametrize("value", [[], {}, None, True, 1, "", " ", "x" * 20_001])
def test_malformed_entry_fields_fail_before_any_read(collection, tmp_path, monkeypatch, field, value):
    catalog, _ = collection
    catalog["entries"][-1][field] = value
    no_reads(monkeypatch)
    assert commons.verify_mission_pack_catalog(rehash(catalog), tmp_path)


@pytest.mark.parametrize("kind", ["root-list", "root-none", "cycle", "non-json", "oversize", "empty-entries",
                                 "nonobject-entry", "unknown-entry-field", "unknown-root-field", "missing-field",
                                 "version-bool", "version-float", "bad-digest", "unsorted", "wrong-trust", "wrong-disclaimer"])
def test_whole_catalog_admission_precedes_io(collection, tmp_path, monkeypatch, kind):
    catalog, _ = collection
    if kind == "root-list":
        catalog = []
    elif kind == "root-none":
        catalog = None
    elif kind == "cycle":
        catalog["PRIVATE"] = catalog
    elif kind == "non-json":
        catalog["PRIVATE"] = object()
    elif kind == "oversize":
        catalog["PRIVATE"] = "x" * (commons.MAX_CATALOG_BYTES + 1)
    elif kind == "empty-entries":
        catalog["entries"] = []
    elif kind == "nonobject-entry":
        catalog["entries"][-1] = 3
    elif kind == "unknown-entry-field":
        catalog["entries"][-1]["PRIVATE"] = 1
    elif kind == "unknown-root-field":
        catalog["PRIVATE"] = "extra"
    elif kind == "missing-field":
        del catalog["disclaimer"]
    elif kind.startswith("version"):
        catalog["schema_version"] = True if kind.endswith("bool") else 1.0
    elif kind == "bad-digest":
        catalog["catalog_sha256"] = "0" * 64
    elif kind == "unsorted":
        catalog["entries"].reverse()
    elif kind == "wrong-trust":
        catalog["trust_model"] = "PRIVATE approved"
    else:
        catalog["disclaimer"] = "PRIVATE approved"
    if isinstance(catalog, dict) and kind not in {"cycle", "non-json", "bad-digest"}:
        rehash(catalog)
    no_reads(monkeypatch)
    result = commons.verify_mission_pack_catalog(catalog, tmp_path)
    assert result and "PRIVATE" not in " ".join(result)


@pytest.mark.parametrize("name", ["..", "../private.json", "a/b.json", "a\\b.json", "C:private.json", "/private.json",
                                "NUL.json", "con.json", "LPT1.json", "COM9", "a.json.", "a.json ", "a\n.json",
                                ".hidden.json", "a?b.json", "x" * 201, "é.json"])
def test_portable_reference_names_are_required_before_io(collection, tmp_path, monkeypatch, name):
    catalog, _ = collection
    catalog["entries"][-1]["envelope_file"] = name
    no_reads(monkeypatch)
    assert commons.verify_mission_pack_catalog(rehash(catalog), tmp_path)


@pytest.mark.parametrize("kind", ["identity", "filename", "filename-case"])
def test_duplicate_references_fail_before_io(collection, tmp_path, monkeypatch, kind):
    catalog, _ = collection
    first, second = catalog["entries"]
    if kind == "identity":
        second["pack_id"], second["version"] = first["pack_id"], first["version"]
    else:
        second["envelope_file"] = first["envelope_file"] if kind == "filename" else first["envelope_file"].upper()
    no_reads(monkeypatch)
    assert commons.verify_mission_pack_catalog(rehash(catalog), tmp_path)


@pytest.mark.parametrize("field", ["pack_id", "version", "name", "domain", "license", "signer",
                                 "public_key_sha256", "payload_sha256", "envelope_sha256"])
def test_validly_typed_rehashed_metadata_substitution_is_detected(collection, tmp_path, field):
    catalog, _ = collection
    entry = catalog["entries"][0]
    entry[field] = "0" * 64 if field.endswith("sha256") else "a-substitution"
    catalog["entries"].sort(key=lambda e: (e["pack_id"], e["version"]))
    result = commons.verify_mission_pack_catalog(rehash(catalog), tmp_path)
    assert result and "does not match envelope" in " ".join(result)


@pytest.mark.parametrize("raw", [b'{"PRIVATE":1,"PRIVATE":2}', b'{"PRIVATE":NaN}', b"[]", b"null", b"\xff"])
def test_strict_catalog_cli_diagnostics_omit_input_content_and_path(tmp_path, capsys, raw):
    path = tmp_path / "PRIVATE.json"
    path.write_bytes(raw)
    assert main(["catalog-verify", str(path)]) == 2
    assert "PRIVATE" not in capsys.readouterr().err


@pytest.mark.parametrize("raw", [b'{"PRIVATE":1,"PRIVATE":2}', b'{"PRIVATE":NaN}', b"[]", b"null", b"\xff",
                               b'{"payload":"PRIVATE path"}'])
def test_malformed_referenced_file_fails_without_metadata_crash(collection, tmp_path, raw):
    catalog, paths = collection
    paths[1].write_bytes(raw)
    result = commons.verify_mission_pack_catalog(catalog, tmp_path)
    assert result and "PRIVATE" not in " ".join(result)
    with pytest.raises(ValueError) as error:
        commons.build_mission_pack_catalog(paths)
    assert "PRIVATE" not in str(error.value)


def test_captured_envelopes_are_not_reopened_for_metadata(collection, tmp_path, monkeypatch):
    catalog, _ = collection
    original = commons.read_regular_bytes
    calls = []

    def capture(path, maximum):
        raw = original(path, maximum)
        calls.append(path)
        path.write_bytes(b"PRIVATE replacement")
        return raw

    monkeypatch.setattr(commons, "read_regular_bytes", capture)
    assert commons.verify_mission_pack_catalog(catalog, tmp_path) == ()
    assert len(calls) == len(set(calls)) == 2


def test_mapping_is_detached_before_referenced_file_access(collection, tmp_path, monkeypatch):
    catalog, _ = collection
    original = commons.read_regular_bytes

    def mutate(path, maximum):
        catalog["entries"][1]["name"] = "PRIVATE changed after admission"
        return original(path, maximum)

    monkeypatch.setattr(commons, "read_regular_bytes", mutate)
    assert commons.verify_mission_pack_catalog(catalog, tmp_path) == ()


@pytest.mark.parametrize("remaining", [0, 1, 50])
def test_aggregate_budget_caps_reads_and_stops_traversal(collection, tmp_path, monkeypatch, remaining):
    catalog, paths = collection
    first = tmp_path / catalog["entries"][0]["envelope_file"]
    monkeypatch.setattr(commons, "MAX_CATALOG_ENVELOPE_BYTES", first.stat().st_size + remaining)
    original = commons.read_regular_bytes
    calls = []

    def capture(path, maximum):
        calls.append(maximum)
        return original(path, maximum)

    monkeypatch.setattr(commons, "read_regular_bytes", capture)
    assert commons.verify_mission_pack_catalog(catalog, tmp_path)
    assert calls == [first.stat().st_size + remaining] + ([remaining] if remaining else [])
    calls.clear()
    # Builder has the same budget even though it accepts paths from different directories.
    with pytest.raises(ValueError):
        commons.build_mission_pack_catalog(list(reversed(paths)))
    assert calls == [first.stat().st_size + remaining] + ([remaining] if remaining else [])


def test_count_and_filename_admission_precedes_builder_reads(collection, monkeypatch):
    _, paths = collection
    no_reads(monkeypatch)
    for sources in ([], paths * 51, [paths[0], paths[0]], [paths[0], paths[0].with_name("CON.json")], "a.json"):
        with pytest.raises(ValueError):
            commons.build_mission_pack_catalog(sources)


def test_reader_and_builder_enforce_their_own_byte_limits(collection, tmp_path, monkeypatch):
    catalog, paths = collection
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(catalog))
    monkeypatch.setattr(commons, "MAX_CATALOG_BYTES", 100)
    with pytest.raises(ValueError, match="bounded strict JSON"):
        commons.read_mission_pack_catalog(path)
    with pytest.raises(ValueError, match="bounded plain JSON"):
        commons.build_mission_pack_catalog(paths)
    monkeypatch.setattr(commons, "MAX_ENVELOPE_BYTES", 100)
    with pytest.raises(ValueError, match="bounded strict JSON"):
        commons.build_mission_pack_catalog(paths)


@pytest.mark.parametrize("target", ["catalog", "envelope"])
def test_final_symlinks_are_rejected(collection, tmp_path, target):
    catalog, paths = collection
    if target == "envelope":
        path = paths[1]
        saved = path.with_suffix(".saved")
        path.rename(saved)
    else:
        saved, path = tmp_path / "saved", tmp_path / "catalog.json"
        saved.write_text(json.dumps(catalog))
    try:
        path.symlink_to(saved)
    except OSError:
        pytest.skip("symlink creation unavailable")
    if target == "envelope":
        assert commons.verify_mission_pack_catalog(catalog, tmp_path)
        with pytest.raises(ValueError):
            commons.build_mission_pack_catalog(paths)
    else:
        with pytest.raises(ValueError):
            commons.read_mission_pack_catalog(path)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX only")
@pytest.mark.parametrize("target", ["catalog", "envelope"])
def test_catalog_fifo_never_waits_for_a_writer(collection, tmp_path, target):
    catalog, paths = collection
    path = tmp_path / "catalog.json"
    if target == "catalog":
        os.mkfifo(path)
    else:
        path.write_text(json.dumps(catalog))
        paths[1].unlink()
        os.mkfifo(paths[1])
    result = subprocess.run([sys.executable, "-c",
                             "from dspy_security_bench.mission.cli import main;import sys;sys.exit(main(sys.argv[1:]))",
                             "catalog-verify", str(path)], capture_output=True, text=True, timeout=5)
    assert result.returncode == 2


@pytest.mark.parametrize("target", ["catalog", "envelope"])
def test_duplicate_member_cannot_hide_an_otherwise_valid_document(collection, tmp_path, target):
    catalog, paths = collection
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(catalog))
    assert main(["catalog-verify", str(path)]) == 0
    changed = path if target == "catalog" else paths[1]
    before = json.loads(changed.read_text())
    raw = '{"schema_version":1,' + changed.read_text()[1:]
    assert json.loads(raw) == before  # The former permissive parser discarded the ambiguity.
    changed.write_text(raw)
    assert main(["catalog-verify", str(path)]) == 2


def test_unreviewed_status_cannot_be_promoted_by_rehashing(collection, tmp_path, monkeypatch):
    catalog, _ = collection
    catalog["entries"][0]["review_status"] = "approved"
    no_reads(monkeypatch)
    assert commons.verify_mission_pack_catalog(rehash(catalog), tmp_path)


def test_editor_schema_is_not_a_signature_or_metadata_verifier(collection, tmp_path):
    from jsonschema import Draft202012Validator
    catalog, _ = collection
    schema = json.loads(files("dspy_security_bench").joinpath("schemas/mission-pack-catalog.schema.json").read_text())
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    validator.validate(catalog)
    for value in ([], None, "", " ", "x" * 20_001):
        malformed = copy.deepcopy(catalog)
        malformed["entries"][0]["name"] = value
        assert list(validator.iter_errors(malformed))
    catalog["entries"][0]["name"] = "Schema-valid but unbound metadata"
    validator.validate(rehash(catalog))
    assert commons.verify_mission_pack_catalog(catalog, tmp_path)


@pytest.mark.parametrize("root", [None, [], "PRIVATE-nonexistent"])
def test_bad_root_is_a_safe_nonpass(collection, root):
    catalog, _ = collection
    result = commons.verify_mission_pack_catalog(catalog, root)
    assert result == ("MissionPack catalog root must be an ordinary local directory",)


def test_catalog_root_link_is_rejected_before_referenced_reads(collection, tmp_path, monkeypatch):
    catalog, _ = collection
    alias = tmp_path / "root-alias"
    try:
        alias.symlink_to(tmp_path, target_is_directory=True)
    except OSError:
        pytest.skip("symlink creation unavailable")
    no_reads(monkeypatch)
    assert commons.verify_mission_pack_catalog(catalog, alias)


def test_catalog_file_capture_is_reused_after_replacement(collection, tmp_path, monkeypatch):
    catalog, _ = collection
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(catalog))
    original = commons.read_json_object
    calls = []

    def capture(source, maximum):
        calls.append((source, maximum))
        payload = original(source, maximum)
        path.write_text("PRIVATE replacement")
        return payload

    monkeypatch.setattr(commons, "read_json_object", capture)
    assert main(["catalog-verify", str(path)]) == 0
    assert calls == [(path, commons.MAX_CATALOG_BYTES)]


def test_rehashed_invalid_signature_never_reaches_metadata_extraction(collection, tmp_path, monkeypatch):
    catalog, _ = collection
    entry = catalog["entries"][0]
    path = tmp_path / entry["envelope_file"]
    envelope = json.loads(path.read_text())
    envelope["signature_base64"] = base64.b64encode(bytes(64)).decode()
    envelope["envelope_sha256"] = canonical_sha256({k: v for k, v in envelope.items() if k != "envelope_sha256"})
    path.write_text(json.dumps(envelope))
    entry["envelope_sha256"] = envelope["envelope_sha256"]
    monkeypatch.setattr(commons, "_catalog_metadata", lambda *a: pytest.fail("invalid signature reached metadata"))
    errors = commons.verify_mission_pack_catalog(rehash(catalog), tmp_path)
    assert errors == ("catalog entry 0: MissionPack Ed25519 signature is invalid",)
    with pytest.raises(ValueError, match="signature is invalid"):
        commons.build_mission_pack_catalog([path])


def test_entry_count_limit_is_enforced_without_opening_any_envelope(collection, tmp_path, monkeypatch):
    catalog, paths = collection
    monkeypatch.setattr(commons, "MAX_CATALOG_ENTRIES", 1)
    no_reads(monkeypatch)
    assert commons.verify_mission_pack_catalog(catalog, tmp_path) == ("MissionPack catalog requires 1 to 1 entries",)
    with pytest.raises(ValueError, match="1 to 1"):
        commons.build_mission_pack_catalog(paths)


def test_cli_bounds_formatted_output_before_touching_destination(collection, tmp_path, monkeypatch, capsys):
    catalog, paths = collection
    compact = len(json.dumps(catalog, ensure_ascii=False, separators=(",", ":")).encode())
    formatted = len((json.dumps(catalog, indent=2, sort_keys=True) + "\n").encode())
    assert compact + 1 < formatted
    monkeypatch.setattr(commons, "MAX_CATALOG_BYTES", compact + 1)
    assert commons.build_mission_pack_catalog(paths) == catalog
    output = tmp_path / "keep.json"
    output.write_bytes(b"KEEP existing destination")
    assert main(["catalog-build", *map(str, paths), "--out", str(output)]) == 2
    assert "formatted JSON output exceeds" in capsys.readouterr().err
    assert output.read_bytes() == b"KEEP existing destination"
    missing = tmp_path / "not-created" / "catalog.json"
    assert main(["catalog-build", *map(str, paths), "--out", str(missing)]) == 2
    assert not missing.parent.exists()
