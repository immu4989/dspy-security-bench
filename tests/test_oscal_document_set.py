"""Owner-pinned offline import checks, distinct from full OSCAL conformance."""

import base64
import copy
import hashlib
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

from dspy_security_bench.processio import BoundedProcessError
from scripts import build_oscal_document_set_fixture as builder
from scripts import validate_oscal_document_set as reviewer


def encoded(value):
    return (json.dumps(value, sort_keys=True) + "\n").encode()


def repin(path, manifest):
    raw = encoded(manifest)
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def status(report, check):
    return next(item["status"] for item in report["checks"] if item["id"] == check)


@pytest.fixture
def sample(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    entries = {}
    for i, role in enumerate(reviewer.ROLES):
        document = {reviewer.ROOT_KEYS[role]: {
            "uuid": f"00000000-0000-4000-8000-{i:012d}", "metadata": {"oscal-version": "1.2.2"},
        }}
        payload = document[reviewer.ROOT_KEYS[role]]
        if role == "assessment-results":
            payload["import-ap"] = {"href": "assessment-plan.json"}
        elif role in ("assessment-plan", "poam"):
            payload["import-ssp"] = {"href": "system-security-plan.json"}
        raw = encoded(document)
        name = role + ".json"
        (root / name).write_bytes(raw)
        entries[role] = {"file": name, "sha256": hashlib.sha256(raw).hexdigest(),
                         "uri": "https://example.test/documents/" + name}
    manifest = {"document_set_version": 1, "oscal_version": "1.2.2", "documents": entries}
    path = root / "manifest.json"
    pin = repin(path, manifest)
    # Unit tests isolate intake and bindings. Official integration below uses
    # real unmodified NIST schemas and genuine full-schema-valid fixtures.
    monkeypatch.setattr(reviewer, "validate_document", lambda *a: {"valid": True})
    return path, manifest, pin


def review(sample):
    path, _, pin = sample
    return reviewer.review_document_set(path, pin, path.parent / "schemas")


def mutate_document(sample, role, mutate):
    path, manifest, _ = sample
    entry = manifest["documents"][role]
    target = path.parent / entry["file"]
    document = json.loads(target.read_bytes())
    mutate(document[reviewer.ROOT_KEYS[role]])
    raw = encoded(document)
    target.write_bytes(raw)
    entry["sha256"] = hashlib.sha256(raw).hexdigest()
    return path, manifest, repin(path, manifest)


def test_matching_set_and_explicit_limits(sample):
    report = review(sample)
    assert report["gate_passed"] and report["exit_code"] == 0
    assert report["manifest_sha256"] == sample[2]
    assert all(check["status"] == "pass" for check in report["checks"])
    assert "ssp-imported-profile-and-catalog" in report["not_checked"]
    assert "authorization" in report["notice"]


def test_optional_poam_absent_is_not_claimed_checked(sample):
    path, manifest, _ = sample
    del manifest["documents"]["poam"]
    report = review((path, manifest, repin(path, manifest)))
    assert report["exit_code"] == 0
    assert all("poam" not in check["id"] for check in report["checks"])


@pytest.mark.parametrize("expected", ["0" * 64, "A" * 64, "short", None, True, 1])
def test_missing_or_incorrect_owner_pin_stops_before_documents(sample, monkeypatch, expected):
    path, manifest, _ = sample
    original = reviewer.read_regular_bytes

    def only_manifest(target, maximum):
        assert target == path
        return original(target, maximum)

    monkeypatch.setattr(reviewer, "read_regular_bytes", only_manifest)
    assert review((path, manifest, expected))["exit_code"] == 2


@pytest.mark.parametrize("change", [
    lambda m: m.update(document_set_version=True),
    lambda m: m.update(oscal_version="1.2.3"),
    lambda m: m.update(PRIVATE="extra"),
    lambda m: m["documents"].pop("assessment-plan"),
    lambda m: m["documents"].update(PRIVATE={}),
    lambda m: m["documents"]["assessment-plan"].update(sha256="A" * 64),
    lambda m: m["documents"]["assessment-plan"].update(file="../PRIVATE.json"),
    lambda m: m["documents"]["assessment-plan"].update(file="/PRIVATE.json"),
    lambda m: m["documents"]["assessment-plan"].update(file="sub/PRIVATE.json"),
    lambda m: m["documents"]["assessment-plan"].update(file="C:\\PRIVATE.json"),
    lambda m: m["documents"]["assessment-plan"].update(file="con.json"),
    lambda m: m["documents"]["assessment-plan"].update(file="manifest.json"),
    lambda m: m["documents"]["assessment-plan"].update(file="assessment-results.json"),
    lambda m: m["documents"]["assessment-plan"].update(uri=m["documents"]["assessment-results"]["uri"]),
    lambda m: m["documents"]["assessment-plan"].update(uri="https://PRIVATE@host.test/ap.json"),
    lambda m: m["documents"]["assessment-plan"].update(uri="https://host.test:999999/ap.json"),
    lambda m: m["documents"]["assessment-plan"].update(uri="urn:uuid:PRIVATE"),
])
def test_invalid_binding_inventory_rejected_before_open(sample, monkeypatch, change):
    path, manifest, _ = sample
    change(manifest)
    pin = repin(path, manifest)
    original = reviewer.read_regular_bytes

    def only_manifest(target, maximum):
        assert target == path
        return original(target, maximum)

    monkeypatch.setattr(reviewer, "read_regular_bytes", only_manifest)
    report = review((path, manifest, pin))
    assert report["exit_code"] == 2
    assert "PRIVATE" not in json.dumps(report)


@pytest.mark.parametrize("which", ["manifest", "document"])
@pytest.mark.parametrize("raw", [b'{"PRIVATE":0,"PRIVATE":1}', b'{"PRIVATE":NaN}', b'[]', b'{"PRIVATE":"\\ud800"}'])
def test_rehashed_ambiguous_json_never_reaches_engine(sample, monkeypatch, which, raw):
    path, manifest, _ = sample
    if which == "manifest":
        path.write_bytes(raw)
        pin = hashlib.sha256(raw).hexdigest()
    else:
        entry = manifest["documents"]["assessment-plan"]
        (path.parent / entry["file"]).write_bytes(raw)
        entry["sha256"] = hashlib.sha256(raw).hexdigest()
        pin = repin(path, manifest)
    monkeypatch.setattr(reviewer, "validate_document", lambda *a: pytest.fail("invalid input reached engine"))
    assert review((path, manifest, pin))["exit_code"] == 2


@pytest.mark.parametrize("which", ["manifest", "document"])
def test_byte_budgets(sample, monkeypatch, which):
    monkeypatch.setattr(reviewer, "MAX_MANIFEST_BYTES" if which == "manifest" else "MAX_DOCUMENT_BYTES", 10)
    assert review(sample)["exit_code"] == 2


def test_replaced_document_rejected_without_repin(sample):
    path, _, _ = sample
    (path.parent / "assessment-plan.json").write_bytes(b'{"PRIVATE":"swapped"}')
    assert review(sample)["exit_code"] == 2


@pytest.mark.parametrize("target", ["manifest.json", "assessment-plan.json"])
def test_final_symlink_rejected(sample, target):
    path, _, _ = sample
    original = path.parent / target
    retained = path.parent / "retained.json"
    original.rename(retained)
    try:
        original.symlink_to(retained)
    except OSError:
        pytest.skip("symlink creation not available")
    assert review(sample)["exit_code"] == 2


def test_directory_symlink_rejected(sample, tmp_path):
    path, manifest, pin = sample
    linked = tmp_path / "linked"
    try:
        linked.symlink_to(path.parent, target_is_directory=True)
    except OSError:
        pytest.skip("symlink creation not available")
    assert review((linked / path.name, manifest, pin))["exit_code"] == 2


def test_originals_captured_once_and_reused_after_mutation(sample, monkeypatch):
    path, manifest, _ = sample
    original = reviewer.read_regular_bytes
    reads = Counter()
    snapshots = []

    def capture_then_mutate(target, maximum):
        reads[target.name] += 1
        raw = original(target, maximum)
        target.write_bytes(b'{"PRIVATE":"changed after capture"}')
        return raw

    def check_copy(target, schema, role):
        assert target.parent != path.parent
        assert hashlib.sha256(target.read_bytes()).hexdigest() == manifest["documents"][role]["sha256"]
        assert schema.name == reviewer.SCHEMA_FILES[role]
        snapshots.append(target)
        return {"valid": True}

    monkeypatch.setattr(reviewer, "read_regular_bytes", capture_then_mutate)
    monkeypatch.setattr(reviewer, "validate_document", check_copy)
    assert review(sample)["exit_code"] == 0
    assert len(reads) == 5 and set(reads.values()) == {1}
    assert len(snapshots) == 4 and all(not target.exists() for target in snapshots)


@pytest.mark.parametrize("role,field", [("assessment-results", "import-ap"), ("assessment-plan", "import-ssp"), ("poam", "import-ssp")])
def test_wrong_import_detected_even_with_consistently_rehashed_files(sample, role, field):
    changed = mutate_document(sample, role, lambda root: root[field].update(href="https://PRIVATE.test/wrong.json"))
    report = review(changed)
    assert report["exit_code"] == 1 and not report["gate_passed"]
    assert status(report, role + ":" + field) == "fail"
    assert "PRIVATE" not in json.dumps(report)


@pytest.mark.parametrize("href", ["#resource-uuid", "urn:uuid:PRIVATE", "file:///PRIVATE", "//host.test/ap.json",
                                  "https://host.test/ap.json?PRIVATE=1", "https://host.test/ap.json#PRIVATE", "ap%2ejson", ""])
def test_unsupported_reference_is_not_silent_success(sample, href):
    changed = mutate_document(sample, "assessment-results", lambda root: root["import-ap"].update(href=href))
    report = review(changed)
    assert report["exit_code"] == 2
    assert status(report, "assessment-results:import-ap") == "unsupported"


@pytest.mark.parametrize("href", ["assessment-plan.json", "./assessment-plan.json", "../documents/assessment-plan.json",
                                  "/documents/assessment-plan.json", "https://example.test/documents/assessment-plan.json"])
def test_relative_references_resolve_against_logical_uri_not_local_path(sample, href):
    changed = mutate_document(sample, "assessment-results", lambda root: root["import-ap"].update(href=href))
    assert review(changed)["exit_code"] == 0


def test_model_version_must_match_pin(sample):
    changed = mutate_document(sample, "assessment-plan", lambda root: root["metadata"].update({"oscal-version": "1.2.3"}))
    assert status(review(changed), "model-versions") == "fail"


def test_root_uuid_identity_is_distinct_case_insensitively(sample):
    uuid = "ABCDEF00-0000-4000-8000-000000000001"
    changed = mutate_document(sample, "assessment-plan", lambda root: root.update(uuid=uuid))
    changed = mutate_document(changed, "system-security-plan", lambda root: root.update(uuid=uuid.lower()))
    assert status(review(changed), "distinct-document-uuids") == "fail"


@pytest.mark.parametrize("error", [None, ValueError("PRIVATE runtime"), OSError("PRIVATE file"), BoundedProcessError("PRIVATE timeout")])
def test_schema_failure_and_runtime_unavailability_do_not_check_links(sample, monkeypatch, error):
    def fail(*args):
        if error:
            raise error
        return {"valid": False}

    monkeypatch.setattr(reviewer, "validate_document", fail)
    report = review(sample)
    assert report["exit_code"] == (2 if error else 1)
    assert status(report, "import-bindings") == "not_evaluated"
    assert "PRIVATE" not in json.dumps(report)


def test_unavailable_schema_takes_precedence_over_failed_assertion(sample, monkeypatch):
    def mixed(document, schema, role):
        if role == "assessment-plan":
            raise ValueError("PRIVATE missing engine")
        return {"valid": False}

    monkeypatch.setattr(reviewer, "validate_document", mixed)
    report = review(sample)
    assert report["exit_code"] == 2
    assert status(report, "schema:assessment-results") == "fail"
    assert status(report, "schema:assessment-plan") == "unavailable"
    assert status(report, "import-bindings") == "not_evaluated"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX only")
def test_document_fifo_does_not_wait_for_writer(sample):
    path, _, pin = sample
    target = path.parent / "assessment-plan.json"
    target.unlink()
    os.mkfifo(target)
    process = subprocess.run([
        sys.executable, str(Path(reviewer.__file__).resolve()), "--manifest", str(path),
        "--expected-manifest-sha256", pin, "--schema-dir", str(path.parent),
    ], capture_output=True, timeout=5, check=False)
    assert process.returncode == 2
    assert not json.loads(process.stdout)["gate_passed"]


def test_cli_json_and_private_workspace_failure(sample, monkeypatch, capsys):
    path, _, pin = sample
    args = ["--manifest", str(path), "--expected-manifest-sha256", pin, "--schema-dir", str(path.parent)]
    assert reviewer.main(args) == 0
    assert json.loads(capsys.readouterr().out)["gate_passed"]

    def fail(*a, **k):
        raise OSError("PRIVATE temporary directory")

    monkeypatch.setattr(reviewer.tempfile, "TemporaryDirectory", fail)
    assert reviewer.main(args) == 2
    raw = capsys.readouterr().out
    assert not json.loads(raw)["gate_passed"] and "PRIVATE" not in raw
    assert json.loads(raw)["not_checked"] == reviewer.UNCHECKED


def test_official_linked_fixture_and_negative_controls(tmp_path):
    schema_dir = os.environ.get("DSB_OSCAL_SCHEMA_DIR")
    pack = os.environ.get("DSB_OSCAL_FIXTURE_DIR")
    if not schema_dir or not pack:
        if os.environ.get("DSB_REQUIRE_OSCAL_SCHEMAS") == "1":
            pytest.fail("mandatory OSCAL integration fixtures are missing")
        pytest.skip("official schemas and generated FederalProof fixture are required")
    output = tmp_path.resolve() / "linked-fixture"
    pin = builder.build_fixture(Path(pack), output)
    path = output / "manifest.json"
    manifest = json.loads(path.read_bytes())
    report = reviewer.review_document_set(path, pin, Path(schema_dir))
    assert report["exit_code"] == 0, report
    original = (path, manifest, pin)
    changed = mutate_document(original, "assessment-plan", lambda root: root["import-ssp"].update(href="different-ssp.json"))
    report = reviewer.review_document_set(changed[0], changed[2], Path(schema_dir))
    assert report["exit_code"] == 1 and status(report, "assessment-plan:import-ssp") == "fail"
    # A schema-invalid AP cannot be hidden by otherwise matching import links.
    changed = mutate_document(changed, "assessment-plan", lambda root: root["metadata"].update({"last-modified": "2026-02-30T00:00:00Z"}))
    report = reviewer.review_document_set(changed[0], changed[2], Path(schema_dir))
    assert report["exit_code"] == 1 and status(report, "schema:assessment-plan") == "fail"
    failure = next(check for check in report["checks"] if check["id"] == "schema:assessment-plan")
    # The official date-time definition has both a pattern and a format; either
    # can be the first assertion reported, without weakening either constraint.
    assert failure["assertion"]["keyword"] in {"pattern", "format"}
    assert failure["assertion"]["schema_path"].startswith("#/")
    changed = mutate_document(changed, "system-security-plan", lambda root: root.update(uuid="not-a-uuid"))
    report = reviewer.review_document_set(changed[0], changed[2], Path(schema_dir))
    assert report["exit_code"] == 1 and status(report, "schema:system-security-plan") == "fail"
    # Repeat generation is byte-deterministic and refuses an existing destination.
    assert builder.build_fixture(Path(pack), tmp_path.resolve() / "second") == pin
    with pytest.raises(ValueError, match="already exists"):
        builder.build_fixture(Path(pack), output)


@pytest.fixture
def resource():
    raw = b'{"synthetic":"strict JSON target bytes"}\n'
    identifier = "a7584118-3d2d-46c8-b388-df747309c0fa"
    item = {"uuid": identifier, "rlinks": [{
        "href": "plan.json", "media-type": "application/oscal+json",
        "hashes": [{"algorithm": "SHA-256", "value": hashlib.sha256(raw).hexdigest()}],
    }], "base64": {"filename": "PRIVATE", "media-type": "application/json",
                  "value": base64.b64encode(raw).decode("ascii")}}
    return raw, identifier, item


def check_resource(resource):
    raw, identifier, item = resource
    return reviewer._check_import("#" + identifier, "https://example.test/review/results.json",
                                  {"back-matter": {"resources": [item]}},
                                  "https://example.test/review/plan.json", raw)


def test_local_resource_checks_link_hash_and_embedded_bytes_without_mutation(resource):
    before = copy.deepcopy(resource)
    result = check_resource(resource)
    assert result == {"method": "local-back-matter", "status": "pass",
                      "representations_checked": 2, "representations_not_checked": 0}
    assert resource == before
    assert "PRIVATE" not in json.dumps(result)


@pytest.mark.parametrize("media", [None, "application/json", "application/oscal+json",
                                   "APPLICATION/JSON", "application/json; charset=utf-8"])
def test_json_representation_selection_is_not_case_sensitive(resource, media):
    item = resource[2]
    for representation in (item["rlinks"][0], item["base64"]):
        if media is None:
            representation.pop("media-type")
        else:
            representation["media-type"] = media
    assert check_resource(resource)["status"] == "pass"


def test_other_formats_are_explicitly_unchecked_not_decoded_or_retrieved(resource):
    item = resource[2]
    item["rlinks"].append({"href": "file:///PRIVATE/never-read", "media-type": "application/pdf"})
    item["base64"].update({"media-type": "application/xml", "value": "not-base64"})
    result = check_resource(resource)
    assert result["status"] == "pass"
    assert result["representations_checked"] == 1 and result["representations_not_checked"] == 2
    assert "PRIVATE" not in json.dumps(result)


@pytest.mark.parametrize("algorithm", list(reviewer.HASH_ALGORITHMS))
def test_supported_hash_algorithms_bind_exact_target_bytes(resource, algorithm):
    raw, _, item = resource
    digest = hashlib.new(reviewer.HASH_ALGORITHMS[algorithm], raw).hexdigest().upper()
    item["rlinks"][0]["hashes"] = [{"algorithm": algorithm, "value": digest}]
    assert check_resource(resource)["status"] == "pass"
    item["rlinks"][0]["hashes"][0]["value"] = "0" * len(digest)
    result = check_resource(resource)
    assert result["status"] == "fail" and result["reason"] == "resource-hash-mismatch"


def test_repeated_hash_declarations_do_not_repeat_large_target_hashing(resource, monkeypatch):
    raw, _, item = resource
    hashes = [{"algorithm": name, "value": hashlib.new(algorithm, raw).hexdigest()}
              for name, algorithm in reviewer.HASH_ALGORITHMS.items()]
    item["rlinks"] = [{"href": "./" * i + "plan.json", "hashes": hashes} for i in range(32)]
    calls = Counter()
    original = reviewer.hashlib.new

    def tracked(algorithm, data):
        calls[algorithm] += 1
        return original(algorithm, data)

    monkeypatch.setattr(reviewer.hashlib, "new", tracked)
    result = check_resource(resource)
    assert result["status"] == "pass" and result["representations_checked"] == 33
    assert len(calls) == 8 and set(calls.values()) == {1}


@pytest.mark.parametrize("mutate,expected,reason", [
    (lambda r: r.pop("rlinks"), "unsupported", "json-resource-link-required"),
    (lambda r: r["rlinks"][0].update({"media-type": "application/pdf"}), "unsupported", "json-resource-link-required"),
    (lambda r: r["rlinks"][0].update(href="#nested"), "unsupported", "resource-link-form"),
    (lambda r: r["rlinks"][0].update(href="file:///PRIVATE"), "unsupported", "resource-link-form"),
    (lambda r: r["rlinks"][0].update(href="wrong.json"), "fail", "resource-uri-mismatch"),
    (lambda r: r["rlinks"].append({"href": "other.json"}), "unsupported", "ambiguous-resource-locations"),
    (lambda r: r["rlinks"][0]["hashes"][0].update(algorithm="PRIVATE"), "unsupported", "hash-algorithm"),
    (lambda r: r["rlinks"][0]["hashes"].append(r["rlinks"][0]["hashes"][0]), "fail", "duplicate-resource-hash-algorithm"),
    (lambda r: r["rlinks"][0]["hashes"][0].update(value="not-hex"), "fail", "resource-hash-mismatch"),
    (lambda r: r["base64"].update(value="A"), "fail", "embedded-base64-invalid"),
    (lambda r: r["base64"].update(value="{}"), "fail", "embedded-base64-invalid"),
    (lambda r: r["base64"].update(value="é"), "fail", "embedded-base64-invalid"),
    (lambda r: r["base64"].update(value="e31="), "fail", "embedded-base64-noncanonical"),
    (lambda r: r["base64"].update(value="e30="), "fail", "embedded-content-mismatch"),
])
def test_back_matter_errors_never_become_a_passing_import(resource, mutate, expected, reason):
    mutate(resource[2])
    result = check_resource(resource)
    assert result["status"] == expected and result["reason"] == reason
    assert "PRIVATE" not in json.dumps(result)


def test_embedded_byte_budget_checked_before_decode(resource, monkeypatch):
    monkeypatch.setattr(reviewer, "MAX_DOCUMENT_BYTES", 1)
    monkeypatch.setattr(reviewer.base64, "b64decode", lambda *a, **k: pytest.fail("oversized attachment reached decoder"))
    assert check_resource(resource)["reason"] == "embedded-byte-limit"


def test_embedded_identity_is_exact_bytes_not_semantic_json_equality(resource):
    resource[2]["base64"]["value"] = base64.b64encode(resource[0] + b"\n").decode("ascii")
    assert check_resource(resource)["reason"] == "embedded-content-mismatch"


def test_decoded_budget_also_checked(resource, monkeypatch):
    resource[2]["base64"]["value"] = "e30="
    monkeypatch.setattr(reviewer, "MAX_DOCUMENT_BYTES", 1)
    assert check_resource(resource)["reason"] == "embedded-byte-limit"


def test_resource_identity_is_unique_case_insensitively_and_source_local(resource):
    raw, identifier, item = resource
    duplicate = copy.deepcopy(item)
    duplicate["uuid"] = identifier.upper()
    root = {"back-matter": {"resources": [item, duplicate]}}
    args = ("#" + identifier.upper(), "https://example.test/review/results.json", root,
            "https://example.test/review/plan.json", raw)
    assert reviewer._check_import(*args)["reason"] == "ambiguous-resource-uuid"
    root["back-matter"]["resources"].pop()
    assert reviewer._check_import(*args)["status"] == "pass"
    root["back-matter"]["resources"].clear()
    assert reviewer._check_import(*args)["reason"] == "resource-not-local"


@pytest.mark.parametrize("mutation,expected,reason", [
    ("valid", 0, None), ("filename", 0, None), ("hash", 1, "resource-hash-mismatch"),
    ("base64", 1, "embedded-base64-invalid"), ("noncanonical", 1, "embedded-base64-noncanonical"),
    ("different-copy", 1, "embedded-content-mismatch"), ("duplicate", 1, "ambiguous-resource-uuid"),
    ("alternate", 2, "ambiguous-resource-locations"), ("algorithm", 2, "hash-algorithm"),
    ("inline-only", 2, "json-resource-link-required"),
])
def test_official_back_matter_positive_and_negative_controls(tmp_path, mutation, expected, reason):
    schema_dir = os.environ.get("DSB_OSCAL_SCHEMA_DIR")
    pack = os.environ.get("DSB_OSCAL_FIXTURE_DIR")
    if not schema_dir or not pack:
        if os.environ.get("DSB_REQUIRE_OSCAL_SCHEMAS") == "1":
            pytest.fail("mandatory OSCAL integration fixtures are missing")
        pytest.skip("official schemas and generated FederalProof fixture are required")
    output = tmp_path.resolve() / "back-matter-set"
    before = {item.name: item.read_bytes() for item in Path(pack).iterdir() if item.is_file()}
    pin = builder.build_fixture(Path(pack), output, back_matter=True)
    path = output / "manifest.json"
    manifest = json.loads(path.read_bytes())

    def mutate(root):
        resources = root["back-matter"]["resources"]
        item = next(item for item in resources if item["uuid"] == root["import-ap"]["href"][1:])
        if mutation == "filename":
            item["base64"]["filename"] = "con"  # Valid token, unsafe Windows file name; never used as a path.
        elif mutation == "hash":
            item["rlinks"][0]["hashes"][0]["value"] = "0" * 64
        elif mutation == "base64":
            item["base64"]["value"] = "A"  # Passes schema pattern, but cannot be decoded.
        elif mutation == "noncanonical":
            item["base64"]["value"] = "e31="  # Decodable, but nonzero padding bits.
        elif mutation == "different-copy":
            item["base64"]["value"] = "e30="  # Valid encoding, different bytes.
        elif mutation == "duplicate":
            resources.append(copy.deepcopy(item))
        elif mutation == "alternate":
            item["rlinks"].append({"href": "https://other.example.test/PRIVATE.json", "media-type": "APPLICATION/JSON"})
        elif mutation == "algorithm":
            item["rlinks"][0]["hashes"][0]["algorithm"] = "PRIVATE"
        elif mutation == "inline-only":
            del item["rlinks"]

    if mutation != "valid":
        _, _, pin = mutate_document((path, manifest, pin), "assessment-results", mutate)
    report = reviewer.review_document_set(path, pin, Path(schema_dir))
    assert report["exit_code"] == expected, report
    assert report["binding_profile"] == reviewer.BINDING_PROFILE
    assert all(check["status"] == "pass" for check in report["checks"] if check["id"].startswith("schema:"))
    check = next(check for check in report["checks"] if check["id"] == "assessment-results:import-ap")
    if reason:
        assert check["reason"] == reason
    else:
        assert check["status"] == "pass" and check["representations_checked"] == 2
    assert "PRIVATE" not in json.dumps(report)
    assert before == {item.name: item.read_bytes() for item in Path(pack).iterdir() if item.is_file()}
    # Independent re-generation is deterministic; original pack remains intact.
    if mutation == "valid":
        assert builder.build_fixture(Path(pack), tmp_path.resolve() / "second", back_matter=True) == pin
