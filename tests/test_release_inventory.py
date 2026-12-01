"""Release archive identity, scanner failure boundaries, and credential isolation."""

import copy
import hashlib
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest
import yaml

from dspy_security_bench.processio import BoundedProcessError
from scripts import release_inventory as inventory

VERSION = "0.19.0"
COMMIT = "a" * 40
ROOT = Path(__file__).resolve().parents[1]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def sbom(archive, kind, version=VERSION):
    root_id = "SPDXRef-archive"
    return {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "creationInfo": {"creators": ["Tool: syft-" + inventory.SYFT_VERSION], "created": "2026-11-20T00:00:00Z"},
        "packages": [
            {"name": "dspy-security-bench-" + kind, "SPDXID": root_id, "primaryPackagePurpose": "FILE",
             "versionInfo": version, "checksums": [{"algorithm": "SHA256", "checksumValue": sha(archive)}]},
            {"name": "dspy-security-bench", "SPDXID": "SPDXRef-package", "versionInfo": version,
             "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                               "referenceLocator": "pkg:pypi/dspy-security-bench@" + version}]},
        ],
        "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                           "relatedSpdxElement": root_id}],
    }


@pytest.fixture
def sample(tmp_path):
    dist, evidence = tmp_path.resolve() / "dist", tmp_path.resolve() / "evidence"
    dist.mkdir()
    evidence.mkdir()
    (evidence / inventory.CONFIG_NAME).write_bytes(inventory.SCAN_CONFIG.read_bytes())
    for kind, suffix in (("wheel", "-py3-none-any.whl"), ("sdist", ".tar.gz")):
        raw = ("synthetic " + kind).encode()
        (dist / f"dspy_security_bench-{VERSION}{suffix}").write_bytes(raw)
        (evidence / f"dspy-security-bench-{VERSION}-{kind}.spdx.json").write_bytes(inventory._encoded(sbom(raw, kind)))
    return dist, evidence


def write_manifest(sample):
    manifest = inventory.build_manifest(*sample, VERSION, COMMIT)
    raw = inventory._encoded(manifest)
    (sample[1] / inventory.MANIFEST_NAME).write_bytes(raw)
    return sha(raw)


def test_exact_bindings_verify_and_do_not_claim_runtime_dependencies(sample):
    pin = write_manifest(sample)
    result = inventory.verify_manifest(*sample, VERSION, COMMIT, pin)
    assert result["distributions"]["wheel"]["cataloged_packages"] == 1
    assert result["distributions"]["sdist"]["inventory_scope"] == "sdist-archive"
    assert "resolved-installation-dependencies" in result["not_checked"]
    assert "complete-spdx-conformance" in result["not_checked"]


def test_crlf_config_is_not_normalized_to_match_reviewed_pin(sample):
    path = sample[1] / inventory.CONFIG_NAME
    path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
    with pytest.raises(ValueError, match="reviewed inventory profile"):
        inventory.build_manifest(*sample, VERSION, COMMIT)


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(spdxVersion="SPDX-3.0"),
    lambda d: d.update(dataLicense="PRIVATE"),
    lambda d: d.update(SPDXID="SPDXRef-other"),
    lambda d: d["creationInfo"].update(creators=["Tool: syft-latest"]),
    lambda d: d["creationInfo"].update(created="2026-02-30T00:00:00Z"),
    lambda d: d["creationInfo"].update(creators=[{}]),
    lambda d: d["packages"].pop(),  # Root-only inventory: the wheel was not inspected.
    lambda d: d["packages"].append(copy.deepcopy(d["packages"][0])),
    lambda d: d["packages"][0].update(SPDXID="SPDXRef-DOCUMENT"),
    lambda d: d["packages"][0].update(primaryPackagePurpose="APPLICATION"),
    lambda d: d["packages"][0].update(versionInfo="0.0.0"),
    lambda d: d["packages"][0]["checksums"][0].update(checksumValue="0" * 64),
    lambda d: d["packages"][0]["checksums"].append(d["packages"][0]["checksums"][0]),
    lambda d: d["packages"][1].update(versionInfo="0.0.0"),
    lambda d: d["packages"][1]["externalRefs"][0].update(referenceLocator="pkg:pypi/PRIVATE@0.19.0"),
    lambda d: d["relationships"][0].update(relatedSpdxElement="SPDXRef-package"),
    lambda d: d["relationships"].append(d["relationships"][0]),
    lambda d: d.update(documentDescribes=["SPDXRef-package"]),
    lambda d: d.update(packages=[False]),
    lambda d: d.update(files=[{"SPDXID": "SPDXRef-archive"}]),
    lambda d: d.update(snippets=[{"SPDXID": []}]),
])
def test_incorrect_inventory_bindings_are_rejected(sample, mutate):
    path = sample[1] / f"dspy-security-bench-{VERSION}-wheel.spdx.json"
    document = json.loads(path.read_bytes())
    mutate(document)
    path.write_bytes(inventory._encoded(document))
    with pytest.raises(ValueError):
        inventory.build_manifest(*sample, VERSION, COMMIT)


@pytest.mark.parametrize("raw", [b'{"PRIVATE":1,"PRIVATE":2}', b'{"PRIVATE":NaN}', b'[]', b'{"PRIVATE":"\\ud800"}'])
def test_ambiguous_inventory_json_is_rejected(sample, raw):
    (sample[1] / f"dspy-security-bench-{VERSION}-wheel.spdx.json").write_bytes(raw)
    with pytest.raises(ValueError):
        inventory.build_manifest(*sample, VERSION, COMMIT)


@pytest.mark.parametrize("expected", [None, "short", "A" * 64, "0" * 64])
def test_independent_pin_required_before_release_files_are_read(sample, monkeypatch, expected):
    write_manifest(sample)
    original = inventory.read_regular_bytes

    def only_manifest(path, maximum):
        assert path.name == inventory.MANIFEST_NAME
        return original(path, maximum)

    monkeypatch.setattr(inventory, "read_regular_bytes", only_manifest)
    with pytest.raises(ValueError):
        inventory.verify_manifest(*sample, VERSION, COMMIT, expected)


@pytest.mark.parametrize("mutate", [
    lambda m: m.update(evidence_version=True),
    lambda m: m.update(source_commit="b" * 40),
    lambda m: m["distributions"]["wheel"].update(cataloged_packages=True),
    lambda m: m["distributions"]["wheel"].update(file="../../PRIVATE"),
    lambda m: m.update(PRIVATE="unexpected"),
    lambda m: m.update(not_checked=[]),
])
def test_rehashed_manifest_metadata_changes_do_not_verify(sample, mutate):
    write_manifest(sample)
    path = sample[1] / inventory.MANIFEST_NAME
    manifest = json.loads(path.read_bytes())
    mutate(manifest)
    raw = inventory._encoded(manifest)
    path.write_bytes(raw)
    with pytest.raises(ValueError):
        inventory.verify_manifest(*sample, VERSION, COMMIT, sha(raw))


@pytest.mark.parametrize("which", ["archive", "sbom", "config", "extra"])
def test_replaced_release_inputs_or_extra_files_are_rejected(sample, which):
    pin = write_manifest(sample)
    dist, evidence = sample
    path = {"archive": dist / f"dspy_security_bench-{VERSION}.tar.gz",
            "sbom": evidence / f"dspy-security-bench-{VERSION}-sdist.spdx.json",
            "config": evidence / inventory.CONFIG_NAME, "extra": evidence / "PRIVATE.txt"}[which]
    path.write_bytes(b"PRIVATE replacement")
    with pytest.raises(ValueError):
        inventory.verify_manifest(*sample, VERSION, COMMIT, pin)


@pytest.mark.parametrize("limit", ["MAX_ARCHIVE_BYTES", "MAX_SBOM_BYTES", "MAX_MANIFEST_BYTES"])
def test_byte_limits(sample, monkeypatch, limit):
    monkeypatch.setattr(inventory, limit, 1)
    with pytest.raises(ValueError):
        inventory.build_manifest(*sample, VERSION, COMMIT)


def test_final_file_links_are_not_followed(sample):
    path = sample[1] / inventory.CONFIG_NAME
    saved = path.with_name("retained")
    path.rename(saved)
    try:
        path.symlink_to(saved)
    except OSError:
        pytest.skip("symlink creation unavailable")
    # Move the retained file outside the allowlisted evidence directory.
    outside = sample[0] / "retained"
    saved.rename(outside)
    path.unlink()
    path.symlink_to(outside)
    with pytest.raises(ValueError):
        inventory.build_manifest(*sample, VERSION, COMMIT)


def test_verification_captures_every_file_once(sample, monkeypatch):
    pin = write_manifest(sample)
    original = inventory.read_regular_bytes
    reads = Counter()

    def capture_then_mutate(path, maximum):
        raw = original(path, maximum)
        reads[path] += 1
        path.write_bytes(b"PRIVATE changed after capture")
        return raw

    monkeypatch.setattr(inventory, "read_regular_bytes", capture_then_mutate)
    assert inventory.verify_manifest(*sample, VERSION, COMMIT, pin)["source_commit"] == COMMIT
    assert len(reads) == 6 and set(reads.values()) == {1}


@pytest.fixture
def scanner(monkeypatch):
    for key in list(os.environ):
        if key.startswith("SYFT_"):
            monkeypatch.delenv(key)
    monkeypatch.setattr(inventory.shutil, "which", lambda name: "/trusted/scanner")

    def run(command, *, maximum_stdout, timeout):
        if command[1] == "version":
            assert maximum_stdout == 4096 and timeout == 20
            return subprocess.CompletedProcess(command, 0, b'{"application":"syft","version":"1.57.2"}')
        assert command[1] == "scan" and command[2].startswith("file:")
        assert maximum_stdout == inventory.MAX_SBOM_BYTES and timeout == 120
        target = Path(command[2][5:])
        assert target.parent.name == "inputs"
        kind = command[command.index("--source-name") + 1].removeprefix("dspy-security-bench-")
        assert sha(Path(command[command.index("--config") + 1]).read_bytes()) == inventory.CONFIG_SHA256
        return subprocess.CompletedProcess(command, 0, inventory._encoded(sbom(target.read_bytes(), kind)))

    monkeypatch.setattr(inventory, "run_bounded", run)
    return run


def test_generator_publishes_only_checked_snapshots_and_refuses_existing_output(sample, scanner, monkeypatch):
    dist, evidence = sample
    output = evidence.parent / "generated"
    before = {path.name: path.read_bytes() for path in dist.iterdir()}
    original = inventory.read_regular_bytes
    reads = Counter()

    def read(path, maximum):
        raw = original(path, maximum)
        if path.parent == dist:
            reads[path] += 1
            path.write_bytes(b"changed after capture")
        return raw

    monkeypatch.setattr(inventory, "read_regular_bytes", read)
    pin = inventory.generate_inventory(dist, output, VERSION, COMMIT)
    assert len(reads) == 2 and set(reads.values()) == {1}
    manifest = json.loads((output / inventory.MANIFEST_NAME).read_bytes())
    assert sha((output / inventory.MANIFEST_NAME).read_bytes()) == pin
    assert all(entry["sha256"] == sha(before[entry["file"]]) for entry in manifest["distributions"].values())
    assert not list(output.parent.glob(".dsb-release-inventory-*"))
    with pytest.raises(ValueError):
        inventory.generate_inventory(dist, output, VERSION, COMMIT)


@pytest.mark.parametrize("failure", ["wrong-version", "exit", "bad-json", "wrong-subject", "timeout"])
def test_failed_scanner_never_publishes_an_evidence_directory(sample, scanner, monkeypatch, failure):
    def failed(command, **kwargs):
        if failure == "wrong-version":
            return subprocess.CompletedProcess(command, 0, b'{"application":"syft","version":"0.0.0"}')
        if command[1] == "version":
            return scanner(command, **kwargs)
        if failure == "timeout":
            raise BoundedProcessError("PRIVATE scanner timeout")
        if failure == "exit":
            return subprocess.CompletedProcess(command, 1, b"PRIVATE output")
        if failure == "wrong-subject":
            return subprocess.CompletedProcess(command, 0, inventory._encoded(sbom(b"different", "wheel")))
        return subprocess.CompletedProcess(command, 0, b'{"PRIVATE":1,"PRIVATE":2}')

    monkeypatch.setattr(inventory, "run_bounded", failed)
    output = sample[1].parent / "failed-output"
    with pytest.raises((ValueError, BoundedProcessError)):
        inventory.generate_inventory(sample[0], output, VERSION, COMMIT)
    assert not output.exists()
    assert not list(output.parent.glob(".dsb-release-inventory-*"))


def test_scanner_configuration_overrides_are_not_silently_accepted(sample, scanner, monkeypatch):
    monkeypatch.setenv("SYFT_ENRICH", "all")
    monkeypatch.setattr(inventory, "run_bounded", lambda *a, **k: pytest.fail("overridden scanner executed"))
    with pytest.raises(ValueError, match="overrides"):
        inventory.generate_inventory(sample[0], sample[1].parent / "new", VERSION, COMMIT)


@pytest.mark.parametrize("failure", ["write", "rename", "destination-appeared"])
def test_generator_publication_failures_preserve_existing_data(sample, scanner, monkeypatch, failure):
    output = sample[1].parent / "new"
    if failure == "write":
        def fail_write(*args):
            raise OSError("PRIVATE disk failure")
        monkeypatch.setattr(inventory, "write_new_file", fail_write)
    elif failure == "rename":
        def fail_rename(*args):
            raise OSError("PRIVATE rename failure")
        monkeypatch.setattr(Path, "rename", fail_rename)
    else:
        original = inventory.check_new_directory
        calls = 0

        def appeared(path):
            nonlocal calls
            calls += 1
            if calls == 2:
                output.mkdir()
                (output / "owner.txt").write_text("preserve me")
            return original(path)

        monkeypatch.setattr(inventory, "check_new_directory", appeared)
    with pytest.raises((ValueError, OSError)):
        inventory.generate_inventory(sample[0], output, VERSION, COMMIT)
    if failure == "destination-appeared":
        assert (output / "owner.txt").read_text() == "preserve me"
    else:
        assert not output.exists()
    assert not list(output.parent.glob(".dsb-release-inventory-*"))


@pytest.mark.parametrize("version,commit", [("../PRIVATE", COMMIT), (True, COMMIT),
                                           (VERSION, "PRIVATE"), (VERSION, "A" * 40)])
def test_invalid_expectations_rejected_before_reads(sample, monkeypatch, version, commit):
    monkeypatch.setattr(inventory, "read_regular_bytes", lambda *a: pytest.fail("invalid expectation triggered IO"))
    with pytest.raises(ValueError):
        inventory.build_manifest(*sample, version, commit)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX only")
def test_archive_fifo_does_not_wait_for_a_writer(sample):
    path = sample[0] / f"dspy_security_bench-{VERSION}-py3-none-any.whl"
    path.unlink()
    os.mkfifo(path)
    process = subprocess.run([
        sys.executable, str(Path(inventory.__file__).resolve()), "create", "--dist-dir", str(sample[0]),
        "--evidence-dir", str(sample[1]), "--version", VERSION, "--source-commit", COMMIT,
    ], capture_output=True, timeout=5, check=False)
    assert process.returncode == 2 and not json.loads(process.stdout)["valid"]


def test_cli_failures_omit_private_input(sample, capsys):
    args = ["create", "--dist-dir", str(sample[0]), "--evidence-dir", str(sample[1]),
            "--version", VERSION, "--source-commit", COMMIT]
    assert inventory.main(args) == 0
    pin = json.loads(capsys.readouterr().out)["manifest_sha256"]
    assert inventory.main(["verify", *args[1:], "--expected-manifest-sha256", pin]) == 0
    capsys.readouterr()
    assert inventory.main(args) == 2  # Never replace an existing manifest.
    assert json.loads(capsys.readouterr().out) == {"valid": False, "error": "release-inventory-binding-failed"}


def test_release_identity_is_isolated_from_build_code_and_downstream_publish_is_gated():
    workflow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
    jobs = workflow["jobs"]
    assert jobs["build-and-verify"]["permissions"] == {"contents": "read"}
    assert jobs["attest"]["needs"] == ["build-and-verify", "rebuild"]
    assert jobs["attest"]["permissions"]["id-token"] == "write"
    assert all("uses" in step and "checkout" not in step["uses"] for step in jobs["attest"]["steps"])
    assert jobs["publish"]["needs"] == "attest"
    assert jobs["github-release"]["needs"] == ["attest", "publish"]
    assert sha(inventory.SCAN_CONFIG.read_bytes()) == inventory.CONFIG_SHA256
    config = yaml.safe_load(inventory.SCAN_CONFIG.read_text())
    assert config["check-for-app-update"] is False and config["enrich"] == []
    assert config["package"]["nested-archive-max-depth"] == 2
    setup = yaml.safe_load((ROOT / ".github/actions/setup-syft/action.yml").read_text())
    script = setup["runs"]["steps"][0]["run"]
    assert "main/install.sh" not in script
    assert "v" + inventory.SYFT_VERSION in script
    assert "ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b" in script
    assert script.index("sha256sum --check") < script.index("tar -xzf")


def test_real_scanner_inventory_and_swapped_artifact_control(tmp_path):
    executable, dist = os.environ.get("DSB_SYFT_BIN"), os.environ.get("DSB_RELEASE_DIST_DIR")
    if not executable or not dist:
        if os.environ.get("DSB_REQUIRE_RELEASE_INVENTORY") == "1":
            pytest.fail("mandatory real-scanner release fixtures are missing")
        pytest.skip("pinned Syft and built release archives required")
    dist = Path(dist).resolve()
    wheels = list(dist.glob("dspy_security_bench-*-py3-none-any.whl"))
    assert len(wheels) == 1
    version = wheels[0].name.removeprefix("dspy_security_bench-").removesuffix("-py3-none-any.whl")
    output = tmp_path.resolve() / "real-inventories"
    pin = inventory.generate_inventory(dist, output, version, COMMIT, executable)
    report = inventory.verify_manifest(dist, output, version, COMMIT, pin)
    assert report["distributions"]["wheel"]["cataloged_packages"] >= 1
    assert report["distributions"]["sdist"]["cataloged_packages"] >= 1
    copied = tmp_path.resolve() / "swapped"
    copied.mkdir()
    for entry in report["distributions"].values():
        (copied / entry["file"]).write_bytes((dist / entry["file"]).read_bytes())
    (copied / wheels[0].name).write_bytes(b"different artifact")
    with pytest.raises(ValueError, match="exact archive bytes"):
        inventory.verify_manifest(copied, output, version, COMMIT, pin)
