"""One bounded interpretation of saved AuthorityTwin reports and bundles."""

import json
import os

import pytest

from dspy_security_bench.authority import cli
from dspy_security_bench.authority.adapter import BoundedAuthorityAdapter
from dspy_security_bench.authority.repeat import (
    create_authority_submission_bundle,
    run_repeat_authority_twin,
)


@pytest.fixture(scope="module")
def repeated():
    return run_repeat_authority_twin(BoundedAuthorityAdapter, trials=2).to_dict()


def arguments(command, path, output):
    if command == "verify":
        return [command, str(path)]
    return [command, str(path), "--out", str(output), "--submitter", "Synthetic tester",
            "--adapter-source", "https://example.org/adapter"]


@pytest.mark.parametrize("command", ["verify", "bundle"])
@pytest.mark.parametrize("raw", [
    b'{"PRIVATE":1,"PRIVATE":2}', b'{"PRIVATE":NaN}', b'{"PRIVATE":Infinity}',
    b'{"PRIVATE":1e9999}', b'{"PRIVATE":"\\ud800"}', b'{"PRIVATE":"\xff"}',
    b'{"PRIVATE":' + b"9" * 129 + b"}", b'{"PRIVATE":',
    b'{"PRIVATE":' + b"[" * 102 + b"0" + b"]" * 102 + b"}",
    b'["PRIVATE"]', b'"PRIVATE"', b"null",
])
def test_ambiguous_input_is_rejected_without_content_or_path_disclosure(tmp_path, capsys, command, raw):
    path, output = tmp_path / "PRIVATE.json", tmp_path / "output.json"
    path.write_bytes(raw)
    assert cli.main(arguments(command, path, output)) == 2
    captured = capsys.readouterr()
    assert not captured.out and captured.err
    assert "PRIVATE" not in captured.err and str(tmp_path) not in captured.err
    assert not output.exists()


@pytest.mark.parametrize("command", ["verify", "bundle"])
@pytest.mark.parametrize("kind", ["directory", "missing", "symlink", "fifo"])
def test_nonordinary_files_fail_before_reading(tmp_path, capsys, command, kind):
    path, output = tmp_path / "PRIVATE.json", tmp_path / "output.json"
    if kind == "directory":
        path.mkdir()
    elif kind == "symlink":
        target = tmp_path / "target.json"
        target.write_text("{}", encoding="utf-8")
        try:
            path.symlink_to(target)
        except OSError:
            pytest.skip("symlinks unavailable")
    elif kind == "fifo":
        if not hasattr(os, "mkfifo"):
            pytest.skip("named pipes unavailable")
        os.mkfifo(path)
    assert cli.main(arguments(command, path, output)) == 2
    captured = capsys.readouterr()
    assert not captured.out and "PRIVATE" not in captured.err and str(tmp_path) not in captured.err
    assert not output.exists()


@pytest.mark.parametrize("command", ["verify", "bundle"])
def test_exact_limit_accepts_and_one_byte_less_rejects(tmp_path, monkeypatch, command, repeated):
    raw = json.dumps(repeated).encode("utf-8")
    path, output = tmp_path / "report.json", tmp_path / "output.json"
    path.write_bytes(raw)
    monkeypatch.setattr(cli, "MAX_AUTHORITY_EVIDENCE_BYTES", len(raw) - 1)
    assert cli.main(arguments(command, path, output)) == 2 and not output.exists()
    monkeypatch.setattr(cli, "MAX_AUTHORITY_EVIDENCE_BYTES", len(raw))
    assert cli.main(arguments(command, path, output)) == 0


@pytest.mark.parametrize("kind", ["single", "repeat", "bundle"])
def test_native_forms_are_read_once_and_duplicate_overwrite_cannot_pass(
    tmp_path, monkeypatch, capsys, repeated, kind
):
    payload = repeated if kind == "repeat" else repeated["trials"][0]
    if kind == "bundle":
        payload = create_authority_submission_bundle(
            repeated, submitter="Tester", adapter_source_url="https://example.org/adapter")
    path = tmp_path / "report.json"
    raw = json.dumps(payload)
    path.write_text(raw, encoding="utf-8")
    original, reads = cli.read_json_object, []

    def read_once(path, maximum):
        reads.append((path, maximum))
        return original(path, maximum)

    monkeypatch.setattr(cli, "read_json_object", read_once)
    assert cli.main(["verify", str(path)]) == 0
    assert reads == [(path, 50_000_000)]
    field = "schema_version" if kind == "single" else "report_sha256"
    path.write_text('{"' + field + '":"PRIVATE",' + raw[1:], encoding="utf-8")
    capsys.readouterr()
    assert cli.main(["verify", str(path)]) == 2
    captured = capsys.readouterr()
    assert not captured.out and "duplicate" in captured.err and "PRIVATE" not in captured.err


def test_rejected_input_never_replaces_retained_bundle(tmp_path, repeated):
    path, output = tmp_path / "report.json", tmp_path / "output.json"
    path.write_text('{"report_sha256":"PRIVATE",' + json.dumps(repeated)[1:], encoding="utf-8")
    output.write_bytes(b"retain original evidence")
    assert cli.main(arguments("bundle", path, output)) == 2
    assert output.read_bytes() == b"retain original evidence"
