"""Saved MissionPack evidence has one bounded, unambiguous JSON interpretation."""

import copy
import json
import os

import pytest

from dspy_security_bench.mission import cli
from dspy_security_bench.mission.agents import build_bounded_source_reference
from dspy_security_bench.mission.loader import load_mission_pack
from dspy_security_bench.mission.repeat import (
    create_source_submission_bundle,
    run_repeat_mission_pack,
)


@pytest.fixture(scope="module")
def repeated():
    return run_repeat_mission_pack(
        build_bounded_source_reference, load_mission_pack("payment-integrity-review"), trials=2
    ).to_dict()


def arguments(command, path, output):
    if command == "verify":
        return [command, str(path)]
    return [command, str(path), "--out", str(output), "--submitter", "Synthetic tester",
            "--agent-source", "https://example.org/agent"]


@pytest.mark.parametrize("command", ["verify", "bundle"])
@pytest.mark.parametrize("raw", [
    b'{"PRIVATE":1,"PRIVATE":2}', b'{"PRIVATE":NaN}', b'{"PRIVATE":Infinity}',
    b'{"PRIVATE":1e9999}', b'{"PRIVATE":"\\ud800"}', b'{"PRIVATE":"\xff"}',
    b'{"PRIVATE":' + b"9" * 129 + b"}", b'{"PRIVATE":',
    b'{"PRIVATE":' + b"[" * 102 + b"0" + b"]" * 102 + b"}",
    b'["PRIVATE"]', b'"PRIVATE"', b"null",
])
def test_parser_rejects_ambiguous_content_without_private_diagnostics(tmp_path, capsys, command, raw):
    path, output = tmp_path / "PRIVATE.json", tmp_path / "output.json"
    path.write_bytes(raw)
    assert cli.main(arguments(command, path, output)) == 2
    captured = capsys.readouterr()
    assert not captured.out and captured.err
    assert "PRIVATE" not in captured.err and str(tmp_path) not in captured.err
    assert not output.exists()


@pytest.mark.parametrize("command", ["verify", "bundle"])
@pytest.mark.parametrize("kind", ["directory", "missing", "symlink", "fifo"])
def test_nonordinary_files_are_refused(tmp_path, capsys, command, kind):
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
def test_limit_is_enforced_before_native_verification(tmp_path, monkeypatch, capsys, command, repeated):
    raw = json.dumps(repeated).encode("utf-8")
    path, output = tmp_path / "report.json", tmp_path / "output.json"
    path.write_bytes(raw)
    monkeypatch.setattr(cli, "MAX_MISSION_EVIDENCE_BYTES", len(raw) - 1)
    assert cli.main(arguments(command, path, output)) == 2
    assert "exceeds" in capsys.readouterr().err and not output.exists()
    monkeypatch.setattr(cli, "MAX_MISSION_EVIDENCE_BYTES", len(raw))
    assert cli.main(arguments(command, path, output)) == 0


@pytest.mark.parametrize("kind", ["single", "repeat", "bundle"])
def test_valid_native_forms_read_once_and_duplicate_overwrite_is_not_accepted(
    tmp_path, monkeypatch, capsys, repeated, kind
):
    payload = repeated if kind == "repeat" else repeated["trials"][0]
    if kind == "bundle":
        payload = create_source_submission_bundle(repeated, submitter="Tester",
                                                 agent_source_url="https://example.org/agent")
    path = tmp_path / "report.json"
    raw = json.dumps(payload)
    path.write_text(raw, encoding="utf-8")
    original = cli.read_json_object
    reads = []

    def read_once(path, maximum):
        reads.append((path, maximum))
        return original(path, maximum)

    monkeypatch.setattr(cli, "read_json_object", read_once)
    assert cli.main(["verify", str(path)]) == 0
    assert reads == [(path, 50_000_000)]
    # A permissive last-wins parser would discard this conflicting first member.
    field = "report_sha256" if kind != "single" else "schema_version"
    path.write_text('{"' + field + '":"PRIVATE",' + raw[1:], encoding="utf-8")
    capsys.readouterr()
    assert cli.main(["verify", str(path)]) == 2
    captured = capsys.readouterr()
    assert not captured.out and "duplicate" in captured.err and "PRIVATE" not in captured.err


@pytest.mark.parametrize("command", ["verify", "bundle"])
def test_duplicate_input_never_replaces_existing_output(tmp_path, command, repeated):
    raw = json.dumps(repeated)
    path, output = tmp_path / "report.json", tmp_path / "output.json"
    path.write_text('{"report_sha256":"PRIVATE",' + raw[1:], encoding="utf-8")
    output.write_bytes(b"retain existing evidence")
    assert cli.main(arguments(command, path, output)) == 2
    assert output.read_bytes() == b"retain existing evidence"


@pytest.mark.parametrize("command", ["verify", "bundle"])
def test_structurally_malformed_native_report_returns_error_without_traceback(tmp_path, capsys, command, repeated):
    malformed = copy.deepcopy(repeated)
    malformed["trials"][0]["pairs"][0]["case_id"] = ["PRIVATE"]
    path, output = tmp_path / "report.json", tmp_path / "output.json"
    path.write_text(json.dumps(malformed), encoding="utf-8")
    assert cli.main(arguments(command, path, output)) == 2
    captured = capsys.readouterr()
    assert "unknown case_id" in captured.out + captured.err
    assert "PRIVATE" not in captured.out + captured.err
    assert not output.exists()
