"""Pinned schema intake and process failures must never become conformance."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

from dspy_security_bench.processio import BoundedProcessError
from scripts import validate_federalproof_oscal as validator


@pytest.fixture
def inputs(tmp_path, monkeypatch):
    schema = tmp_path / "schema.json"
    schema.write_bytes(b'{"type":"object"}')
    document = tmp_path / "document.json"
    document.write_bytes(b'{"value":"safe"}')
    # Synthetic, explicitly pinned schema for wrapper unit tests. The dedicated
    # Node suite and OSCAL CI use the real unmodified NIST schema bytes.
    monkeypatch.setitem(validator.SCHEMA_SHA256, "assessment-results", hashlib.sha256(schema.read_bytes()).hexdigest())
    return document, schema


def command(inputs):
    document, schema = inputs
    return ["--assessment-results", str(document), "--assessment-schema", str(schema)]


@pytest.mark.parametrize("raw", [
    b'{"PRIVATE":1,"PRIVATE":2}', b'{"PRIVATE":NaN}', b'{"PRIVATE":Infinity}',
    b'{"PRIVATE":1e9999}', b'{"PRIVATE":"\\ud800"}', b'{"PRIVATE":"\xff"}',
    b'[]', b'{"PRIVATE":' + b'1' * 129 + b'}',
], ids=["duplicate", "nan", "infinity", "float-overflow", "surrogate", "invalid-utf8", "array", "long-number"])
def test_ambiguous_document_rejected_before_process(inputs, monkeypatch, capsys, raw):
    inputs[0].write_bytes(raw)
    monkeypatch.setattr(validator, "run_bounded", lambda *a, **k: pytest.fail("invalid document reached engine"))
    assert validator.main(command(inputs)) == 2
    assert "PRIVATE" not in capsys.readouterr().out


def test_schema_pin_checked_before_document_read(inputs, monkeypatch):
    inputs[1].write_bytes(b'{"PRIVATE":"unreviewed replacement"}')
    original = validator.read_regular_bytes

    def schema_only(path, maximum):
        assert path == inputs[1], "document read before schema pin validation"
        return original(path, maximum)

    monkeypatch.setattr(validator, "read_regular_bytes", schema_only)
    with pytest.raises(ValueError, match="pinned"):
        validator.validate_document(*inputs, "assessment-results")


@pytest.mark.parametrize("which", [0, 1], ids=["document", "schema"])
def test_each_byte_limit_checked_before_engine(inputs, monkeypatch, which):
    name = "MAX_DOCUMENT_BYTES" if which == 0 else "MAX_SCHEMA_BYTES"
    monkeypatch.setattr(validator, name, len(inputs[which].read_bytes()) - 1)
    monkeypatch.setattr(validator, "run_bounded", lambda *a, **k: pytest.fail("oversized input reached engine"))
    with pytest.raises(ValueError):
        validator.validate_document(*inputs, "assessment-results")


def test_normalized_document_also_must_fit_budget(inputs, monkeypatch):
    raw = b'{"v":[0,0,0,0,0,0,0,0]}'
    inputs[0].write_bytes(raw)
    monkeypatch.setattr(validator, "MAX_DOCUMENT_BYTES", len(raw))
    with pytest.raises(ValueError, match="normalized"):
        validator._snapshot(*inputs, "assessment-results")


@pytest.mark.parametrize("number", [2**53, -(2**53), 1e20, -1e20])
def test_numeric_range_rejected_before_javascript_rounding(inputs, number):
    inputs[0].write_text(json.dumps({"value": [number]}), encoding="utf-8")
    with pytest.raises(ValueError, match="numeric range"):
        validator._snapshot(*inputs, "assessment-results")


@pytest.mark.parametrize("number", [2**53 - 1, -(2**53 - 1), 0, 0.5, True])
def test_portable_numbers_retained(inputs, number):
    inputs[0].write_text(json.dumps({"value": number}), encoding="utf-8")
    _, raw = validator._snapshot(*inputs, "assessment-results")
    assert json.loads(raw) == {"value": number}


@pytest.mark.parametrize("which", [0, 1], ids=["document", "schema"])
def test_input_symlink_rejected(inputs, tmp_path, which):
    retained = tmp_path / "retained.json"
    inputs[which].rename(retained)
    try:
        inputs[which].symlink_to(retained)
    except OSError as exc:
        pytest.skip(f"symlink creation unavailable: {exc.errno}")
    with pytest.raises(ValueError):
        validator._snapshot(*inputs, "assessment-results")
    assert retained.exists()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX only")
def test_schema_fifo_does_not_wait_for_writer(tmp_path):
    fifo = tmp_path / "schema.json"
    os.mkfifo(fifo)
    result = subprocess.run([sys.executable, str(Path(validator.__file__).resolve()),
                             "--assessment-results", str(tmp_path / "absent"), "--assessment-schema", str(fifo)],
                            capture_output=True, timeout=5, check=False)
    assert result.returncode == 2


def test_captured_bytes_and_bounded_process_contract(inputs, monkeypatch):
    original = validator.read_regular_bytes
    counts = Counter()
    expected = [path.read_bytes() for path in inputs]

    def capture(path, maximum):
        counts[path.name] += 1
        raw = original(path, maximum)
        path.write_bytes(b"invalid replacement")
        return raw

    snapshot_paths = []

    def engine(args, *, maximum_stdout, timeout):
        assert args[1] == "--max-old-space-size=256" and args[2] == str(validator.ENGINE)
        assert maximum_stdout == 4096 and timeout == 20
        schema_copy, document_copy = map(Path, args[-2:])
        snapshot_paths.extend([schema_copy, document_copy])
        assert schema_copy.read_bytes() == expected[1]
        assert json.loads(document_copy.read_bytes()) == json.loads(expected[0])
        if os.name == "posix":
            assert schema_copy.stat().st_mode & 0o777 == 0o600
            assert schema_copy.parent.stat().st_mode & 0o777 == 0o700
        return subprocess.CompletedProcess(args, 0, b'{"valid":true,"keyword":null,"schema_path":null}')

    monkeypatch.setattr(validator, "read_regular_bytes", capture)
    monkeypatch.setattr(validator.shutil, "which", lambda _: "/trusted/node")
    monkeypatch.setattr(validator, "run_bounded", engine)
    assert validator.validate_document(*inputs, "assessment-results")["valid"] is True
    assert counts == {"document.json": 1, "schema.json": 1}
    assert all(not path.exists() for path in snapshot_paths)


@pytest.mark.parametrize("raw,code", [
    (b'{"valid":true,"keyword":null,"schema_path":null}', 1),
    (b'{"valid":1,"keyword":null,"schema_path":null}', 0),
    (b'{"valid":false,"keyword":"pattern","schema_path":"#/pattern"}', 0),
    (b'{"valid":true,"valid":false,"keyword":null,"schema_path":null}', 0),
    (b'{"valid":null,"keyword":null,"schema_path":null}', 2),
    (b'{"valid":true}', 0),
    (b'{"valid":false,"keyword":"PRIVATE value","schema_path":"#/pattern"}', 1),
    (b'{"valid":false,"keyword":"pattern","schema_path":"PRIVATE"}', 1),
    (b'{"valid":false,"keyword":"pattern","schema_path":"#/PRIVATE\\nvalue"}', 1),
    (b'{"valid":true,"keyword":null,"schema_path":null,"PRIVATE":1}', 0),
    (b'not json', 0),
], ids=["exit-mismatch", "boolean-confusion", "invalid-success", "duplicate", "unavailable",
        "missing-field", "invalid-keyword", "invalid-path", "control-path", "extra-field", "malformed"])
def test_engine_output_never_silently_changes_verdict(raw, code):
    with pytest.raises(ValueError):
        validator._engine_result(raw, code)


def test_engine_valid_invalid_response(inputs, monkeypatch, capsys):
    monkeypatch.setattr(validator.shutil, "which", lambda _: "/trusted/node")
    monkeypatch.setattr(validator, "run_bounded", lambda *a, **k: subprocess.CompletedProcess(
        [], 1, b'{"valid":false,"keyword":"pattern","schema_path":"#/definitions/UUIDDatatype/pattern"}'))
    assert validator.main(command(inputs)) == 1
    out = capsys.readouterr().out
    assert "[INVALID] assessment-results: pattern" in out and "[VALID]" not in out


@pytest.mark.parametrize("failure", ["timeout", "overflow", "spawn", "missing-node"])
def test_unavailable_engine_fails_closed_without_exception_details(inputs, monkeypatch, capsys, failure):
    monkeypatch.setattr(validator.shutil, "which", lambda _: None if failure == "missing-node" else "/trusted/node")

    def fail(*a, **k):
        if failure == "spawn":
            raise OSError("PRIVATE runtime details")
        raise BoundedProcessError("PRIVATE " + failure)

    monkeypatch.setattr(validator, "run_bounded", fail)
    assert validator.main(command(inputs)) == 2
    output = capsys.readouterr().out
    assert "[UNAVAILABLE]" in output and "[VALID]" not in output and "PRIVATE" not in output


def test_unavailable_model_takes_precedence_over_invalid_other_model(inputs, monkeypatch):
    def validate(document, schema, kind):
        if kind == "assessment-results":
            raise ValueError("unavailable")
        return {"valid": False, "keyword": "pattern", "schema_path": "#/pattern"}

    monkeypatch.setattr(validator, "validate_document", validate)
    assert validator.main([*command(inputs), "--poam", "poam.json", "--poam-schema", "schema.json"]) == 2


def test_poam_arguments_must_be_paired(inputs):
    with pytest.raises(SystemExit) as caught:
        validator.main([*command(inputs), "--poam", "poam.json"])
    assert caught.value.code == 2


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is a development-only optional runtime")
def test_actual_child_timeout_does_not_report_conformance(inputs, tmp_path, monkeypatch, capsys):
    engine = tmp_path / "stall.mjs"
    engine.write_text("while (true) {}", encoding="utf-8")
    monkeypatch.setattr(validator, "ENGINE", engine)
    monkeypatch.setattr(validator, "ENGINE_TIMEOUT_SECONDS", 0.1)
    assert validator.main(command(inputs)) == 2
    assert "[VALID]" not in capsys.readouterr().out
