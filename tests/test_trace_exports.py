"""Trace CLI preserves source evidence and complete requested artifact sets."""

import itertools
import json
import os
from pathlib import Path

import pytest
import yaml

from dspy_security_bench import runtimeio
from dspy_security_bench.trace import cli, proof

DEMO_NAMES = ("trace-evidence.json", "trace-report.json", "trace-twin.json",
              "trace-results.sarif", "assessment-results.json")


@pytest.fixture
def sources(tmp_path):
    evidence = proof.build_trace_evidence(proof.demo_otlp_payload())
    report = proof.analyze_trace_evidence(evidence)
    from dspy_security_bench.trace.mcp import analyze_mcp_authorization

    payloads = {"raw": proof.demo_otlp_payload(), "evidence": evidence,
                "report": report, "mcp": analyze_mcp_authorization(evidence)}
    paths = {name: tmp_path / f"{name}.json" for name in payloads}
    for name, payload in payloads.items():
        paths[name].write_text(json.dumps(payload), encoding="utf-8")
    paths["policy"] = tmp_path / "policy.yaml"
    paths["policy"].write_text(yaml.safe_dump(proof.default_redaction_policy()), encoding="utf-8")
    return paths


def command(name, paths, output):
    return {
        "import": ["import", str(paths["raw"]), "--policy", str(paths["policy"])],
        "analyze": ["analyze", str(paths["evidence"])],
        "synthesize": ["synthesize", str(paths["evidence"]), "--report", str(paths["report"])],
        "export": ["export", str(paths["report"]), "--format", "sarif"],
        "mcp": ["mcp", "analyze", str(paths["evidence"])],
        "bundle": ["bundle", str(paths["evidence"]), str(paths["report"]),
                   "--mcp-report", str(paths["mcp"]), "--submitter", "synthetic",
                   "--runtime", "offline", "--source-repository", "https://example.com/repo"],
    }[name] + ["--out", str(output)]


@pytest.mark.parametrize("name,source", [
    ("import", "raw"), ("import", "policy"), ("analyze", "evidence"),
    ("synthesize", "evidence"), ("synthesize", "report"), ("export", "report"),
    ("mcp", "evidence"), ("bundle", "evidence"), ("bundle", "report"), ("bundle", "mcp"),
])
@pytest.mark.parametrize("alias", ["same", "lexical", "case", "hardlink", "symlink"])
def test_every_cli_source_is_protected_before_reading(tmp_path, sources, monkeypatch, name, source, alias):
    target = sources[source]
    before = {key: path.read_bytes() for key, path in sources.items()}
    output = tmp_path / "output.json"
    if alias == "same":
        output = target
    elif alias == "lexical":
        output = tmp_path / "absent" / ".." / target.name
    elif alias == "case":
        output = target.with_name(target.name.upper())
    else:
        try:
            if alias == "hardlink":
                os.link(target, output)
            else:
                output.symlink_to(target)
        except OSError:
            pytest.skip("filesystem links unavailable")
    def unexpected(*args, **kwargs):
        pytest.fail("alias reached source reading")
    monkeypatch.setattr(cli, "_read", unexpected)
    monkeypatch.setattr(proof, "build_trace_evidence", unexpected)
    assert cli.main(command(name, sources, output)) == 2
    assert {key: path.read_bytes() for key, path in sources.items()} == before
    assert not (tmp_path / "absent").exists()
    assert not list(tmp_path.glob(".dsb-runtime-*"))


@pytest.mark.parametrize("slot", [0, 1, 2])
def test_analyze_protects_input_from_every_output_slot(tmp_path, sources, slot):
    outputs = [tmp_path / name for name in ("report-out.json", "results.sarif", "assessment.json")]
    outputs[slot] = sources["evidence"]
    before = sources["evidence"].read_bytes()
    assert cli.main(["analyze", str(sources["evidence"]), "--out", str(outputs[0]),
                     "--sarif-out", str(outputs[1]), "--oscal-out", str(outputs[2])]) == 2
    assert sources["evidence"].read_bytes() == before
    assert all(not path.exists() for index, path in enumerate(outputs) if index != slot)


@pytest.mark.parametrize("pair", list(itertools.combinations(range(5), 2)))
def test_five_file_demo_rejects_all_hardlink_pairs(tmp_path, pair):
    paths = [tmp_path / name for name in DEMO_NAMES]
    paths[pair[0]].write_bytes(b"KEEP")
    try:
        os.link(paths[pair[0]], paths[pair[1]])
    except OSError:
        pytest.skip("hard links unavailable")
    assert cli.main(["demo", "--out-dir", str(tmp_path)]) == 2
    assert paths[pair[0]].read_bytes() == paths[pair[1]].read_bytes() == b"KEEP"
    assert sum(path.exists() for path in paths) == 2


@pytest.mark.parametrize("existing", [False, True])
@pytest.mark.parametrize("index", range(5))
@pytest.mark.parametrize("interrupt", [False, True])
def test_five_file_publication_rolls_back_every_failure_position(tmp_path, monkeypatch, existing, index, interrupt):
    paths = [tmp_path / name for name in DEMO_NAMES]
    prior = [b"PRIVATE PRIOR " + path.name.encode() for path in paths]
    if existing:
        for path, raw in zip(paths, prior, strict=True):
            path.write_bytes(raw)
    original = runtimeio.os.replace
    failure = KeyboardInterrupt("synthetic") if interrupt else OSError("synthetic")
    def replace(source, destination):
        if Path(source).name == "candidate" and destination == paths[index]:
            if interrupt:
                original(source, destination)
            raise failure
        return original(source, destination)
    monkeypatch.setattr(runtimeio.os, "replace", replace)
    if interrupt:
        with pytest.raises(KeyboardInterrupt) as caught:
            cli.main(["demo", "--out-dir", str(tmp_path)])
        assert caught.value is failure
    else:
        assert cli.main(["demo", "--out-dir", str(tmp_path)]) == 2
    for path, raw in zip(paths, prior, strict=True):
        assert path.exists() is existing
        if existing:
            assert path.read_bytes() == raw
    assert not list(tmp_path.glob(".dsb-runtime-*"))


@pytest.mark.parametrize("phase", ["derive", "serialize"])
@pytest.mark.parametrize("name", ["demo", "analyze"])
def test_all_derivation_and_encoding_precedes_publication(tmp_path, sources, monkeypatch, phase, name):
    paths = [tmp_path / item for item in DEMO_NAMES]
    for path in paths:
        path.write_bytes(b"KEEP")
    def fail(*args):
        if phase == "derive":
            raise ValueError("synthetic")
        return {"invalid": float("nan")}
    monkeypatch.setattr(proof, "export_oscal", fail)
    args = ["demo", "--out-dir", str(tmp_path)] if name == "demo" else [
        "analyze", str(sources["evidence"]), "--out", str(paths[1]),
        "--sarif-out", str(paths[3]), "--oscal-out", str(paths[4]),
    ]
    assert cli.main(args) == 2
    assert all(path.read_bytes() == b"KEEP" for path in paths)


def test_successful_adverse_analysis_publishes_all_formats(tmp_path, sources):
    paths = [tmp_path / name for name in ("analysis.json", "results.sarif", "assessment.json")]
    assert cli.main(["analyze", str(sources["evidence"]), "--out", str(paths[0]),
                     "--sarif-out", str(paths[1]), "--oscal-out", str(paths[2])]) == 1
    report = json.loads(paths[0].read_bytes())
    assert report == proof.analyze_trace_evidence(json.loads(sources["evidence"].read_bytes()))
    assert json.loads(paths[1].read_bytes()) == proof.export_sarif(report)
    assert json.loads(paths[2].read_bytes()) == proof.export_oscal(report)
    for path in paths:
        assert path.read_bytes().endswith(b"\n") and b"\r" not in path.read_bytes()
        if os.name == "posix":
            assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("name", ["init-policy", "scaffold", "challenge"])
def test_single_file_exports_use_staging(tmp_path, monkeypatch, name):
    path = tmp_path / "output"
    path.write_bytes(b"KEEP")
    def fail(*args):
        raise OSError("synthetic staging failure")
    monkeypatch.setattr(runtimeio, "write_new_file", fail)
    args = {"init-policy": ["init-policy", "--force"],
            "scaffold": ["runtime", "scaffold", "--agent", "fake:build", "--force"],
            "challenge": ["challenge"]}[name]
    assert cli.main([*args, "--out", str(path)]) == 2
    assert path.read_bytes() == b"KEEP"


def test_scaffold_cannot_replace_its_future_telemetry_even_with_force(tmp_path):
    path = tmp_path / "trace.json"
    path.write_bytes(b"KEEP")
    assert cli.main(["runtime", "scaffold", "--agent", "fake:build", "--out", str(path),
                     "--trace-out", str(path), "--force"]) == 2
    assert path.read_bytes() == b"KEEP"


@pytest.mark.parametrize("raw", [b'{"secret":1,"secret":2}', b'{"secret":NaN}',
                                b'{"secret":1e999}', b'{"secret":"\\ud800"}', b"[]",
                                b'{"secret":' + b"[" * 70 + b"0" + b"]" * 70 + b"}"])
def test_saved_json_intake_is_strict_without_replacing_outputs(tmp_path, raw, capsys):
    source, output = tmp_path / "input.json", tmp_path / "output.json"
    source.write_bytes(raw)
    output.write_bytes(b"KEEP")
    assert cli.main(["analyze", str(source), "--out", str(output)]) == 2
    assert output.read_bytes() == b"KEEP"
    assert "secret" not in capsys.readouterr().err


def test_saved_json_reader_applies_byte_bound(tmp_path, monkeypatch):
    path = tmp_path / "input.json"
    path.write_bytes(b'{"data":"' + b"x" * 30 + b'"}')
    monkeypatch.setattr(proof, "MAX_FILE_BYTES", 16)
    with pytest.raises(ValueError, match="exceeds"):
        cli._read(path)


def test_outputs_are_rechecked_after_analysis(tmp_path, sources, monkeypatch):
    output = tmp_path / "report-out.json"
    original = proof.analyze_trace_evidence
    def analyze(evidence):
        try:
            os.link(sources["evidence"], output)
        except OSError:
            pytest.skip("hard links unavailable")
        return original(evidence)
    monkeypatch.setattr(proof, "analyze_trace_evidence", analyze)
    before = sources["evidence"].read_bytes()
    assert cli.main(["analyze", str(sources["evidence"]), "--out", str(output)]) == 2
    assert output.samefile(sources["evidence"])
    assert sources["evidence"].read_bytes() == before
