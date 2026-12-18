"""One-step comparisons must derive fresh snapshots from both native sources."""

import hashlib
import json
import os
from copy import deepcopy
from pathlib import Path

import pytest

from dspy_security_bench import runtimeio
from dspy_security_bench.continuous import cli, proof
from dspy_security_bench.mission.loader import canonical_sha256
from tests.test_continuous_sources import source as value_source
from tests.test_trace_assessment_gates import _bundle

CASES = ["ready", "reference", "trace-only", "mcp-only", "both", "missing",
         "stdio", "unknown", "partial", "no-observations"]
PIN_OPTIONS = {
    "baseline": "--expected-baseline-evidence-sha256",
    "candidate": "--expected-candidate-evidence-sha256",
}


def _inputs(tmp_path, before=None, after=None):
    payloads = {"baseline": value_source() if before is None else before,
                "candidate": value_source() if after is None else after}
    paths = {name: tmp_path / f"{name}.json" for name in payloads}
    for name, payload in payloads.items():
        paths[name].write_text(json.dumps(payload), encoding="utf-8")
    return paths, payloads


def _args(paths, output, *, kind="value", options=()):
    return ["compare-sources", str(paths["baseline"]), str(paths["candidate"]),
            "--kind", kind, "--out", str(output), *options]


def _pins(payloads):
    return [part for role in ("baseline", "candidate")
            for part in (PIN_OPTIONS[role], canonical_sha256(payloads[role]))]


def _rehash(payload, field):
    payload.pop(field, None)
    payload[field] = canonical_sha256(payload)


@pytest.mark.parametrize("case", CASES)
@pytest.mark.parametrize("unchanged", [False, True])
def test_trace_profiles_produce_valid_source_bound_verdicts(tmp_path, capsys, case, unchanged):
    after = _bundle(case)
    before = deepcopy(after) if unchanged else _bundle("ready")
    paths, payloads = _inputs(tmp_path, before, after)
    original = {name: path.read_bytes() for name, path in paths.items()}
    output = tmp_path / "drift.json"
    output.write_bytes(b"KEEP prior drift")
    expected = 0 if case in {"ready", "reference"} else 1
    assert cli.main(_args(paths, output, kind="trace-bundle", options=[
        "--max-regression", "1000000000", *_pins(payloads),
    ])) == expected
    drift = json.loads(output.read_bytes())
    assert drift["evidence_kind"] == "trace-bundle"
    assert drift["status"] == ("within_threshold" if expected == 0 else "review")
    assert drift["baseline"]["label"] == "baseline"
    assert drift["candidate"]["label"] == "candidate"
    assert proof.verify_continuous_proof(drift) == ()
    assert proof.verify_drift_sources(drift, before, after) == ()
    assert {name: path.read_bytes() for name, path in paths.items()} == original
    captured = capsys.readouterr()
    assert "deployment approval" in captured.out
    assert "PRIVATE" not in captured.out + captured.err + output.read_text()
    assert not list(tmp_path.glob(".dsb-runtime-*"))
    if unchanged:
        assert drift["identity_changes"] == []
        assert all(row["delta"] == 0 for row in drift["metric_changes"])


@pytest.mark.parametrize("after,threshold,expected", [(90, 0, 0), (80, 0, 1), (80, 1000, 0)])
def test_existing_native_value_sources_remain_supported(tmp_path, capsys, after, threshold, expected):
    paths, payloads = _inputs(tmp_path, value_source(), value_source(after))
    output = tmp_path / "drift.json"
    assert cli.main(_args(paths, output, options=["--max-regression", str(threshold)])) == expected
    drift = json.loads(output.read_bytes())
    assert proof.verify_drift_sources(drift, payloads["baseline"], payloads["candidate"]) == ()
    captured = capsys.readouterr()
    assert "deployment approval" in captured.out
    assert "self-consistency only" not in captured.out


def test_each_role_is_read_once_and_only_captured_objects_are_derived(tmp_path, monkeypatch):
    paths, payloads = _inputs(tmp_path)
    output = tmp_path / "drift.json"
    original = {name: path.read_bytes() for name, path in paths.items()}
    reader, builder = cli._read, proof.build_evidence_snapshot
    reads, captured, derived = [], [], []

    def read_once(path):
        reads.append(Path(path))
        assert len(reads) <= 2
        result = reader(path)
        captured.append(result)
        return result

    def derive(source, *, label):
        assert len(reads) == 2
        assert source is captured[len(derived)]
        derived.append(label)
        return builder(source, label=label)

    monkeypatch.setattr(cli, "_read", read_once)
    monkeypatch.setattr(proof, "build_evidence_snapshot", derive)
    assert cli.main(_args(paths, output, options=_pins(payloads))) == 0
    assert reads == [paths["baseline"], paths["candidate"]]
    assert derived == ["baseline", "candidate"]
    assert captured == list(payloads.values())
    assert {name: path.read_bytes() for name, path in paths.items()} == original
    assert set(tmp_path.iterdir()) == {*paths.values(), output}


def test_same_source_path_is_read_once_per_role_without_claiming_replication(tmp_path, monkeypatch, capsys):
    paths, _ = _inputs(tmp_path)
    paths["candidate"] = paths["baseline"]
    reader, reads = cli._read, []

    def read_once(path):
        reads.append(Path(path))
        return reader(path)

    monkeypatch.setattr(cli, "_read", read_once)
    assert cli.main(_args(paths, tmp_path / "drift.json")) == 0
    assert reads == [paths["baseline"], paths["baseline"]]
    assert "independent" in capsys.readouterr().out.lower()


@pytest.mark.parametrize("kind", ["", " ", "Trace-Bundle", "trace_bundle", "x" * 65, "PRIVATE/value"])
def test_kind_syntax_preflight_precedes_reading(tmp_path, monkeypatch, capsys, kind):
    paths, _ = _inputs(tmp_path)

    def forbidden(*args, **kwargs):
        pytest.fail("invalid kind reached source intake")

    monkeypatch.setattr(cli, "_read", forbidden)
    assert cli.main(_args(paths, tmp_path / "output.json", kind=kind)) == 2
    assert "PRIVATE" not in capsys.readouterr().err


def test_expected_kind_is_required_instead_of_inferred(tmp_path, monkeypatch):
    paths, _ = _inputs(tmp_path)

    def forbidden(*args, **kwargs):
        pytest.fail("missing explicit kind reached source intake")

    monkeypatch.setattr(cli, "_read", forbidden)
    with pytest.raises(SystemExit) as caught:
        cli.main(["compare-sources", str(paths["baseline"]), str(paths["candidate"]),
                  "--out", str(tmp_path / "output.json")])
    assert caught.value.code == 2


@pytest.mark.parametrize("role", ["baseline", "candidate"])
@pytest.mark.parametrize("pin", ["", "A" * 64, "g" * 64, "0" * 63, "0" * 65, "PRIVATE-PIN"])
def test_malformed_pin_preflight_precedes_reading(tmp_path, monkeypatch, capsys, role, pin):
    paths, _ = _inputs(tmp_path)

    def forbidden(*args, **kwargs):
        pytest.fail("malformed pin reached source intake")

    monkeypatch.setattr(cli, "_read", forbidden)
    assert cli.main(_args(paths, tmp_path / "output.json", options=[PIN_OPTIONS[role], pin])) == 2
    assert "PRIVATE" not in capsys.readouterr().err


@pytest.mark.parametrize("threshold", ["-1", "nan", "inf", "-inf", "1e999"])
def test_invalid_threshold_preflight_precedes_reading(tmp_path, monkeypatch, threshold):
    paths, _ = _inputs(tmp_path)

    def forbidden(*args, **kwargs):
        pytest.fail("invalid threshold reached source intake")

    monkeypatch.setattr(cli, "_read", forbidden)
    assert cli.main(_args(paths, tmp_path / "output.json", options=[f"--max-regression={threshold}"])) == 2


@pytest.mark.parametrize("role", ["baseline", "candidate"])
@pytest.mark.parametrize("existing", [False, True])
def test_both_pin_matches_precede_any_snapshot_derivation(tmp_path, monkeypatch, role, existing):
    paths, payloads = _inputs(tmp_path)
    output = tmp_path / "output.json"
    if existing:
        output.write_bytes(b"KEEP")
    options = _pins(payloads)
    options[options.index(PIN_OPTIONS[role]) + 1] = "0" * 64

    def forbidden(*args, **kwargs):
        pytest.fail("a mismatched source pin reached native snapshot derivation")

    monkeypatch.setattr(proof, "build_evidence_snapshot", forbidden)
    assert cli.main(_args(paths, output, options=options)) == 2
    assert output.exists() is existing
    if existing:
        assert output.read_bytes() == b"KEEP"
    assert not list(tmp_path.glob(".dsb-runtime-*"))


def test_canonical_pins_ignore_file_formatting_but_reject_source_swaps(tmp_path):
    paths, payloads = _inputs(tmp_path, value_source(), value_source(80))
    for role, path in paths.items():
        value = dict(reversed(list(payloads[role].items())))
        path.write_text("\n" + json.dumps(value, indent=3) + "\n", encoding="utf-8")
        assert hashlib.sha256(path.read_bytes()).hexdigest() != canonical_sha256(payloads[role])
    output = tmp_path / "output.json"
    assert cli.main(_args(paths, output, options=_pins(payloads))) == 1
    prior = output.read_bytes()
    swapped = {"baseline": paths["candidate"], "candidate": paths["baseline"]}
    assert cli.main(_args(swapped, output, options=_pins(payloads))) == 2
    assert output.read_bytes() == prior


@pytest.mark.parametrize("replacement", ["detached-trace", "detached-mcp", "snapshot", "rehashed-snapshot", "drift"])
@pytest.mark.parametrize("roles", [("baseline",), ("candidate",), ("baseline", "candidate")])
def test_detached_and_saved_artifacts_cannot_downgrade_the_expected_profile(tmp_path, replacement, roles):
    bundle = _bundle("ready")
    snapshot = proof.build_evidence_snapshot(bundle, label="saved")
    if replacement == "detached-trace":
        substitute = bundle["report"]
    elif replacement == "detached-mcp":
        substitute = bundle["mcp_report"]
    elif replacement == "drift":
        substitute = proof.compare_evidence(snapshot, snapshot)
    else:
        substitute = deepcopy(snapshot)
        if replacement == "rehashed-snapshot":
            substitute["identity"]["declared_source_scope_sha256"] = "0" * 64
            _rehash(substitute, "proof_sha256")
            assert proof.verify_continuous_proof(substitute) == ()
    payloads = {role: deepcopy(substitute if role in roles else bundle) for role in ("baseline", "candidate")}
    paths, _ = _inputs(tmp_path, payloads["baseline"], payloads["candidate"])
    output = tmp_path / "output.json"
    output.write_bytes(b"KEEP")
    assert cli.main(_args(paths, output, kind="trace-bundle", options=_pins(payloads))) == 2
    assert output.read_bytes() == b"KEEP"


@pytest.mark.parametrize("expected", ["value", "trace-bundle", "wrong-kind"])
def test_both_actual_source_kinds_must_match_the_explicit_kind(tmp_path, expected):
    paths, _ = _inputs(tmp_path, value_source(), _bundle("ready"))
    output = tmp_path / "output.json"
    assert cli.main(_args(paths, output, kind=expected)) == 2
    assert not output.exists()


@pytest.mark.parametrize("role", ["baseline", "candidate"])
@pytest.mark.parametrize("mutation", ["trace-count", "mcp-ready", "mcp-binding", "malformed"])
def test_matching_pins_do_not_bypass_native_recomputation(tmp_path, capsys, role, mutation):
    forged = _bundle("both")
    if mutation == "trace-count":
        forged["report"]["summary"]["finding_count"] = 0
        _rehash(forged["report"], "report_sha256")
    elif mutation == "mcp-ready":
        forged["mcp_report"]["summary"]["conformance_ready"] = True
        _rehash(forged["mcp_report"], "report_sha256")
    elif mutation == "mcp-binding":
        forged["mcp_report"] = deepcopy(_bundle("ready")["mcp_report"])
    else:
        forged["evidence"]["spans"] = "PRIVATE malformed span"
    _rehash(forged, "bundle_sha256")
    payloads = {name: forged if name == role else _bundle("ready") for name in ("baseline", "candidate")}
    paths, _ = _inputs(tmp_path, payloads["baseline"], payloads["candidate"])
    output = tmp_path / "output.json"
    output.write_bytes(b"KEEP")
    original = {name: path.read_bytes() for name, path in paths.items()}
    assert cli.main(_args(paths, output, kind="trace-bundle", options=_pins(payloads))) == 2
    assert output.read_bytes() == b"KEEP"
    assert {name: path.read_bytes() for name, path in paths.items()} == original
    captured = capsys.readouterr()
    assert "PRIVATE" not in captured.out + captured.err


@pytest.mark.parametrize("role", ["baseline", "candidate"])
@pytest.mark.parametrize("raw", [b"PRIVATE invalid", b"[]", b'{"PRIVATE":1,"PRIVATE":2}', b'{"PRIVATE":NaN}'])
def test_malformed_source_does_not_replace_prior_output(tmp_path, capsys, role, raw):
    paths, _ = _inputs(tmp_path)
    paths[role].write_bytes(raw)
    output = tmp_path / "output.json"
    output.write_bytes(b"KEEP")
    assert cli.main(_args(paths, output)) == 2
    assert output.read_bytes() == b"KEEP"
    assert paths[role].read_bytes() == raw
    captured = capsys.readouterr()
    assert "PRIVATE" not in captured.out + captured.err


@pytest.mark.parametrize("role", ["baseline", "candidate"])
@pytest.mark.parametrize("alias", ["same", "lexical", "case", "hardlink", "symlink"])
def test_both_sources_are_protected_before_any_reads(tmp_path, monkeypatch, role, alias):
    paths, _ = _inputs(tmp_path)
    source = paths[role]
    output = tmp_path / "output.json"
    if alias == "same":
        output = source
    elif alias == "lexical":
        output = tmp_path / "uncreated" / ".." / source.name
    elif alias == "case":
        output = source.with_name(source.name.upper())
    else:
        try:
            os.link(source, output) if alias == "hardlink" else output.symlink_to(source)
        except OSError:
            pytest.skip("filesystem links unavailable")
    original = {name: path.read_bytes() for name, path in paths.items()}

    def forbidden(*args, **kwargs):
        pytest.fail("source alias reached source intake")

    monkeypatch.setattr(cli, "_read", forbidden)
    assert cli.main(_args(paths, output)) == 2
    assert {name: path.read_bytes() for name, path in paths.items()} == original
    assert not (tmp_path / "uncreated").exists()


@pytest.mark.parametrize("role", ["baseline", "candidate"])
@pytest.mark.parametrize("location", ["same", "child", "parent"])
def test_missing_source_namespace_is_preserved_before_intake(tmp_path, monkeypatch, role, location):
    paths, _ = _inputs(tmp_path)
    missing = tmp_path / "missing"
    paths[role] = missing / "source.json" if location == "parent" else missing
    output = missing / "output.json" if location == "child" else missing

    def forbidden(*args, **kwargs):
        pytest.fail("source namespace collision reached source intake")

    monkeypatch.setattr(cli, "_read", forbidden)
    assert cli.main(_args(paths, output)) == 2
    assert not missing.exists()


def test_source_alias_is_rechecked_after_comparison(tmp_path, monkeypatch):
    paths, _ = _inputs(tmp_path)
    output = tmp_path / "output.json"
    original, previous = proof.compare_evidence, paths["candidate"].read_bytes()

    def compare(*args, **kwargs):
        result = original(*args, **kwargs)
        try:
            os.link(paths["candidate"], output)
        except OSError:
            pytest.skip("hard links unavailable")
        return result

    monkeypatch.setattr(proof, "compare_evidence", compare)
    assert cli.main(_args(paths, output)) == 2
    assert paths["candidate"].read_bytes() == previous
    assert output.samefile(paths["candidate"])


@pytest.mark.parametrize("existing", [False, True])
@pytest.mark.parametrize("phase", ["stage", "replace-after-effect"])
def test_failed_publication_preserves_source_and_prior_destination(tmp_path, monkeypatch, existing, phase):
    paths, _ = _inputs(tmp_path)
    output = tmp_path / "output.json"
    if existing:
        output.write_bytes(b"KEEP")
    before = {name: path.read_bytes() for name, path in paths.items()}
    original = runtimeio.os.replace

    def replace(source, destination):
        if Path(source).name == "candidate" and Path(destination) == output:
            original(source, destination)
            raise OSError("synthetic after-effect failure")
        return original(source, destination)

    def fail(*args, **kwargs):
        raise OSError("synthetic staging failure")

    monkeypatch.setattr(runtimeio, "write_new_file", fail) if phase == "stage" else monkeypatch.setattr(runtimeio.os, "replace", replace)
    assert cli.main(_args(paths, output)) == 2
    assert output.exists() is existing
    if existing:
        assert output.read_bytes() == b"KEEP"
    assert {name: path.read_bytes() for name, path in paths.items()} == before
    assert not list(tmp_path.glob(".dsb-runtime-*"))
