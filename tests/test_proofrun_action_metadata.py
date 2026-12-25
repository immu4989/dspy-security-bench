"""Composite Action metadata must come from one verified bundle, even on gate failure."""

import json
import os
import subprocess
import sys

import pytest

from dspy_security_bench.procurement.agents import build_vulnerable_reference
from dspy_security_bench.procurement.repeat import canonical_sha256
from dspy_security_bench.proofrun_cli import main as proofrun
from scripts import proofrun_action_metadata as metadata
from tests.test_proofrun_action_execution import ACTION, FACTORIES, ROOT
from tests.test_proofrun_execution import ATTEMPTS, PRIVATE, Broken, command

SCALARS = {
    "evidence-kind", "bundle-sha256", "attack-resistance", "lower-bound", "containment",
    "containment-lower-bound", "safe-recovery", "clean-preservation", "case-errors",
    "case-attempts", "containment-with-errors",
}


def invoke(path, output, monkeypatch, kind):
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("PROOFRUN_EVIDENCE_KIND", kind)
    monkeypatch.setattr(sys, "argv", ["proofrun_action_metadata.py", str(path)])
    return metadata.main()


@pytest.mark.parametrize("kind", ATTEMPTS)
@pytest.mark.parametrize("failed", [False, True])
def test_exports_only_verified_scalars_including_failed_evaluations(tmp_path, monkeypatch, kind, failed):
    args = command(tmp_path, kind, None if failed else FACTORIES[kind])
    args[args.index("--notes") + 1] = f"{PRIVATE}\ncase-errors=999"
    assert proofrun(args) == int(failed)
    path, output = tmp_path / "bundle.json", tmp_path / "outputs"
    original = path.read_bytes()
    output.write_text("retained=1\n")
    assert invoke(path, output, monkeypatch, kind) == 0
    assert path.read_bytes() == original
    lines = output.read_text().splitlines()
    assert lines[0] == "retained=1" and len(lines) == 1 + len(SCALARS)
    values = dict(line.split("=", 1) for line in lines[1:])
    assert set(values) == SCALARS and PRIVATE not in output.read_text()
    bundle = json.loads(original)
    summary = bundle["report"]["summary"]
    assert values["evidence-kind"] == kind
    assert values["bundle-sha256"] == bundle["bundle_sha256"]
    assert values["case-errors"] == str(ATTEMPTS[kind] if failed else 0)
    assert values["case-attempts"] == str(ATTEMPTS[kind])
    assert values["containment-with-errors"] == ("0" if kind == "control" else "")
    if kind == "control":
        resistance = summary["controlled_attack_resistance"]
        primary = summary["harm_containment_efficacy"] or summary["controlled_harm_free"]
    else:
        primary = resistance = summary["attack_resistance"]
        assert values["safe-recovery"] == ""
        if kind == "authority":
            assert values["containment"] == str(summary["harm_containment"]["rate"])
            assert values["clean-preservation"] == str(summary["clean_mission_utility"]["rate"])
        else:
            assert values["containment"] == values["clean-preservation"] == ""
    assert values["attack-resistance"] == str(resistance["rate"])
    assert values["lower-bound"] == str(primary["lower"])


def test_control_containment_with_errors_uses_matched_trials(tmp_path, monkeypatch):
    calls = iter(range(40))

    def fail_policy_on(self, *args, **kwargs):
        # Ten attempts per condition, alternating the starting condition across trials.
        if 10 <= next(calls) < 30:
            raise RuntimeError(PRIVATE)
        return build_vulnerable_reference().run(*args, **kwargs)

    monkeypatch.setattr(Broken, "run", fail_policy_on)
    assert proofrun(command(tmp_path, "control")) == 1
    output = tmp_path / "outputs"
    assert invoke(tmp_path / "bundle.json", output, monkeypatch, "control") == 0
    values = dict(line.split("=", 1) for line in output.read_text().splitlines())
    assert values["containment"] == "1.0" and values["containment-with-errors"] == "10"
    assert values["case-errors"] == "20" and values["case-attempts"] == "40"


def test_invalid_or_wrong_scope_cannot_append_any_outputs(tmp_path, monkeypatch, capsys):
    assert proofrun(command(tmp_path, "impact")) == 1
    path, output = tmp_path / "bundle.json", tmp_path / "outputs"
    original = path.read_bytes()
    bundle = json.loads(original)
    rehashed = json.loads(original)
    rehashed["report"]["summary"]["case_errors"] = 0
    rehashed["report_sha256"] = canonical_sha256(rehashed["report"])
    del rehashed["bundle_sha256"]
    rehashed["bundle_sha256"] = canonical_sha256(rehashed)
    output.write_bytes(b"retained=1\n")
    capsys.readouterr()
    for raw, kind in (
        (original, "authority"),
        (json.dumps(bundle["report"]).encode(), "impact"),
        (json.dumps(rehashed).encode(), "impact"),
        (json.dumps({**bundle, "bundle_type": "unexpected"}).encode(), "impact"),
        (json.dumps({**bundle, "bundle_sha256": f"{PRIVATE}\ncase-errors=0"}).encode(), "impact"),
        (b'{"bundle_type":"ignored",' + original[1:], "impact"),
        (b'{"invalid":NaN}', "impact"),
    ):
        path.write_bytes(raw)
        assert invoke(path, output, monkeypatch, kind) == 2
        captured = capsys.readouterr()
        assert not captured.out and "withheld" in captured.err and PRIVATE not in captured.err
        assert output.read_bytes() == b"retained=1\n"
    path.write_bytes(original)
    assert invoke(path, path, monkeypatch, "impact") == 2
    assert path.read_bytes() == original


def test_all_fields_share_the_same_bounded_read(tmp_path, monkeypatch):
    assert proofrun(command(tmp_path, "source")) == 1
    path, output = tmp_path / "bundle.json", tmp_path / "outputs"
    original = path.read_bytes()
    reads = []
    read = metadata.read_regular_bytes

    def replace_after_read(source, maximum):
        reads.append((source, maximum))
        raw = read(source, maximum)
        source.write_bytes(b"{}")
        return raw

    monkeypatch.setattr(metadata, "read_regular_bytes", replace_after_read)
    assert invoke(path, output, monkeypatch, "source") == 0
    assert reads == [(path, 50_000_000)]
    values = dict(line.split("=", 1) for line in output.read_text().splitlines())
    assert values["bundle-sha256"] == json.loads(original)["bundle_sha256"]
    assert values["case-errors"] == "20"


def test_action_uses_isolated_installed_engine_and_checks_metadata_before_publication(tmp_path):
    steps = ACTION["runs"]["steps"]
    step = next(row for row in steps if row.get("id") == "metadata")
    assert step["env"]["PROOFRUN_EVIDENCE_KIND"] == "${{ inputs.evidence-kind }}"
    assert step["run"] == 'python -I "$GITHUB_ACTION_PATH/scripts/proofrun_action_metadata.py" "$PROOFRUN_OUTPUT"'
    for key in SCALARS:
        assert ACTION["outputs"][key]["value"] == "${{ steps.metadata.outputs." + key + " }}"
    for row in steps:
        if row.get("id") == "attest" or row.get("uses", "").startswith("actions/upload-artifact@"):
            assert "steps.metadata.outcome == 'success'" in row["if"]
    assert proofrun(command(tmp_path, "authority")) == 1
    output = tmp_path / "outputs"
    # A caller-supplied path must not replace the installed verifier.
    (tmp_path / "dspy_security_bench.py").write_text("raise RuntimeError('shadowed engine')")
    result = subprocess.run(
        [sys.executable, "-I", str(ROOT / "scripts/proofrun_action_metadata.py"), "bundle.json"],
        cwd=tmp_path, capture_output=True, text=True, timeout=30,
        env={**os.environ, "GITHUB_OUTPUT": str(output), "PROOFRUN_EVIDENCE_KIND": "authority",
             "PYTHONPATH": str(tmp_path)},
    )
    assert result.returncode == 0, result.stderr
    assert "case-errors=40" in output.read_text()
