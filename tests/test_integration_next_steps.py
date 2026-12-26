"""Next steps should be safe to copy without opting into a live run."""

import json
import os
import shlex

import pytest

from dspy_security_bench.cli import main


def _commands(output):
    return [line.strip() for line in output.splitlines() if line.strip().startswith("dspy-security-bench ")]


@pytest.mark.parametrize("root", [".", "team's app; $(ignored) & $TOKEN", "-project"])
def test_scaffold_and_doctor_offer_only_quoted_static_commands(tmp_path, monkeypatch, capsys, root):
    monkeypatch.chdir(tmp_path)
    assert main(["integrate", "--framework", "mcp", "--runner", "callback:run", f"--root={root}"]) == 0
    output = capsys.readouterr().out
    doctor, scan = _commands(output)
    assert "POSIX shell" in output and "budget" in output
    for line, subcommand, option, mode in (
        (doctor, "doctor", "--root", "--manifest-only"),
        (scan, "scan", "--integration-root", "--plan"),
    ):
        assert shlex.quote(root) in line
        selection = [f"{option}={root}"] if root.startswith("-") else [option, root]
        assert shlex.split(line) == ["dspy-security-bench", subcommand, *selection, mode]

    # No callback module exists. Declarative doctor must still work as printed.
    args = shlex.split(doctor)[1:]
    assert main(args) == 0
    assert _commands(capsys.readouterr().out) == [scan]
    assert main([*args, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["target_import_attempted"] is False
    monkeypatch.setenv("LITELLM_LOCAL_MODEL_COST_MAP", "True")
    assert main(shlex.split(scan)[1:]) == 0
    assert "without importing target code" in capsys.readouterr().out


@pytest.mark.skipif(os.name == "nt", reason="Windows forbids control characters in filenames")
def test_nonprinting_root_uses_project_directory_instructions(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    root = "line\nforged\x1b[31m"
    assert main(["integrate", "--framework", "mcp", "--runner", "callback:run", "--root", root]) == 0
    output = capsys.readouterr().out
    assert "\nforged" not in output and "\x1b" not in output
    assert "from the selected project directory" in output
    assert _commands(output) == [
        "dspy-security-bench doctor --root . --manifest-only",
        "dspy-security-bench scan --integration-root . --plan",
    ]


def test_no_manifest_scan_hint_after_failed_or_overridden_doctor(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["doctor", "--manifest-only"]) == 1
    assert not _commands(capsys.readouterr().out)
    args = ["integrate", "--framework", "mcp", "--runner", "callback:run", "--no-workflow"]
    assert main([*args, "--dry-run"]) == 0
    assert not _commands(capsys.readouterr().out)
    assert main(args) == 0
    capsys.readouterr()
    assert main(["doctor", "--manifest-only", "--agent", "other:build"]) == 0
    assert not _commands(capsys.readouterr().out)
