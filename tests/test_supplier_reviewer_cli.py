"""The portable and installed portfolio commands share one recipient contract."""

import hashlib
import json
import os
from pathlib import Path

import pytest

from dspy_security_bench.supplychain import cli, portfolio, portfolio_cli

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
MANIFEST = EXAMPLES / "ai-supplier-portfolio.json"
POLICY = EXAMPLES / "ai-bom-disclosure-policy.json"
PRIVATE = "private-supplier-canary"
COMMANDS = [
    pytest.param(cli.main, "intake-ai-portfolio", "verify-ai-portfolio", id="installed"),
    pytest.param(portfolio_cli.main, "create", "verify", id="portable"),
]


def _inputs():
    return ["--manifest", str(MANIFEST), "--policy", str(POLICY), "--source-root", str(EXAMPLES)]


@pytest.mark.parametrize("run,create,verify", COMMANDS)
@pytest.mark.parametrize("operation,option", [
    *((op, flag) for op in ("create", "verify") for flag in ("--manifest", "--policy", "--source-root")),
    ("create", "--out-dir"),
    ("verify", "--expected-manifest-file-sha256"),
    ("verify", "--expected-policy-file-sha256"),
])
def test_repeated_inputs_stop_before_io(run, create, verify, operation, option, monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail("ambiguous command must stop before touching evidence or output")

    monkeypatch.setattr(portfolio_cli, "check_new_directory", forbidden)
    monkeypatch.setattr(portfolio_cli, "read_json_object", forbidden)
    monkeypatch.setattr(portfolio, "read_json_snapshot", forbidden)
    args = [create, "--out-dir", "pack"] if operation == "create" else [verify, "pack", "--json"]
    args.extend(_inputs())
    if option.endswith("-sha256"):
        args.extend([option, "0" * 64])
        duplicate = "a" * 64
    else:
        duplicate = PRIVATE
    with pytest.raises(SystemExit) as stopped:
        run([*args, f"{option}={duplicate}"])
    assert stopped.value.code == 2
    out, err = capsys.readouterr()
    assert not out and err and duplicate not in err


@pytest.mark.parametrize("args", [
    [PRIVATE],
    ["create", *_inputs(), "--out-dir", "pack", f"--out={PRIVATE}"],
    ["verify", "pack", *_inputs(), "--json", "--expected-manifest-file-sh", PRIVATE],
])
def test_portable_usage_errors_do_not_echo_unrecognized_arguments(args, capsys):
    with pytest.raises(SystemExit) as stopped:
        portfolio_cli.main(args)
    assert stopped.value.code == 2
    out, err = capsys.readouterr()
    assert not out and err and PRIVATE not in err


@pytest.mark.parametrize("run,create,verify", COMMANDS)
@pytest.mark.parametrize("option", ["--manifest", "--policy", "--source-root"])
def test_invalid_common_inputs_withhold_details(run, create, verify, option, tmp_path, capsys):
    path = tmp_path / PRIVATE
    if option != "--source-root":
        path.write_text(json.dumps({"owner": PRIVATE, "supplier_id": PRIVATE}), encoding="utf-8")
    args = _inputs()
    args[args.index(option) + 1] = str(path)
    pack = tmp_path / "review"
    assert run([create, "--out-dir", str(pack), *args]) == 2
    out, err = capsys.readouterr()
    assert not out and err and PRIVATE not in err and str(tmp_path) not in err
    assert not pack.exists()
    assert run([verify, str(pack), *args, "--json"]) == 2
    out, err = capsys.readouterr()
    assert not err and PRIVATE not in out and str(tmp_path) not in out
    result = json.loads(out)
    assert not result["verified"] and result["summary"] is None
    assert result["decision"] == "not_evaluated" and result["exit_code"] == 2


@pytest.mark.parametrize("run,create,verify", COMMANDS)
def test_fresh_pack_is_private_even_under_permissive_umask(run, create, verify, tmp_path):
    pack = tmp_path / "review"
    if os.name == "posix":
        previous = os.umask(0)
    try:
        assert run([create, "--out-dir", str(pack), *_inputs()]) == 0
    finally:
        if os.name == "posix":
            os.umask(previous)
    assert (pack / "suppliers/fictional-supplier-a/manifest.json").is_file()
    for path in (pack, *pack.rglob("*")):
        assert not path.is_symlink()
        if os.name == "posix":
            assert path.stat().st_mode & 0o077 == 0, path


def test_owner_pinned_receipts_are_byte_identical(tmp_path, capsys):
    pack = str(tmp_path / PRIVATE)
    assert cli.main(["intake-ai-portfolio", "--out-dir", pack, *_inputs()]) == 0
    out, err = capsys.readouterr()
    assert not err and PRIVATE not in out
    manifest_pin = hashlib.sha256(MANIFEST.read_bytes()).hexdigest()
    policy_pin = hashlib.sha256(POLICY.read_bytes()).hexdigest()
    args = [pack, *_inputs(), "--expected-manifest-file-sha256", manifest_pin,
            f"--expected-policy-file-sha256={policy_pin}", "--fail-on-findings", "--json"]
    assert cli.main(["verify-ai-portfolio", *args]) == 1
    native, err = capsys.readouterr()
    assert not err
    assert portfolio_cli.main(["verify", *args]) == 1
    portable, err = capsys.readouterr()
    assert not err and portable == native
    for value in (PRIVATE, str(tmp_path), "fictional-supplier-a", manifest_pin, policy_pin):
        assert value not in portable
    result = json.loads(portable)
    assert result["verified"] and result["pins"] == {"manifest": "matched", "policy": "matched"}
    assert result["decision"] == "owner_review_required" and result["exit_code"] == 1
    assert result["summary"]["evaluated"] == 2 and result["summary"]["finding_count"] == 8
