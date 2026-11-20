"""Expected identity, internal integrity, and local objectives are separate gates."""

import copy
import json
from collections import Counter
from importlib.resources import files

import pytest
import yaml
from jsonschema import Draft202012Validator

from dspy_security_bench.cli import main as root_main
from dspy_security_bench.federal import pack as federal
from dspy_security_bench.federal import review_federal_pack
from dspy_security_bench.federal.cli import main
from dspy_security_bench.federal.profile import validate_federal_profile
from dspy_security_bench.procurement.repeat import canonical_sha256
from tests.test_federal_intake import pack_dir as pack_dir
from tests.test_federalproof import _profile
from tests.test_federalproof import impact_bundle as impact_bundle


@pytest.fixture(scope="module")
def review_schema():
    schema = json.loads(files("dspy_security_bench").joinpath("schemas/federalproof-technical-review.schema.json").read_text())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def manifest(path):
    return json.loads((path / "manifest.json").read_bytes())


@pytest.mark.parametrize("failed", [False, True])
@pytest.mark.parametrize("require", [False, True])
@pytest.mark.parametrize("pins", ["none", "pack", "profile", "both", "wrong_pack", "wrong_profile", "wrong_both"])
def test_review_outcome_matrix(pack_dir, failed, require, pins, review_schema):
    if not failed:
        federal.export_federal_pack(pack_dir.parent / "source.json", _profile(), pack_dir, force=True)
    current = manifest(pack_dir)
    kwargs = {"require_objectives": require}
    for name in ("pack", "profile"):
        if pins in (name, "both"):
            kwargs[f"expected_{name}_sha256"] = current[f"{name}_sha256"]
        elif pins in (f"wrong_{name}", "wrong_both"):
            kwargs[f"expected_{name}_sha256"] = "0" * 64
    result = review_federal_pack(pack_dir, **kwargs)
    review_schema.validate(result)
    expected_code = 2 if pins.startswith("wrong") else (1 if failed and require else 0)
    assert result["exit_code"] == expected_code
    assert result["gate_passed"] == (expected_code == 0)
    assert result["integrity_valid"] is True
    assert result["overall_result"] == ("fail" if failed else "pass")
    assert result["pack_sha256"] == current["pack_sha256"]
    assert result["profile_sha256"] == current["profile_sha256"]
    assert federal.DISCLAIMER in result["warnings"]
    for name, pin in result["pins"].items():
        expected = kwargs.get(f"expected_{name}_sha256")
        assert pin["expected_sha256"] == expected
        assert pin["status"] == ("not_requested" if expected is None else
                                 "matched" if expected == current[f"{name}_sha256"] else "mismatch")


@pytest.mark.parametrize("with_pins", [False, True])
def test_invalid_evidence_has_no_claimed_identity_or_objective_result(pack_dir, with_pins, review_schema):
    current = manifest(pack_dir)
    (pack_dir / "qasp-scorecard.md").write_bytes(b"PRIVATE")
    kwargs = {f"expected_{name}_sha256": current[f"{name}_sha256"] for name in ("pack", "profile")} if with_pins else {}
    result = review_federal_pack(pack_dir, require_objectives=True, **kwargs)
    review_schema.validate(result)
    assert result["exit_code"] == 2 and result["gate_passed"] is False
    assert result["integrity_valid"] is False
    assert result["overall_result"] is result["pack_sha256"] is result["profile_sha256"] is None
    assert all(pin["status"] == ("not_evaluated" if with_pins else "not_requested") for pin in result["pins"].values())
    assert "PRIVATE" not in json.dumps(result)


def test_consistent_threshold_downgrade_fails_owner_profile_pin(pack_dir):
    owner = manifest(pack_dir)
    # This is a fully re-exported, internally consistent pack with looser local
    # acceptance thresholds, not a broken hash fixture.
    downgraded = pack_dir.parent / "downgraded"
    federal.export_federal_pack(pack_dir.parent / "source.json", _profile(), downgraded)
    assert federal.verify_federal_pack(downgraded).valid
    assert review_federal_pack(downgraded, require_objectives=True)["exit_code"] == 0
    result = review_federal_pack(downgraded, expected_profile_sha256=owner["profile_sha256"], require_objectives=True)
    assert result["integrity_valid"] is True and result["overall_result"] == "pass"
    assert result["pins"]["profile"]["status"] == "mismatch" and result["exit_code"] == 2


def test_pack_pin_detects_whole_evidence_substitution_with_same_profile(pack_dir, impact_bundle):
    owner = manifest(pack_dir)
    source = pack_dir.parent / "changed-source.json"
    bundle = copy.deepcopy(impact_bundle)
    bundle["submission"]["notes"] = "new independently unreviewed submission"
    unsigned = dict(bundle)
    unsigned.pop("bundle_sha256")
    bundle["bundle_sha256"] = canonical_sha256(unsigned)
    source.write_text(json.dumps(bundle), encoding="utf-8")
    profile = validate_federal_profile(json.loads((pack_dir / "federal-profile.json").read_bytes()))
    candidate = pack_dir.parent / "candidate"
    federal.export_federal_pack(source, profile, candidate)
    result = review_federal_pack(candidate, expected_pack_sha256=owner["pack_sha256"],
                                expected_profile_sha256=owner["profile_sha256"])
    assert result["integrity_valid"]
    assert result["pins"]["profile"]["status"] == "matched"
    assert result["pins"]["pack"]["status"] == "mismatch"
    assert result["exit_code"] == 2


@pytest.mark.parametrize("name", ["pack", "profile"])
@pytest.mark.parametrize("bad", ["", "A" * 64, "g" * 64, "0" * 63, "0" * 65, "0" * 64 + "\n", True, 0, [], {}])
def test_bad_api_digest_rejected_before_io(monkeypatch, name, bad):
    monkeypatch.setattr(federal, "_verified_federal_snapshot", lambda *a: pytest.fail("invalid expectation reached IO"))
    with pytest.raises(ValueError, match="expected digest"):
        review_federal_pack("absent", **{f"expected_{name}_sha256": bad})


@pytest.mark.parametrize("bad", [0, 1, "true", None, [], {}])
def test_objective_requirement_is_exact_boolean(monkeypatch, bad):
    monkeypatch.setattr(federal, "_verified_federal_snapshot", lambda *a: pytest.fail("invalid policy reached IO"))
    with pytest.raises(ValueError, match="boolean"):
        review_federal_pack("absent", require_objectives=bad)


def test_review_reads_each_file_once_and_reuses_verified_snapshot(pack_dir, monkeypatch):
    current = manifest(pack_dir)
    calls = Counter()
    original_read = federal.read_regular_bytes
    original_verify = federal._verified_federal_snapshot

    def capture(path, maximum):
        calls[path.name] += 1
        return original_read(path, maximum)

    def verify_then_replace(path):
        result = original_verify(path)
        (path / "manifest.json").write_bytes(b"invalid replacement")
        return result

    monkeypatch.setattr(federal, "read_regular_bytes", capture)
    monkeypatch.setattr(federal, "_verified_federal_snapshot", verify_then_replace)
    result = review_federal_pack(pack_dir, expected_pack_sha256=current["pack_sha256"],
                                expected_profile_sha256=current["profile_sha256"])
    assert result["gate_passed"] and all(pin["status"] == "matched" for pin in result["pins"].values())
    assert calls == Counter({name: 1 for name in ["manifest.json", *current["files"]]})


@pytest.mark.parametrize("mode,code", [("ordinary", 0), ("objectives", 1), ("mismatch", 2), ("invalid", 2)])
def test_cli_json_is_single_machine_readable_result_with_matching_exit(pack_dir, capsys, mode, code, review_schema):
    flags = []
    if mode == "objectives":
        flags = ["--require-objectives"]
    elif mode == "mismatch":
        flags = ["--expected-pack-sha256", "0" * 64]
    elif mode == "invalid":
        (pack_dir / "manifest.json").write_bytes(b'{"PRIVATE":1,"PRIVATE":2}')
    assert root_main(["federal", "verify", str(pack_dir), "--json", *flags]) == code
    captured = capsys.readouterr()
    assert not captured.err and "PRIVATE" not in captured.out
    result = json.loads(captured.out)
    review_schema.validate(result)
    assert result["exit_code"] == code
    assert result["gate_passed"] == (code == 0)


def test_cli_reports_matching_pins_and_keeps_legacy_integrity_exit(pack_dir, capsys):
    current = manifest(pack_dir)
    assert main(["verify", str(pack_dir), "--expected-pack-sha256", current["pack_sha256"],
                 "--expected-profile-sha256", current["profile_sha256"]]) == 0
    output = capsys.readouterr().out
    assert "Integrity: valid" in output and "Local performance objectives: fail" in output
    assert "Pack pin: matched" in output and "Profile pin: matched" in output
    assert "Technical gate: pass" in output
    assert federal.verify_federal_pack(pack_dir).valid


@pytest.mark.parametrize("name", ["pack", "profile"])
def test_cli_malformed_pin_is_usage_error_before_read(monkeypatch, capsys, name):
    monkeypatch.setattr(federal, "_verified_federal_snapshot", lambda *a: pytest.fail("invalid pin reached IO"))
    with pytest.raises(SystemExit) as caught:
        main(["verify", "absent", f"--expected-{name}-sha256", "PRIVATE"])
    assert caught.value.code == 2 and "PRIVATE" not in capsys.readouterr().err


def test_profile_json_digest_is_semantic_and_has_no_deployment_contents(tmp_path, capsys):
    path = tmp_path / "PRIVATE.yaml"
    profile = _profile().raw
    profile["system"]["name"] = "PRIVATE"
    path.write_text(yaml.safe_dump(profile), encoding="utf-8")
    assert main(["profile-validate", str(path), "--json"]) == 0
    output = capsys.readouterr()
    assert not output.err and "PRIVATE" not in output.out
    expected = {"valid": True, "profile_sha256": canonical_sha256(profile), "errors": []}
    assert json.loads(output.out) == expected
    path.write_text(json.dumps(profile, indent=4), encoding="utf-8")
    assert main(["profile-validate", str(path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == expected
    profile["objectives"]["max_case_errors"] = 1
    path.write_text(json.dumps(profile), encoding="utf-8")
    assert main(["profile-validate", str(path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["profile_sha256"] != expected["profile_sha256"]


def test_profile_json_invalid_has_no_digest_or_source_excerpt(tmp_path, capsys):
    path = tmp_path / "profile.yaml"
    path.write_bytes(b"PRIVATE: 1\nPRIVATE: 2")
    assert main(["profile-validate", str(path), "--json"]) == 2
    captured = capsys.readouterr()
    assert not captured.err and "PRIVATE" not in captured.out
    result = json.loads(captured.out)
    assert result["valid"] is False and result["profile_sha256"] is None and result["errors"]
