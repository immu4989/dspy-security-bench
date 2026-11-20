"""Deployment requirements must have one bounded, explicit interpretation."""

import os
import subprocess
import sys
import traceback

import pytest
import yaml

from dspy_security_bench.federal import profile as profiles
from dspy_security_bench.federal.cli import main
from dspy_security_bench.scan import yaml_config
from dspy_security_bench.yamlio import BoundedSafeLoader
from tests.test_federalproof import _profile


def valid_yaml():
    return yaml.safe_dump(_profile().raw, sort_keys=False, allow_unicode=True)


@pytest.mark.parametrize("source", [
    b"PRIVATE: 1\nPRIVATE: 2", b"profile_schema_version: 1\nprofile_schema_version: 1",
    b"system: {<<: {name: PRIVATE}}", b"system: &item {name: *item}",
    b"system: &item {name: PRIVATE}\ngovernance: *item", b"system: {name: *PRIVATE}",
    b"system: {name: .nan}", b"system: {name: .inf}", b"system: {name: 1.0e+999}",
    b"system: {name: 2026-11-19}", b"system: {name: !!binary UFJJVkFURQ==}",
    b"system: {name: !!set {PRIVATE: null}}", b"system: {name: !!python/object:PRIVATE {}}",
    b'system: {name: "\\uD800"}', b"system: {name: !!float PRIVATE}",
    b"system: {name: !!int PRIVATE}", b"system: {name: !!bool PRIVATE}",
    b"system: {name: " + b"9" * 129 + b"}", b"system: " + b"[" * 51 + b"0" + b"]" * 51,
    b"system: [" + b"PRIVATE," * 10_001 + b"]", b"? [PRIVATE]\n: value",
    b"system: {name: \xff}", b"system: {name: [PRIVATE}",
    b"{}\n---\nPRIVATE: 1", b"PRIVATE: 1\n2: value",
], ids=["duplicate", "identical-duplicate", "merge", "cycle", "collection-alias", "unknown-alias",
        "nan", "infinity", "overflow-float", "timestamp", "binary", "set", "python-object",
        "surrogate", "invalid-float", "invalid-int", "invalid-bool", "numeric-length", "depth",
        "nodes", "collection-key", "invalid-utf8", "syntax", "multiple-documents", "mixed-key-types"])
def test_hostile_profile_is_rejected_without_source_disclosure(tmp_path, source, capsys):
    path = tmp_path / "profile.yaml"
    path.write_bytes(source)
    with pytest.raises(ValueError) as caught:
        profiles.load_federal_profile(path)
    assert "PRIVATE" not in "".join(traceback.format_exception(caught.value))
    assert main(["profile-validate", str(path)]) == 2
    assert "PRIVATE" not in capsys.readouterr().err


@pytest.mark.parametrize("section", [None, "system", "governance", "objectives"])
def test_duplicate_schema_member_cannot_silently_override_requirements(tmp_path, section):
    source = valid_yaml()
    if section is None:
        source += "profile_schema_version: 1\n"
    else:
        field, value = next(iter(_profile().raw[section].items()))
        source = source.replace(f"{section}:\n", f"{section}:\n  {field}: {value}\n")
    path = tmp_path / "profile.yaml"
    path.write_text(source, encoding="utf-8")
    with pytest.raises(ValueError, match="unambiguous"):
        profiles.load_federal_profile(path)


@pytest.mark.parametrize("value", [True, False, 1.0, "1", [], {}, None])
def test_profile_schema_version_requires_exact_integer(value):
    profile = _profile().raw
    profile["profile_schema_version"] = value
    with pytest.raises(ValueError, match="profile_schema_version"):
        profiles.validate_federal_profile(profile)


@pytest.mark.parametrize("field", ["high_impact", "data_classification"])
@pytest.mark.parametrize("value", [[], {}, None, True, 1])
def test_unhashable_or_wrong_type_enum_becomes_validation_error(field, value):
    profile = _profile().raw
    profile["system"][field] = value
    with pytest.raises(ValueError, match=field):
        profiles.validate_federal_profile(profile)


@pytest.mark.parametrize("section", [None, "system", "governance", "objectives"])
def test_unknown_keys_are_not_echoed_or_sorted_against_other_types(section):
    profile = _profile().raw
    target = profile if section is None else profile[section]
    target.update({"PRIVATE": 1, 2: "PRIVATE"})
    with pytest.raises(ValueError, match="unsupported fields") as caught:
        profiles.validate_federal_profile(profile)
    assert "PRIVATE" not in str(caught.value)


@pytest.mark.parametrize("field", ["assessment_plan_uri", "system_security_plan_uri"])
def test_malformed_uri_reports_schema_field_without_private_value(field):
    profile = _profile().raw
    profile["system"][field] = "https://[PRIVATE"
    with pytest.raises(ValueError, match=field) as caught:
        profiles.validate_federal_profile(profile)
    assert "PRIVATE" not in "".join(traceback.format_exception(caught.value))


def test_profile_byte_limit_inclusive_and_checked_before_parser(tmp_path, monkeypatch):
    source = valid_yaml().encode("utf-8")
    path = tmp_path / "profile.yaml"
    path.write_bytes(source)
    monkeypatch.setattr(profiles, "MAX_PROFILE_BYTES", len(source))
    assert profiles.load_federal_profile(path).raw == _profile().raw
    path.write_bytes(source + b" ")
    monkeypatch.setattr(profiles.yaml, "load", lambda *a, **k: pytest.fail("oversized input reached parser"))
    with pytest.raises(ValueError, match="bounded"):
        profiles.load_federal_profile(path)


def test_profile_is_read_once(tmp_path, monkeypatch):
    path = tmp_path / "profile.yaml"
    path.write_text(valid_yaml(), encoding="utf-8")
    original = profiles.read_regular_bytes
    calls = []

    def capture(path, maximum):
        calls.append((path, maximum))
        raw = original(path, maximum)
        path.write_bytes(b"invalid replacement")
        return raw

    monkeypatch.setattr(profiles, "read_regular_bytes", capture)
    assert profiles.load_federal_profile(path).raw == _profile().raw
    assert calls == [(path, profiles.MAX_PROFILE_BYTES)]


@pytest.mark.parametrize("consumer", [profiles.load_federal_profile, yaml_config.load_config_yaml],
                         ids=["federal", "scan"])
@pytest.mark.parametrize("kind", ["directory", "symlink", "dangling-symlink"])
def test_configuration_requires_ordinary_final_file(tmp_path, consumer, kind):
    source = tmp_path / "source.yaml"
    source.write_text(valid_yaml(), encoding="utf-8")
    path = tmp_path / "input"
    if kind == "directory":
        path.mkdir()
    else:
        try:
            path.symlink_to(source if kind == "symlink" else tmp_path / "absent")
        except OSError as exc:
            pytest.skip(f"symlink creation unavailable: {exc.errno}")
    with pytest.raises(ValueError):
        consumer(path)
    assert source.read_text(encoding="utf-8") == valid_yaml()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX only")
@pytest.mark.parametrize("consumer", ["federal", "scan"])
def test_configuration_fifo_never_waits_for_writer(tmp_path, consumer):
    path = tmp_path / "input.yaml"
    os.mkfifo(path)
    code = """
import sys
from dspy_security_bench.federal.profile import load_federal_profile
from dspy_security_bench.scan.yaml_config import load_config_yaml
try:
    (load_federal_profile if sys.argv[1] == 'federal' else load_config_yaml)(sys.argv[2])
except ValueError:
    raise SystemExit(2)
"""
    result = subprocess.run([sys.executable, "-c", code, consumer, str(path)],
                            capture_output=True, timeout=5, check=False)
    assert result.returncode == 2


def test_quoted_enum_date_unicode_and_scalar_alias_remain_supported(tmp_path):
    source = valid_yaml().replace("system_owner: Program manager", "system_owner: &owner 'café — 雪'")
    source = source.replace("risk_owner: Authorizing official", "risk_owner: *owner")
    source = source.replace("name: Benefits Research Assistant", "name: '2026-11-19'")
    path = tmp_path / "profile.yaml"
    path.write_text(source, encoding="utf-8")
    profile = profiles.load_federal_profile(path)
    assert profile.system["name"] == "2026-11-19"
    assert profile.system["high_impact"] == "no"
    assert profile.governance["system_owner"] == profile.governance["risk_owner"] == "café — 雪"


@pytest.mark.parametrize("keyword", ["max_depth", "max_nodes", "max_number_chars"])
@pytest.mark.parametrize("value", [True, 0, -1, 1.0])
def test_shared_loader_rejects_invalid_budgets(keyword, value):
    with pytest.raises(ValueError, match="positive integers"):
        BoundedSafeLoader("{}", **{keyword: value})


def test_profile_loader_does_not_change_global_safe_loader():
    assert yaml.safe_load("name: 2026-11-19")["name"].year == 2026
    assert yaml.safe_load("name: a\nname: b") == {"name": "b"}


def test_invalid_profile_cannot_reach_export(tmp_path, monkeypatch):
    path = tmp_path / "profile.yaml"
    path.write_text("PRIVATE: 1\nPRIVATE: 2", encoding="utf-8")
    monkeypatch.setattr("dspy_security_bench.federal.cli.export_federal_pack",
                        lambda *a, **k: pytest.fail("invalid profile reached export"))
    assert main(["export", "absent-evidence.json", "--profile", str(path),
                 "--out-dir", str(tmp_path / "pack"), "--force"]) == 2
    assert not (tmp_path / "pack").exists()


def test_unquoted_yaml_boolean_is_not_coerced_to_high_impact_text(tmp_path):
    path = tmp_path / "profile.yaml"
    path.write_text(valid_yaml().replace("high_impact: 'no'", "high_impact: no"), encoding="utf-8")
    with pytest.raises(ValueError, match="system.high_impact"):
        profiles.load_federal_profile(path)
