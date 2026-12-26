"""Plan references are independent of outcome scoring and optional for archived evidence."""

import json
from importlib.resources import files

import jsonschema
import pytest

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.scan.cli import main
from dspy_security_bench.scan.compare import compare_scan_evidence, verify_scan_comparison
from dspy_security_bench.scan.compare_html import render_scan_comparison_html
from dspy_security_bench.scan.config import GateSpec
from dspy_security_bench.scan.evidence import (
    build_scan_evidence,
    evidence_policy,
    verify_scan_evidence,
    write_scan_evidence,
)
from dspy_security_bench.scan.policy_review import review_scan_policy, verify_policy_review
from tests.test_scan_evidence import artifact, rehash, rows, scope
from tests.test_watch_scan_clean import _capture

PIN = "ad" * 32
OTHER = "be" * 32


def _validator(name):
    schema = files("dspy_security_bench.schemas").joinpath(f"{name}.schema.json")
    return jsonschema.Draft202012Validator(json.loads(schema.read_text(encoding="utf-8")))


def _capture_with(pin, version=1):
    if version == 4:
        source = _capture([0, 1], [1, 0], budgeted=True)
        return build_scan_evidence(source["scope"], source["policy"], source["observations"],
                                   clean_observations=source["clean_observations"], scan_plan_sha256=pin)
    gate = {1: GateSpec(), 2: GateSpec(min_utility=0.4), 3: GateSpec(min_joint_success=0.6)}[version]
    return build_scan_evidence(scope(), evidence_policy(gate, "error"), rows(), scan_plan_sha256=pin)


@pytest.mark.parametrize("version", [1, 2, 3, 4])
def test_optional_plan_reference_replays_for_every_measurement_form(version):
    old, first, second = (_capture_with(pin, version) for pin in (None, PIN, OTHER))
    assert "scan_plan_sha256" not in old
    assert first["schema_version"] == version
    assert set(first) == set(old) | {"scan_plan_sha256"}
    assert {k for k in old if old[k] != first[k]} == {"claim_boundary", "evidence_sha256"}
    assert len({src["evidence_sha256"] for src in (old, first, second)}) == 3
    check = _validator("scan-evidence")
    for src in old, first, second:
        check.validate(src)
        assert verify_scan_evidence(src, src["evidence_sha256"]) == old["report"]
    assert verify_scan_evidence(first, first["evidence_sha256"], expected_plan_sha256=PIN) == old["report"]
    for src in old, second:
        with pytest.raises(ValueError, match="scan plan"):
            verify_scan_evidence(src, expected_plan_sha256=PIN)
    # Reassigning even a valid reference invalidates the original evidence ID.
    first["scan_plan_sha256"] = OTHER
    with pytest.raises(ValueError, match="recompute"):
        verify_scan_evidence(first, expected_plan_sha256=OTHER)
    original = first["evidence_sha256"]
    rehash(first)
    with pytest.raises(ValueError, match="retained digest"):
        verify_scan_evidence(first, original, expected_plan_sha256=OTHER)


@pytest.mark.parametrize("bad", [None, False, {}, [], 1, "", "0" * 63, PIN.upper(), PIN + "\n", "é" * 64])
def test_present_invalid_pins_never_fall_back_to_legacy(bad):
    doc = artifact()
    doc["scan_plan_sha256"] = bad
    rehash(doc)
    assert not _validator("scan-evidence").is_valid(doc)
    with pytest.raises(ValueError, match="scan plan"):
        verify_scan_evidence(doc)
    if bad is not None:
        with pytest.raises(ValueError, match="scan plan"):
            _capture_with(bad)
        with pytest.raises(ValueError, match="scan plan"):
            verify_scan_evidence(artifact(), expected_plan_sha256=bad)


@pytest.mark.parametrize("a,b,message", [
    (PIN, OTHER, "Different preflight plans"),
    (PIN, PIN, "same preflight plan"),
    (PIN, None, "Only one capture"),
    (None, PIN, "Only one capture"),
    (None, None, None),
])
def test_upgrades_show_both_references_without_changing_frozen_scope_or_verdict(a, b, message):
    first, second = _capture_with(a), _capture_with(b)
    result = compare_scan_evidence(first, second)
    _validator("scan-comparison").validate(result)
    verify_scan_comparison(result, first, second)
    assert result["summary"]["comparison_requirements_met"] and not result["changed_cases"]
    assert not result["source_review"]["gate_policy_changed"]
    html = render_scan_comparison_html(result)
    if message is None:
        assert "scan_plan_references" not in result["source_review"] and "Before plan" not in html
        return
    assert message in html and (a or "Not recorded") in html and (b or "Not recorded") in html
    references = result["source_review"]["scan_plan_references"]
    assert references == {"before": a, "after": b}
    references["before"] = "1" * 64
    del result["comparison_sha256"]
    result["comparison_sha256"] = canonical_sha256(result)
    with pytest.raises(ValueError):
        verify_scan_comparison(result, first, second)


def test_policy_sensitivity_keeps_the_reference_only_on_the_original():
    source = _capture_with(PIN, 4)
    result = review_scan_policy(source, dict(source["policy"], min_utility=1))
    assert verify_policy_review(result, source["evidence_sha256"])["policy_changed"]
    assert result["source_evidence"]["scan_plan_sha256"] == PIN
    assert json.dumps(result).count(PIN) == 1


def test_recorded_reference_and_checked_pin_are_distinct_in_terminal_and_html(tmp_path, capsys):
    target = tmp_path / "scan.json"
    doc = write_scan_evidence(target, scope(), artifact()["policy"], rows(), scan_plan_sha256=PIN)
    args = ["verify", str(target), "--expected-sha256", doc["evidence_sha256"]]
    for suffix, options, label in [
        ("info", [], "Recorded reference only"),
        ("match", ["--expected-plan-sha256", PIN], "Plan digest matched; plan file not checked"),
    ]:
        page = tmp_path / f"{suffix}.html"
        assert main([*args, *options, "--html", str(page)]) == 0
        for content in (capsys.readouterr().out, page.read_text(encoding="utf-8")):
            assert label in content and PIN in content and doc["evidence_sha256"] in content
            assert "file, scope, gate and baseline matched" not in content


def test_plan_verification_requires_an_independent_pin_and_strict_bounded_json(tmp_path, capsys):
    target = tmp_path / "scan.json"
    write_scan_evidence(target, scope(), artifact()["policy"], rows(), scan_plan_sha256=PIN)
    plan, page = tmp_path / "PRIVATE-file.json", tmp_path / "review.html"
    args = ["verify", str(target), "--reviewed-plan", str(plan), "--html", str(page)]
    assert main(args) == 2
    assert "requires --expected-plan-sha256" in capsys.readouterr().err
    for raw in [b"[]", b'{"PRIVATE": 1, "PRIVATE": 1}', b"\xff", b"{}", b'{"PRIVATE":NaN}']:
        plan.write_bytes(raw)
        assert main([*args, "--expected-plan-sha256", PIN]) == 2
        assert "PRIVATE" not in capsys.readouterr().err and not page.exists()


def test_unpinned_archived_evidence_cannot_acquire_a_post_hoc_reference(tmp_path, capsys):
    doc = artifact()
    target, page = tmp_path / "old.json", tmp_path / "old.html"
    target.write_text(json.dumps(doc), encoding="utf-8")
    assert main(["verify", str(target), "--expected-plan-sha256", PIN, "--html", str(page)]) == 2
    assert not page.exists() and "no scan plan was recorded" in capsys.readouterr().err
    assert main(["verify", str(target), "--html", str(page)]) == 0
    assert "Preflight plan SHA-256" not in page.read_text(encoding="utf-8")
