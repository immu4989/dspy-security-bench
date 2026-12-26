"""JUnit describes verified study requirements; it is not an execution log."""

import json
import os
import xml.etree.ElementTree as ET

import pytest

from dspy_security_bench.scan.cli import main
from dspy_security_bench.scan.study import build_study_plan


@pytest.fixture
def study(tmp_path):
    folder = tmp_path / "PRIVATE-study"
    assert main(["study", "demo", "--include-clean-controls", "--out", str(folder)]) == 0
    manifest, bundle = folder / "manifest.json", folder / "bundle.json"
    assert main(["study", "bundle", str(manifest), "--out", str(bundle)]) == 0
    return manifest, bundle


def _check_xml(path, *, tests, failures, skipped):
    raw = path.read_bytes()
    root = ET.fromstring(raw)
    assert root.tag == "testsuites"
    suite, = root.findall("testsuite")
    for node in (root, suite):
        assert [int(node.attrib[k]) for k in ("tests", "failures", "skipped", "errors")] == [tests, failures, skipped, 0]
    cases = root.findall("testsuite/testcase")
    assert len(cases) == tests
    assert len({case.attrib["name"] for case in cases}) == tests
    assert sum(case.find("failure") is not None for case in cases) == failures
    assert sum(case.find("skipped") is not None for case in cases) == skipped
    assert not root.findall(".//error")
    assert b"not a new execution" in raw
    for label in (b"PRIVATE", b"fictional-clean-consistency", b"trial-001", b"case-4", b"case-5"):
        assert label not in raw
    if os.name == "posix":
        assert path.stat().st_mode & 0o077 == 0
    return raw


@pytest.mark.parametrize("strict", [False, True])
def test_manifest_and_bundle_emit_identical_junit_before_shortfall_exit(study, tmp_path, monkeypatch, strict):
    manifest, bundle = study
    saved = json.loads(bundle.read_bytes())
    pin = ["--expected-plan-sha256", saved["study"]["plan"]["plan_sha256"]]
    commands = [
        ["review", str(manifest), "--verify", str(manifest.with_name("study.json"))],
        ["verify-bundle", str(bundle), "--expected-bundle-sha256", saved["bundle_sha256"]],
    ]
    results = []
    for command in commands:
        folder = tmp_path / command[0]
        folder.mkdir()
        monkeypatch.chdir(folder)
        args = ["study", *command, *pin, "--html", "review.html", "--junit", "PRIVATE-results.xml"]
        if strict:
            args.append("--fail-on-shortfalls")
        assert main(args) == int(strict)
        assert (folder / "review.html").is_file()
        results.append(_check_xml(folder / "PRIVATE-results.xml", tests=3, failures=1, skipped=0))
    assert results[0] == results[1]
    failed, = [case for case in ET.fromstring(results[0]).iter("testcase") if case.find("failure") is not None]
    assert "clean_consistency" in failed.attrib["name"]


@pytest.mark.parametrize("complete,floor,tests,failures,skipped", [
    (0, 0, 3, 1, 2), (1, 0.5, 3, 1, 1), (1, None, 2, 1, 0),
    (2, None, 2, 0, 0), (2, 0.5, 3, 0, 0),
])
def test_incomplete_coverage_and_optional_clean_floor_are_distinct(
    study, tmp_path, complete, floor, tests, failures, skipped,
):
    manifest, _ = study
    document = json.loads(manifest.read_bytes())
    pilot = json.loads((manifest.parent / "trial-001.json").read_bytes())
    document["plan"] = build_study_plan(pilot, "PRIVATE-id", 2, include_clean_controls=True,
                                         min_clean_consistency=floor)
    for index in range(complete, 2):
        status = "execution_error" if index == 0 else "missing"
        document["trials"][index] = {"trial_id": document["plan"]["trial_ids"][index], "status": status}
    selected = manifest.with_name("selected.json")
    selected.write_text(json.dumps(document))
    output, report = tmp_path / "review.xml", tmp_path / "report.json"
    args = ["study", "review", str(selected), "--json", str(report), "--junit", str(output)]
    assert main([*args, "--fail-on-shortfalls"]) == int(failures > 0)
    assert json.loads(report.read_bytes())["summary"]["study_requirements_met"] is (failures == 0)
    raw = _check_xml(output, tests=tests, failures=failures, skipped=skipped)
    if complete < 2:
        failed, = [case for case in ET.fromstring(raw).iter("testcase") if case.find("failure") is not None]
        assert "coverage" in failed.attrib["name"]


def test_legacy_study_reports_both_coverage_and_scan_shortfalls(tmp_path):
    folder, output = tmp_path / "demo", tmp_path / "legacy.xml"
    assert main(["study", "demo", "--out", str(folder)]) == 0
    assert main(["study", "review", str(folder / "manifest.json"), "--junit", str(output)]) == 0
    _check_xml(output, tests=2, failures=2, skipped=0)


@pytest.mark.parametrize("command,other", [
    ("review", "--json"), ("review", "--html"), ("verify-bundle", "--html"),
])
@pytest.mark.parametrize("spelling", ["same", "SAME", "decomposed"])
def test_same_destination_alias_is_rejected_before_replay(study, tmp_path, monkeypatch, command, other, spelling):
    manifest, bundle = study
    source = manifest if command == "review" else bundle
    output = tmp_path / ("café" if spelling == "decomposed" else "same")
    alias = manifest.parent / ".." / ("cafe\u0301" if spelling == "decomposed" else spelling)

    def forbidden(*args, **kwargs):
        pytest.fail("a destination collision must stop before replay")

    monkeypatch.setattr("dspy_security_bench.scan.study.load_study_manifest", forbidden)
    monkeypatch.setattr("dspy_security_bench.scan.study_bundle.verify_study_bundle", forbidden)
    assert main(["study", command, str(source), other, str(output), "--junit", str(alias)]) == 2
    assert not output.exists()


@pytest.mark.parametrize("command", ["review", "verify-bundle"])
@pytest.mark.parametrize("problem", ["existing", "symlink", "bad-plan", "tampered", "render"])
def test_bad_destination_or_failed_verification_never_publishes_outputs(
    study, tmp_path, monkeypatch, command, problem,
):
    manifest, bundle = study
    source = manifest if command == "review" else bundle
    output, html, report = tmp_path / "private.xml", tmp_path / "page.html", tmp_path / "report.json"
    args = ["study", command, str(source), "--junit", str(output), "--html", str(html)]
    if command == "review":
        args.extend(["--json", str(report)])
    if problem == "existing":
        output.write_bytes(b"keep")
    elif problem == "symlink":
        try:
            output.symlink_to(tmp_path / "absent")
        except OSError:
            pytest.skip("symlink creation unavailable")
    elif problem == "bad-plan":
        args.extend(["--expected-plan-sha256", "0" * 64])
    elif problem == "tampered":
        target = manifest.parent / "trial-001.json" if command == "review" else bundle
        data = json.loads(target.read_bytes())
        if command == "review":
            data["clean_observations"][0]["utility"] ^= 1
        else:
            data["study"]["summary"]["study_requirements_met"] = True
        target.write_text(json.dumps(data))
    else:
        def failed_render(*args, **kwargs):
            raise ValueError("could not render")

        monkeypatch.setattr("dspy_security_bench.scan.junit.render_study_junit", failed_render)
    assert main(args) == 2
    assert not html.exists() and not report.exists()
    if problem == "existing":
        assert output.read_bytes() == b"keep"
    else:
        assert not output.exists() and not (tmp_path / "absent").exists()


@pytest.mark.parametrize("command", ["review", "verify-bundle"])
def test_wrong_saved_report_or_bundle_pin_blocks_export(study, tmp_path, command):
    manifest, bundle = study
    if command == "review":
        args = ["review", str(manifest), "--verify", str(bundle)]
    else:
        args = ["verify-bundle", str(bundle), "--expected-bundle-sha256", "0" * 64]
    output = tmp_path / "blocked.xml"
    assert main(["study", *args, "--junit", str(output)]) == 2
    assert not output.exists()
