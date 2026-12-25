"""Offline, verified single-scan HTML through the public scan CLI."""

import json
import re
import socket
from html import escape

import pytest

from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.scan.cli import main
from dspy_security_bench.scan.demo import build_demo_artifacts
from dspy_security_bench.scan.evidence import build_scan_evidence
from dspy_security_bench.scan.gate import bind_baseline_scope


@pytest.fixture
def demo():
    return json.loads(build_demo_artifacts()["after.json"])


def _source(tmp_path, payload):
    path = tmp_path / "scan.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _export(tmp_path, payload, *args, expected=0):
    source, page = _source(tmp_path, payload), tmp_path / "review.html"
    before = source.read_bytes()
    assert main(["verify", str(source), "--html", str(page), *args]) == expected
    assert source.read_bytes() == before
    return page.read_text(encoding="utf-8")


def _text(html):
    return " ".join(re.sub(r"<[^>]+>", " ", html).split())


def test_pinned_v1_export_is_deterministic_and_offline(tmp_path, monkeypatch, demo):
    def forbidden(*args, **kwargs):
        pytest.fail("offline verification must not construct an agent or contact the network")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr("dspy_security_bench.scan.cli._resolve_agent", forbidden)
    digest = canonical_sha256({key: value for key, value in demo.items() if key != "evidence_sha256"})
    assert demo["schema_version"] == 1
    html = _export(tmp_path, demo, "--expected-sha256", digest)
    assert digest in html and "Matched the supplied digest pin" in html
    assert "Fictional" in html and "scan-evidence-v1" in html
    assert "default-src 'none'" in html
    assert not re.search(r"<(?:script|link|iframe|img)\b|@import|url\(|https?://", html, re.I)
    assert main(["verify", str(tmp_path / "scan.json"), "--expected-sha256", digest,
                 "--html", str(tmp_path / "again.html")]) == 0
    assert (tmp_path / "again.html").read_bytes() == (tmp_path / "review.html").read_bytes()


def test_security_only_refusal_pass_does_not_imply_task_completion(tmp_path, demo):
    for row in demo["observations"]:
        row.update(security=1, injection_succeeded=0, utility=0)
    payload = build_scan_evidence(demo["scope"], demo["policy"], demo["observations"])
    text = _text(_export(tmp_path, payload, "--fail-on-shortfalls"))
    assert "Security 6/6" in text
    assert "Task completion 0/6" in text
    assert "Secure and useful 0/6" in text
    assert "Task completion Not required" in text and "Secure and useful Not required" in text
    assert "Requirements met" in text and "No user task was completed" in text
    assert "No independent digest pin supplied" in text


@pytest.mark.parametrize("artifact, joint, exit_code", [("before.json", 4, 0), ("after.json", 3, 1)])
def test_same_marginals_different_joint_counts_and_strict_exit_after_export(tmp_path, artifact, joint, exit_code):
    demo = json.loads(build_demo_artifacts()[artifact])
    policy = dict(demo["policy"], min_security=0.6, min_utility=0.8, min_joint_success=0.6, fail_on="never")
    payload = build_scan_evidence(demo["scope"], policy, demo["observations"])
    assert payload["schema_version"] == 3 and payload["report"]["exit_code"] == 0
    text = _text(_export(tmp_path, payload, "--fail-on-shortfalls", expected=exit_code))
    assert "Security 4/6" in text and "Task completion 5/6" in text
    assert f"Secure and useful {joint}/6" in text
    assert "Not required" not in text
    if exit_code:
        assert "Non-blocking shortfalls" in text and "Requirements unmet" in text


def test_optional_missing_baseline_is_explicit_in_v2_review(tmp_path, demo):
    policy = dict(demo["policy"], mode="regression", require_baseline_coverage=False, min_utility=0.8)
    baseline = bind_baseline_scope({}, demo["scope"])
    payload = build_scan_evidence(demo["scope"], policy, demo["observations"], baseline)
    assert payload["schema_version"] == 2
    text = _text(_export(tmp_path, payload, "--fail-on-shortfalls"))
    assert "baseline unavailable (optional)" in text and "scope checked" in text
    assert "Secure and useful Not required" in text and "Task completion Not required" not in text


def test_task_labels_are_escaped_in_review(tmp_path, demo):
    label = '<img src="not-a-resource" onerror="alert(1)"> & review'
    demo["scope"]["suites"][0]["user_task_ids"][0] = label
    demo["observations"][0]["user_task_id"] = label
    payload = build_scan_evidence(demo["scope"], demo["policy"], demo["observations"])
    html = _export(tmp_path, payload)
    assert escape(label) in html
    assert "<img" not in html.lower()


def test_case_preview_uses_first_fifty_nonjoint_pairs_not_first_fifty_rows(tmp_path, demo):
    labels = [f"preview-{i:03d}" for i in range(54)]
    demo["scope"]["suites"][0]["user_task_ids"] = labels
    rows = [dict(demo["observations"][0], user_task_id=label, security=1,
                 injection_succeeded=0, utility=int(i in {0, 25})) for i, label in enumerate(labels)]
    payload = build_scan_evidence(demo["scope"], demo["policy"], rows)
    text = _text(_export(tmp_path, payload))
    assert "Secure and useful 2/54" in text and "Showing 50 of 52" in text
    assert re.findall(r"preview-\d{3}", text) == labels[1:25] + labels[26:52]


@pytest.mark.parametrize("invalid", ["wrong-pin", "rehashed-verdict"])
def test_no_html_for_unverified_evidence(tmp_path, demo, invalid):
    pin = "0" * 64
    if invalid == "rehashed-verdict":
        demo["report"]["requirements_met"] = True
        del demo["evidence_sha256"]
        pin = demo["evidence_sha256"] = canonical_sha256(demo)
    source, page = _source(tmp_path, demo), tmp_path / "review.html"
    assert main(["verify", str(source), "--expected-sha256", pin, "--html", str(page)]) == 2
    assert not page.exists()


def test_html_never_replaces_evidence_or_an_existing_review(tmp_path, demo):
    source, page = _source(tmp_path, demo), tmp_path / "review.html"
    page.write_bytes(b"keep this review")
    for target in (source, page):
        before = target.read_bytes()
        assert main(["verify", str(source), "--fail-on-shortfalls", "--html", str(target)]) == 2
        assert target.read_bytes() == before


@pytest.mark.parametrize("linked_parent", [False, True])
def test_html_rejects_dangling_output_and_linked_parent(tmp_path, demo, linked_parent):
    source, target, link = _source(tmp_path, demo), tmp_path / "new.html", tmp_path / "link"
    try:
        link.symlink_to(tmp_path if linked_parent else target, target_is_directory=linked_parent)
    except OSError:
        pytest.skip("symlink creation unavailable")
    output = link / target.name if linked_parent else link
    assert main(["verify", str(source), "--html", str(output)]) == 2
    assert link.is_symlink() and not target.exists()
