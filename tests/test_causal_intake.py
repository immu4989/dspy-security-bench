"""Malformed structural evidence must not disappear into a ready causal report."""

import hashlib
import json
import os

import pytest

from dspy_security_bench.causal import proof
from dspy_security_bench.causal.registry import (
    build_causal_submission_bundle,
    verify_causal_submission_bundle,
)
from dspy_security_bench.cli import main
from dspy_security_bench.mission.loader import canonical_sha256
from dspy_security_bench.schedule.proof import analyze_scenario, validate_scenario


def spans(trace):
    return trace["resourceSpans"][0]["scopeSpans"][0]["spans"]


def bundle():
    return build_causal_submission_bundle(*proof.build_demo_inputs(), submitter="synthetic",
                                         runtime="offline", source_repository="https://example.com/repo",
                                         known_gaps=["Synthetic fixture"], created_at="2026-12-01")


def test_frozen_protocol_and_valid_demo_report_are_unchanged():
    assert proof.protocol_sha256() == "7590b13f65943682d94835327d7dc1500cbce60d85f273c73d27753e00fde127"
    trace, manifest = proof.build_demo_inputs()
    report = proof.analyze_causality(trace, manifest)
    assert report["report_sha256"] == "8339e79c5122ba1af200b932123e5aad287f1bdbe08d1e651d7ddad4b2c540d9"
    assert proof.verify_causal_report(report, trace, manifest) == ()
    assert analyze_scenario(report["schedule_scenario"])["summary"]["status"] == "unsafe"


@pytest.mark.parametrize("field", ["startTimeUnixNano", "endTimeUnixNano", "droppedAttributesCount", "droppedEventsCount", "droppedLinksCount"])
@pytest.mark.parametrize("value", [True, False, 1.5, -1, -0.1, "-1", "1e2", " 1", "", "PRIVATE", [], {}, 1 << 64, "1" * 21])
def test_malformed_numbers_never_become_missing_timestamps_or_zero_drops(field, value):
    trace, manifest = proof.build_demo_inputs()
    spans(trace)[0][field] = value
    with pytest.raises(ValueError, match="unsigned 64-bit") as error:
        proof.analyze_causality(trace, manifest)
    assert "PRIVATE" not in str(error.value)
    with pytest.raises(ValueError):
        proof.structural_trace(trace)


@pytest.mark.parametrize("mutation", [
    lambda t: spans(t).append(None),
    lambda t: spans(t).append("PRIVATE"),
    lambda t: t["resourceSpans"].append(None),
    lambda t: t["resourceSpans"][0]["scopeSpans"].append(None),
    lambda t: t["resourceSpans"][0].update(scopeSpans={}),
    lambda t: t["resourceSpans"][0]["scopeSpans"][0].update(spans={}),
    lambda t: t.update(spans=[]),
    lambda t: t.update(resource_spans=[]),
    lambda t: spans(t)[0].update(links={}),
    lambda t: spans(t)[0].update(links=[None]),
    lambda t: spans(t)[0].update(links=[{"traceId": "PRIVATE"}]),
    lambda t: spans(t)[0].update(links=[{"traceId": "a", "spanId": []}]),
    lambda t: spans(t)[0].update(startTimeUnixNano="100", endTimeUnixNano="1"),
])
def test_malformed_records_and_container_ambiguity_fail_without_silent_skips(mutation):
    trace, manifest = proof.build_demo_inputs()
    mutation(trace)
    with pytest.raises(ValueError) as error:
        proof.analyze_causality(trace, manifest)
    assert "PRIVATE" not in str(error.value)


@pytest.mark.parametrize("camel,snake", [
    ("traceId", "trace_id"), ("spanId", "span_id"), ("parentSpanId", "parent_span_id"),
    ("startTimeUnixNano", "start_time_unix_nano"), ("endTimeUnixNano", "end_time_unix_nano"),
    ("droppedLinksCount", "dropped_links_count"), ("droppedEventsCount", "dropped_events_count"),
    ("droppedAttributesCount", "dropped_attributes_count"),
])
def test_double_aliases_are_rejected_even_when_equal(camel, snake):
    trace, manifest = proof.build_demo_inputs()
    span = spans(trace)[0]
    span.setdefault(camel, None)
    span[snake] = span[camel]
    with pytest.raises(ValueError, match="multiple alias"):
        proof.analyze_causality(trace, manifest)
    del span[camel]
    proof.analyze_causality(trace, manifest)  # Single legacy spelling remains supported.


def test_real_drops_and_missing_spans_remain_verifiable_review_evidence():
    trace, manifest = proof.build_demo_inputs()
    spans(trace).pop()
    spans(trace)[0]["droppedLinksCount"] = "2"
    report = proof.analyze_causality(trace, manifest)
    assert report["summary"]["status"] == "review_required"
    assert {item["code"] for item in report["diagnostics"]} >= {"CP002", "CP005"}
    assert proof.verify_causal_report(report, trace, manifest) == ()
    public = build_causal_submission_bundle(trace, manifest, submitter="synthetic", runtime="offline",
                                            source_repository="https://example.com/repo")
    result = verify_causal_submission_bundle(public)
    assert not result.errors and result.warnings and not result.community_eligible


def test_missing_optional_times_remain_non_proving_and_content_is_still_ignored():
    trace, manifest = proof.build_demo_inputs()
    for span in spans(trace):
        span.pop("startTimeUnixNano")
        span.pop("endTimeUnixNano")
        span["status"] = {"message": "PRIVATE_APPLICATION_ERROR"}
        span["attributes"] = [{"private": "PRIVATE"}]
    report = proof.analyze_causality(trace, manifest)
    assert report["summary"]["timing_candidates"] == 0
    assert report["summary"]["status"] == "ready"
    assert "PRIVATE" not in json.dumps(proof.structural_trace(trace))


def test_span_and_total_link_budgets_apply_during_traversal(monkeypatch):
    trace, manifest = proof.build_demo_inputs()
    monkeypatch.setattr(proof, "MAX_SPANS", 1)
    original = proof._structural_span
    calls = []
    def observe(span):
        calls.append(True)
        return original(span)
    monkeypatch.setattr(proof, "_structural_span", observe)
    with pytest.raises(ValueError, match="1-span boundary"):
        proof.analyze_causality(trace, manifest)
    assert calls == [True]
    monkeypatch.setattr(proof, "MAX_SPANS", 5)
    monkeypatch.setattr(proof, "MAX_LINKS", 1)
    proof.analyze_causality(trace, manifest)
    spans(trace)[0]["links"] = [{"traceId": spans(trace)[1]["traceId"], "spanId": spans(trace)[1]["spanId"]}]
    with pytest.raises(ValueError, match="link admission limit"):
        proof.analyze_causality(trace, manifest)


@pytest.mark.parametrize("grouped", [False, True])
@pytest.mark.parametrize("separator", [b"\n", b"\r\n"])
def test_json_lines_preserve_exact_source_digest_and_all_span_documents(tmp_path, grouped, separator):
    trace, manifest = proof.build_demo_inputs()
    documents = ([{"resourceSpans": [{"scopeSpans": [{"spans": [span]}]}]} for span in spans(trace)]
                 if grouped else [{"spans": [span]} for span in spans(trace)])
    raw = separator.join(json.dumps(item).encode() for item in documents) + separator
    path = tmp_path / "trace.jsonl"
    path.write_bytes(raw)
    loaded, digest = proof.read_trace_file(path)
    assert digest == hashlib.sha256(raw).hexdigest()
    assert proof.structural_trace(loaded) == proof.structural_trace(trace)
    assert proof.analyze_causality(loaded, manifest)["summary"]["status"] == "ready"


@pytest.mark.parametrize("raw", [
    b'{"spans":[],"spans":[]}', b'{"spans":[],"private":NaN}',
    b'{"spans":[],"private":Infinity}', b'{"spans":[],"private":"\\ud800"}',
    b'{"spans":[],"private":' + b'1' * 129 + b'}',
    b'{"spans":[],"private":' + b'[' * 101 + b'0' + b']' * 101 + b'}',
    b'[]', b'null', b'\xff', b'', b' \n\t\r\n',
    b'{"spans":[]}\n{"resourceSpans":[]}',
    b'{"spans":[]}\n{"spans":[],"resourceSpans":[]}',
    b'{"spans":[]}\n{"spans":[],"spans":[]}',
])
def test_ambiguous_or_noncanonical_json_and_json_lines_fail(tmp_path, raw):
    path = tmp_path / "private.json"
    path.write_bytes(raw)
    with pytest.raises(ValueError):
        proof.read_trace_file(path)


def test_byte_limit_is_applied_to_the_read_and_exact_limit_is_allowed(tmp_path, monkeypatch):
    raw = b'{"spans": []}'
    path = tmp_path / "trace.json"
    path.write_bytes(raw)
    monkeypatch.setattr(proof, "MAX_TRACE_BYTES", len(raw))
    assert proof.read_trace_file(path)[1] == hashlib.sha256(raw).hexdigest()
    path.write_bytes(raw + b" ")
    with pytest.raises(ValueError, match="byte boundary"):
        proof.read_trace_file(path)
    limits = []
    def read(path, maximum):
        limits.append(maximum)
        return raw + b" "
    monkeypatch.setattr(proof, "read_regular_bytes", read)
    with pytest.raises(ValueError):
        proof.read_trace_file(path)
    assert limits == [len(raw)]


def test_json_lines_document_limit_rejects_overflow_before_accumulation(tmp_path, monkeypatch):
    monkeypatch.setattr(proof, "MAX_JSONL_DOCUMENTS", 2)
    path = tmp_path / "trace.jsonl"
    path.write_bytes(b'{"spans":[]}\n' * 2)
    assert proof.read_trace_file(path)[0] == {"spans": []}
    path.write_bytes(b'{"spans":[]}\n' * 3)
    with pytest.raises(ValueError, match="document admission limit"):
        proof.read_trace_file(path)


@pytest.mark.parametrize("kind", ["symlink", "directory", "fifo"])
def test_trace_reader_rejects_nonordinary_files_without_opening_them(tmp_path, kind):
    path = tmp_path / "input"
    if kind == "directory":
        path.mkdir()
    elif kind == "fifo":
        if not hasattr(os, "mkfifo"):
            pytest.skip("named pipes unavailable")
        os.mkfifo(path)
    else:
        original = tmp_path / "real.json"
        original.write_bytes(b'{"spans":[]}')
        try:
            path.symlink_to(original)
        except OSError:
            pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError, match="regular"):
        proof.read_trace_file(path)


@pytest.mark.parametrize("value", [None, [], "PRIVATE", True, 1])
def test_nonobject_report_and_manifest_return_errors(value):
    trace, manifest = proof.build_demo_inputs()
    assert proof.verify_causal_report(value, trace, manifest)
    assert proof.validate_manifest(value)
    assert validate_scenario(value)


@pytest.mark.parametrize("field,value", [("schema_version", True), ("schema_version", 1.0),
                                         ("edge", []), ("edge", {}), ("kind", []), ("kind", {})])
def test_malformed_manifest_returns_errors_without_unhashable_crashes(field, value):
    _, manifest = proof.build_demo_inputs()
    if field == "edge":
        manifest["asserted_edges"][0]["before"] = value
    elif field == "kind":
        manifest["bindings"][0]["event"]["kind"] = value
    else:
        manifest[field] = value
    assert proof.validate_manifest(manifest)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), "\ud800", {1}, object()])
def test_noncanonical_reports_return_errors_without_exception_content(value):
    trace, manifest = proof.build_demo_inputs()
    report = proof.analyze_causality(trace, manifest)
    report["PRIVATE"] = value
    errors = proof.verify_causal_report(report, trace, manifest)
    assert errors and "PRIVATE" not in " ".join(errors)


def test_bad_rehashed_bundle_is_rejected_without_crashing_and_cli_preserves_output(tmp_path, capsys):
    public = bundle()
    public["structural_trace"]["spans"].append(None)
    public["bundle_sha256"] = canonical_sha256({key: value for key, value in public.items() if key != "bundle_sha256"})
    assert verify_causal_submission_bundle(public).errors
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(public))
    assert main(["causal", "verify-submission", str(path)]) == 1
    trace, manifest = proof.build_demo_inputs()
    spans(trace).append("PRIVATE")
    source, bindings, output = tmp_path / "trace.json", tmp_path / "manifest.json", tmp_path / "out.json"
    source.write_text(json.dumps(trace))
    bindings.write_text(json.dumps(manifest))
    output.write_bytes(b"KEEP")
    assert main(["causal", "run", str(source), str(bindings), "--report-out", str(output)]) == 2
    assert output.read_bytes() == b"KEEP"
    assert "PRIVATE" not in capsys.readouterr().err


@pytest.mark.parametrize("member", ["causal_report", "schedule_report"])
@pytest.mark.parametrize("field,value", [("summary", None), ("summary", []), ("summary", "PRIVATE"),
                                         ("scenario", None), ("scenario", []), ("schema_version", True)])
def test_rehashed_bundle_members_with_wrong_types_fail_without_crashing(member, field, value):
    public = bundle()
    public[member][field] = value
    public[member]["report_sha256"] = canonical_sha256({key: item for key, item in public[member].items() if key != "report_sha256"})
    public["bundle_sha256"] = canonical_sha256({key: item for key, item in public.items() if key != "bundle_sha256"})
    result = verify_causal_submission_bundle(public)
    assert result.errors and not result.community_eligible
    assert "PRIVATE" not in " ".join(result.errors)
