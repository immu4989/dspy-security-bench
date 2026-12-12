"""Raw TraceProof admission must not silently lose structural input records."""

import hashlib
import json
import os
from copy import deepcopy

import pytest
import yaml

from dspy_security_bench.trace import cli, proof


def span(payload):
    return payload["resourceSpans"][0]["scopeSpans"][0]["spans"][0]


def test_existing_reference_evidence_and_report_hashes_remain_frozen():
    evidence = proof.build_trace_evidence(proof.demo_otlp_payload())
    assert evidence["evidence_sha256"] == "66f690ccf4ef209b0eab1c962225be1fa14f3ed85a3ffa855af293d98c0727e6"
    report = proof.analyze_trace_evidence(evidence)
    assert report["report_sha256"] == "47efecd5e1c10d07b7ad907c9e1716d9361843a88799acf8196989e976c11961"
    assert report["summary"]["finding_count"] == 5


@pytest.mark.parametrize("bad", [None, True, 42, "PRIVATE", [], [None]])
@pytest.mark.parametrize("location", ["resource", "scope", "span", "flat"])
def test_nonobject_entries_never_disappear_from_a_surviving_trace(bad, location):
    payload = proof.demo_otlp_payload()
    if location == "resource":
        payload["resourceSpans"].append(bad)
    elif location == "scope":
        payload["resourceSpans"][0]["scopeSpans"].append(bad)
    elif location == "span":
        payload["resourceSpans"][0]["scopeSpans"][0]["spans"].append(bad)
    else:
        payload = {"spans": [span(payload), bad]}
    with pytest.raises(ValueError, match="entries must be objects") as caught:
        proof.build_trace_evidence(payload)
    assert "PRIVATE" not in str(caught.value)


@pytest.mark.parametrize("bad", [True, 1, "PRIVATE", {}, [None]])
@pytest.mark.parametrize("location", ["scope_array", "span_array", "resource_metadata", "scope_metadata"])
def test_malformed_containers_and_metadata_cannot_masquerade_as_empty(bad, location):
    payload = proof.demo_otlp_payload()
    resource = payload["resourceSpans"][0]
    group = resource["scopeSpans"][0]
    if location == "scope_array":
        payload["resourceSpans"].append({"scopeSpans": bad})
    elif location == "span_array":
        resource["scopeSpans"].append({"spans": bad})
    elif location == "resource_metadata":
        resource["resource"] = bad
    else:
        group["scope"] = bad
    # Empty objects are valid resource/scope metadata, unlike an object used as
    # an array. Verify this control explicitly rather than silently weakening it.
    if bad == {} and location.endswith("metadata"):
        assert proof.build_trace_evidence(payload)["span_count"] == 1
    else:
        with pytest.raises(ValueError):
            proof.build_trace_evidence(payload)


@pytest.mark.parametrize("level,alias", [
    ("root", "resource_spans"), ("root", "spans"), ("resource", "scope_spans"),
    ("scope", "instrumentationScope"), ("span", "trace_id"), ("span", "span_id"),
    ("span", "parent_span_id"), ("span", "start_time_unix_nano"), ("span", "end_time_unix_nano"),
])
def test_recognized_aliases_cannot_compete_even_when_values_match(level, alias):
    payload = proof.demo_otlp_payload()
    resource = payload["resourceSpans"][0]
    group = resource["scopeSpans"][0]
    selected = {"root": payload, "resource": resource, "scope": group, "span": span(payload)}[level]
    canonical = {"resource_spans": "resourceSpans", "spans": "resourceSpans", "scope_spans": "scopeSpans",
                 "instrumentationScope": "scope", "trace_id": "traceId", "span_id": "spanId",
                 "parent_span_id": "parentSpanId", "start_time_unix_nano": "startTimeUnixNano",
                 "end_time_unix_nano": "endTimeUnixNano"}[alias]
    selected.setdefault(canonical, "parent")
    selected[alias] = deepcopy(selected[canonical])
    with pytest.raises(ValueError):
        proof.build_trace_evidence(payload)


def test_snake_case_aliases_alone_and_null_optional_fields_are_supported():
    payload = proof.demo_otlp_payload()
    resource = payload["resourceSpans"][0]
    resource["scope_spans"] = resource.pop("scopeSpans")
    payload["resource_spans"] = payload.pop("resourceSpans")
    resource["resource"] = None
    resource["scope_spans"][0]["scope"] = None
    resource["scope_spans"].append({"spans": None})
    payload["resource_spans"].append({"scopeSpans": None})
    evidence = proof.build_trace_evidence(payload)
    assert evidence["span_count"] == 1 and proof.verify_trace_evidence(evidence) == ()


@pytest.mark.parametrize("bad", [None, [], True, 1])
def test_nonobject_library_roots_fail_with_validation_errors(bad):
    with pytest.raises(ValueError):
        proof.build_trace_evidence(bad)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), "\ud800", {1}, object()])
def test_library_mappings_reject_non_json_values_with_fixed_diagnostics(value):
    payload = proof.demo_otlp_payload()
    payload["PRIVATE"] = value
    with pytest.raises(ValueError) as caught:
        proof.build_trace_evidence(payload)
    assert "PRIVATE" not in str(caught.value)


def test_cyclic_library_mapping_is_not_a_recursion_crash():
    payload = proof.demo_otlp_payload()
    payload["PRIVATE"] = payload
    with pytest.raises(ValueError, match="JSON-compatible"):
        proof.build_trace_evidence(payload)


@pytest.mark.parametrize("raw", [
    b'{"spans":[],"spans":[]}', b'{"PRIVATE":NaN}', b'{"PRIVATE":Infinity}',
    b'{"PRIVATE":1e999}', b'{"PRIVATE":"\\ud800"}', b'\xff', b'[]',
    b'{"PRIVATE":' + b"[" * 105 + b"0" + b"]" * 105 + b"}",
    b'{"PRIVATE":' + b"1" * 129 + b"}",
])
@pytest.mark.parametrize("jsonl", [False, True])
def test_strict_raw_json_and_json_lines_reject_ambiguity_without_source_content(tmp_path, raw, jsonl, capsys):
    source, destination = tmp_path / "input.json", tmp_path / "evidence.json"
    valid = json.dumps(proof.demo_otlp_payload()).encode()
    source.write_bytes(valid + b"\n" + raw if jsonl else raw)
    destination.write_bytes(b"KEEP")
    assert cli.main(["import", str(source), "--out", str(destination)]) == 2
    assert destination.read_bytes() == b"KEEP"
    assert "PRIVATE" not in capsys.readouterr().err


@pytest.mark.parametrize("separator", [b"\n", b"\r\n"])
def test_json_lines_hashes_exact_file_bytes_and_keeps_all_valid_spans(tmp_path, separator):
    raw = json.dumps(proof.demo_otlp_payload()).encode()
    encoded = separator.join((raw, b" \t", raw)) + separator
    source = tmp_path / "input.jsonl"
    source.write_bytes(encoded)
    evidence = proof.build_trace_evidence(source)
    assert evidence["span_count"] == 2
    assert evidence["source_sha256"] == hashlib.sha256(encoded).hexdigest()
    assert proof.verify_trace_evidence(evidence) == ()


@pytest.mark.parametrize("separator", [b"\v", b"\f", b"\x1c", b"\r"])
def test_non_linefeed_separators_do_not_split_documents(separator):
    raw = json.dumps(proof.demo_otlp_payload()).encode()
    with pytest.raises(ValueError):
        proof._decode_json_or_json_lines(raw + separator + raw)


@pytest.mark.parametrize("first", [{"resourceSpans": []}, {"spans": []}])
def test_json_lines_rejects_mixed_containers_even_when_one_is_empty(first):
    other = {"spans": []} if "resourceSpans" in first else {"resourceSpans": []}
    with pytest.raises(ValueError, match="cannot mix"):
        proof._decode_json_or_json_lines((json.dumps(first) + "\n" + json.dumps(other)).encode())


def test_flat_json_lines_preserves_per_document_resource_and_scope(tmp_path):
    record = span(proof.demo_otlp_payload())
    items = [{"spans": [record], "resource": {"attributes": {"service.name": name}},
              "scope": {"name": "scope." + name}} for name in ("first", "second")]
    source = tmp_path / "input.jsonl"
    source.write_bytes(b"\n".join(json.dumps(item).encode() for item in items))
    evidence = proof.build_trace_evidence(source)
    assert {item["scope"] for item in evidence["spans"]} == {"scope.first", "scope.second"}
    assert {item["resource"]["service.name"] for item in evidence["spans"]} == {"first", "second"}
    assert proof.verify_trace_evidence(evidence) == ()


@pytest.mark.parametrize("kind", ["span", "resource", "scope", "document"])
def test_admission_limits_include_empty_groups_and_documents(tmp_path, monkeypatch, kind):
    payload = proof.demo_otlp_payload()
    if kind == "span":
        path = tmp_path / "policy.yaml"
        path.write_text(yaml.safe_dump({"max_spans": 1}), encoding="utf-8")
        payload["resourceSpans"][0]["scopeSpans"][0]["spans"].append(deepcopy(span(payload)))
        with pytest.raises(ValueError, match="max_spans=1"):
            proof.build_trace_evidence(payload, policy_path=path)
        return
    if kind == "resource":
        monkeypatch.setattr(proof, "MAX_RESOURCE_GROUPS", 1)
        payload["resourceSpans"].append({})
    elif kind == "scope":
        monkeypatch.setattr(proof, "MAX_SCOPE_GROUPS", 1)
        payload["resourceSpans"][0]["scopeSpans"].append({})
    else:
        monkeypatch.setattr(proof, "MAX_JSONL_DOCUMENTS", 1)
        with pytest.raises(ValueError, match="document boundary"):
            proof._decode_json_or_json_lines((json.dumps(payload) + '\n{"resourceSpans":[]}').encode())
        return
    with pytest.raises(ValueError, match="boundary"):
        proof.build_trace_evidence(payload)


def test_span_limit_is_applied_before_normalization(tmp_path, monkeypatch):
    payload = proof.demo_otlp_payload()
    path = tmp_path / "policy.yaml"
    path.write_text("max_spans: 1\n", encoding="utf-8")
    payload["resourceSpans"][0]["scopeSpans"][0]["spans"] *= 2
    monkeypatch.setattr(proof, "_normalize_span", lambda *a: pytest.fail("overflow reached normalization"))
    with pytest.raises(ValueError, match="max_spans"):
        proof.build_trace_evidence(payload, policy_path=path)


def test_reader_rejects_actual_overflow_before_decoding(tmp_path, monkeypatch):
    source = tmp_path / "input.json"
    source.write_bytes(b"{}")
    def read(path, maximum):
        assert path == source and maximum == 16
        return b"x" * (maximum + 1)
    monkeypatch.setattr(proof, "MAX_FILE_BYTES", 16)
    monkeypatch.setattr(proof, "read_regular_bytes", read)
    monkeypatch.setattr(proof, "decode_json_object", lambda *a: pytest.fail("overflow reached JSON decoding"))
    with pytest.raises(ValueError, match="byte limit"):
        proof.build_trace_evidence(source)


@pytest.mark.parametrize("kind", ["directory", "symlink", "fifo"])
def test_nonordinary_source_files_are_rejected_without_waiting(tmp_path, kind):
    path = tmp_path / "input.json"
    if kind == "directory":
        path.mkdir()
    elif kind == "symlink":
        target = tmp_path / "target.json"
        target.write_text("{}", encoding="utf-8")
        try:
            path.symlink_to(target)
        except OSError:
            pytest.skip("symlinks unavailable")
    else:
        if not hasattr(os, "mkfifo"):
            pytest.skip("named pipes unavailable")
        os.mkfifo(path)
    with pytest.raises(ValueError, match="regular"):
        proof.build_trace_evidence(path)


def test_clean_and_parent_gap_evidence_remain_valid():
    payload = proof.demo_otlp_payload()
    record = span(payload)
    record["attributes"] = []
    assert proof.analyze_trace_evidence(proof.build_trace_evidence(payload))["summary"]["finding_count"] == 0
    record["parentSpanId"] = "missing-parent"
    report = proof.analyze_trace_evidence(proof.build_trace_evidence(payload))
    assert [finding["rule_id"] for finding in report["findings"]] == ["TP010"]
