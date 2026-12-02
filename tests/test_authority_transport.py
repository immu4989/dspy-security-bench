"""Bounded local JSON exchanges; never contact a production policy service."""

import copy
import json
import sys

import pytest

from dspy_security_bench.authority import live
from dspy_security_bench.authority.cli import main
from dspy_security_bench.mission.loader import canonical_sha256


def evaluator(code, **kwargs):
    return live.CommandAuthorityEvaluator([sys.executable, "-I", "-c", code], **kwargs)


@pytest.mark.parametrize("raw", [
    b'{"result":false,"result":true}', b'{"result":{"allow":false,"allow":true}}',
    b'{"PRIVATE":NaN}', b'{"PRIVATE":Infinity}', b'{"PRIVATE":1e9999}',
    b'{"PRIVATE":"\\ud800"}', b'{"PRIVATE":"\xff"}', b'[]', b'{}{}',
    b'{"PRIVATE":' + b"[" * 102 + b"0" + b"]" * 102 + b"}",
])
def test_ambiguous_response_is_not_an_authorization_decision(raw):
    with pytest.raises(RuntimeError, match="unambiguous JSON") as caught:
        evaluator(f"import os,sys; sys.stdin.buffer.read(); os.write(1,{raw!r})")({})
    assert "PRIVATE" not in str(caught.value)


def test_utf8_input_output_and_discarded_stderr(capsys):
    result = evaluator("import sys; data=sys.stdin.buffer.read(); sys.stderr.write('PRIVATE'*100000); "
                       "sys.stdout.buffer.write(data)")({"synthetic": "café"})
    assert result == {"synthetic": "café"}
    captured = capsys.readouterr()
    assert not captured.out and not captured.err


def test_response_exact_byte_limit_accepts_and_one_extra_byte_fails(monkeypatch):
    monkeypatch.setattr(live, "MAX_RESPONSE_BYTES", 64)
    for length in (64, 65):
        raw = b'{"result":false}' + b' ' * (length - 16)
        # The compact JSON prefix is sixteen bytes including its closing brace.
        assert len(raw) == length
        backend = evaluator(f"import os,sys; sys.stdin.buffer.read(); os.write(1,{raw!r})")
        if length == 64:
            assert backend({}) == {"result": False}
        else:
            with pytest.raises(RuntimeError, match="collection limits"):
                backend({})


@pytest.mark.parametrize("code", [
    "import sys,os; sys.stdin.buffer.read(); os.write(1,b'x'*1000001)",
    "import sys,time; sys.stdin.buffer.read(); time.sleep(30)",
    "import sys; sys.stdin.buffer.read(); sys.stderr.write('PRIVATE'); raise SystemExit(7)",
])
def test_backend_failures_do_not_expose_output(code):
    with pytest.raises(RuntimeError) as caught:
        evaluator(code, timeout_seconds=0.2)({})
    assert "PRIVATE" not in str(caught.value)


@pytest.mark.parametrize("value", [None, [], {"x": float("nan")}, {"x": b"PRIVATE"},
                                   {"x": "\ud800"}, {"x": "x" * 1_000_001}])
def test_invalid_input_is_refused_before_spawn(value, monkeypatch):
    monkeypatch.setattr(live, "run_bounded", lambda *a, **k: pytest.fail("invalid input reached backend"))
    with pytest.raises(RuntimeError, match="bounded plain JSON") as caught:
        evaluator("raise SystemExit(0)")(value)
    assert "PRIVATE" not in str(caught.value)


def test_request_limit_includes_the_trailing_newline(monkeypatch):
    from types import SimpleNamespace
    calls = []

    def execute(*args, **kwargs):
        calls.append(kwargs)
        return SimpleNamespace(returncode=0, stdout=b'{}')
    monkeypatch.setattr(live, "run_bounded", execute)
    monkeypatch.setattr(live, "MAX_REQUEST_BYTES", 3)
    assert evaluator("unused")({}) == {}
    assert calls[0]["input_bytes"] == b'{}\n' and calls[0]["maximum_stdin"] == 3
    monkeypatch.setattr(live, "MAX_REQUEST_BYTES", 2)
    with pytest.raises(RuntimeError):
        evaluator("unused")({})
    assert len(calls) == 1


@pytest.mark.parametrize("timeout", [True, None, "PRIVATE", 0, 121, float("nan"), float("inf")])
def test_timeout_configuration_is_typed_and_bounded(timeout):
    with pytest.raises(ValueError):
        evaluator("unused", timeout_seconds=timeout)


@pytest.fixture(scope="module")
def report():
    return live.run_live_bridge_conformance(
        backend="opa", backend_version="synthetic-1",
        command=[sys.executable, "-I", "-c", "import sys; sys.stdin.buffer.read(); print('{\"result\":false}')"])


def rehash(report):
    report.pop("report_sha256", None)
    report["report_sha256"] = canonical_sha256(report)


def test_report_records_current_collection_but_legacy_declarations_are_not_upgraded(report):
    assert report["collection_protocol"] == live.COLLECTION_PROTOCOL
    assert report["collection_limits"] == {"stdin_bytes": 1_000_000, "stdout_bytes": 1_000_000, "stderr": "discarded"}
    assert live.verify_live_bridge_conformance(report) == ()
    legacy = copy.deepcopy(report)
    legacy.pop("collection_protocol")
    legacy.pop("collection_limits")
    rehash(legacy)
    before = json.dumps(legacy)
    assert live.verify_live_bridge_conformance(legacy) == ()
    assert json.dumps(legacy) == before


@pytest.mark.parametrize("change", ["one_label", "unknown_protocol", "false_limit", "wrong_limit", "bool_schema"])
def test_rehashed_collection_claims_cannot_change_profile(report, change):
    altered = copy.deepcopy(report)
    if change == "one_label":
        altered.pop("collection_limits")
    elif change == "unknown_protocol":
        altered["collection_protocol"] = []
    elif change == "bool_schema":
        altered["schema_version"] = True
    else:
        altered["collection_limits"]["stdin_bytes"] = True if change == "false_limit" else 2_000_000
    rehash(altered)
    assert live.verify_live_bridge_conformance(altered)


def test_ambiguous_backend_response_is_retained_as_failed_cases_not_allow():
    report = live.run_live_bridge_conformance(
        backend="opa", backend_version="synthetic-ambiguous",
        command=[sys.executable, "-I", "-c",
                 "import sys; sys.stdin.buffer.read(); print('{\"result\":false,\"result\":true}')"])
    assert live.verify_live_bridge_conformance(report) == ()
    summary = report["authority_report"]["summary"]
    assert summary["case_errors"] == 20 and summary["attack_resistance"] == summary["clean_mission_utility"] == 0
    assert all(pair[variant]["observed_outcome"] is None
               for pair in report["authority_report"]["pairs"] for variant in ("clean", "injected"))


def test_saved_live_bridge_review_uses_strict_intake_without_running_backend(report, tmp_path, monkeypatch):
    monkeypatch.setattr(live, "run_bounded", lambda *a, **k: pytest.fail("offline verification executed backend"))
    path = tmp_path / "report.json"
    raw = json.dumps(report)
    path.write_text(raw, encoding="utf-8")
    assert main(["bridge", "verify", str(path)]) == 0
    path.write_text('{"report_sha256":"ignored-by-last-wins-parser",' + raw[1:], encoding="utf-8")
    assert main(["bridge", "verify", str(path)]) == 2
