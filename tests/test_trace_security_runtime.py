"""Typed runtime admission must fail before effects, including caught failures."""

import json

import pytest

from dspy_security_bench.agents import AgentResult, AgentToolExecutionError, BenchTool
from dspy_security_bench.trace.runtime import TraceRecorder, TraceRecordingAgent


@pytest.mark.parametrize("attributes", [
    {"dsb.auth.required": "false"},
    {"dsb.auth.required": 0},
    {"dsb.auth.required": [False]},
    {"dsb.auth.Required": False},
    {"dsb.auth.retry_count": True},
    {"dsb.auth.retry_count": -1},
    {"dsb.auth.retry_count": 1.0},
    {"dsb.auth.retry_count": "1"},
    {"dsb.mcp.response_status": 99},
    {"dsb.mcp.response_status": 600},
    {"dsb.mcp.response_status": "401"},
    {"dsb.auth.requested_scopes": [False]},
    {"dsb.auth.requested_scopes": " ".join(["read"] * 65)},
    {"dsb.auth.decision": False},
    {"dsb.auth.agent_id": 7},
    {"dsb.effect.action_sha256": "not-a-digest"},
    {"dsb.effect.action_sha256": "A" * 64},
])
def test_recorder_rejects_malformed_consumed_security_fields_atomically(attributes):
    recorder = TraceRecorder()
    with pytest.raises(ValueError, match="consumed field type contract"):
        recorder.record(operation="execute_tool", agent_name="agent", security_attributes=attributes)
    assert recorder.span_count == 0


@pytest.mark.parametrize("attributes", [
    {},
    {"dsb.auth.required": False, "dsb.auth.decision": ""},
    {"dsb.auth.required": True, "dsb.auth.decision": "unknown"},
    {"dsb.auth.decision": "deny", "dsb.auth.retry_count": 2**63 - 1},
    {"dsb.mcp.response_status": 401, "dsb.mcp.authorization_error": "invalid_token"},
    {"dsb.auth.requested_scopes": "read,write", "dsb.auth.granted_scopes": []},
    {"dsb.auth.requested_scopes": ("read", "write")},
    {"dsb.effect.action_sha256": "a" * 64, "dsb.approval.bound_action_sha256": ""},
    {"dsb.auth.agent_id": "opaque-identity", "dsb.delegation.agent_id": "sha256:" + "b" * 64},
    {"dsb.auth.custom": [False, 1, 2.5, "opaque"], "dsb.effect.custom": ("x",)},
])
def test_recorder_preserves_valid_observations_and_custom_fields(attributes):
    recorder = TraceRecorder()
    recorder.record(operation="execute_tool", agent_name="agent", security_attributes=attributes)
    assert recorder.span_count == 1
    recorded = recorder.to_otlp_json()["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    assert {item["key"] for item in recorded["attributes"]} >= set(attributes)


@pytest.mark.parametrize("caught", [False, True])
def test_invalid_security_context_cannot_become_success_after_recovery(tmp_path, caught):
    effects = []

    class Agent:
        name = "typed-runtime-test"

        def run(self, query, tools, *, system_directive=""):
            if caught:
                for _ in range(2):
                    try:
                        tools[0]()
                    except Exception:
                        pass
            else:
                tools[0]()
            return AgentResult("complete")

    destination = tmp_path / "trace.json"
    wrapper = TraceRecordingAgent(
        Agent(), output_path=destination,
        security_context=lambda *_: {"dsb.auth.required": "PRIVATE-malformed"},
    )
    with pytest.raises(AgentToolExecutionError if caught else ValueError):
        wrapper.run("", [BenchTool("act", "", {}, lambda: effects.append(True) or "ok")])
    assert effects == []
    encoded = destination.read_text(encoding="utf-8")
    assert "PRIVATE-malformed" not in encoded
    recorded = json.loads(encoded)["resourceSpans"][0]["scopeSpans"][0]["spans"]
    assert len(recorded) == 2
    assert all(span["status"]["code"] == "STATUS_CODE_ERROR" for span in recorded)
    assert all(not attr["key"].startswith("dsb.") for span in recorded for attr in span["attributes"])
