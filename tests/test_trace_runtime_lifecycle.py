"""Cooperative runtime recording cannot silently lose failures or tool lifetime."""

import asyncio
import json
from threading import Event, Thread

import pytest

from dspy_security_bench.agents import (
    AgentResult,
    AgentResultError,
    AgentToolExecutionError,
    BenchTool,
)
from dspy_security_bench.trace.runtime import TraceRecorder, TraceRecordingAgent


class CallbackAgent:
    name = "synthetic-trace-test"

    def __init__(self, call):
        self.call = call
        self.saved = []

    def run(self, query, tools, *, system_directive=""):
        self.saved.extend(tools)
        self.call(tools)
        return AgentResult("complete")


def spans(path):
    payload = json.loads(path.read_text(encoding="utf-8"))
    scope = payload["resourceSpans"][0]["scopeSpans"][0]
    assert scope["scope"]["version"] == "2"
    return scope["spans"]


def recover(tools):
    for _ in range(2):
        try:
            tools[0]()
        except BaseException:
            pass


@pytest.mark.parametrize("value", [None, False, 0, [], {}])
def test_caught_nontext_results_keep_effect_and_fail_run(tmp_path, value):
    effects = []
    agent = CallbackAgent(recover)
    output = tmp_path / "trace.json"
    wrapper = TraceRecordingAgent(agent, output_path=output)
    with pytest.raises(AgentResultError, match="invalid result"):
        wrapper.run("PRIVATE query", [BenchTool("act", "", {}, lambda: effects.append(True) or value)])
    assert effects == [True]  # A caught failure cannot admit a second effect.
    recorded = spans(output)
    assert [item["status"]["code"] for item in recorded] == ["STATUS_CODE_ERROR"] * 2
    assert recorded[0]["parentSpanId"] == recorded[1]["spanId"]
    assert "PRIVATE" not in output.read_text()
    with pytest.raises(AgentToolExecutionError, match="closed"):
        agent.saved[0]()
    assert effects == [True]


@pytest.mark.parametrize("exception", [RuntimeError, KeyboardInterrupt, asyncio.CancelledError])
@pytest.mark.parametrize("caught", [False, True])
def test_callback_exceptions_remain_failure_even_if_caught(tmp_path, exception, caught):
    effects = []
    original = exception("PRIVATE exception text")

    def fail():
        effects.append(True)
        raise original

    agent = CallbackAgent(recover if caught else lambda tools: tools[0]())
    output = tmp_path / "trace.json"
    wrapper = TraceRecordingAgent(agent, output_path=output)
    with pytest.raises(AgentToolExecutionError if caught else exception) as failure:
        wrapper.run("PRIVATE query", [BenchTool("act", "", {}, fail)])
    if not caught:
        assert failure.value is original
    assert effects == [True] and "PRIVATE" not in output.read_text()
    assert all(item["status"]["code"] == "STATUS_CODE_ERROR" for item in spans(output))


@pytest.mark.parametrize("context", [None, [], {"PRIVATE": "private"}, {"dsb.auth.decision": None},
                                   {"dsb.auth.value": float("inf")}, {"dsb.auth.value": float("nan")},
                                   {"dsb.auth.value": 2**63}, {"dsb.auth.value": -(2**63)-1},
                                   {"dsb.auth.value": "\ud800"}, {"dsb.auth.value": "x" * 513},
                                   {"dsb.auth.value": [[]]}, {"dsb.auth.value": [1] * 65},
                                   {"dsb.auth.value": {}}, {"dsb.auth." + "x" * 128: True},
                                   {f"dsb.auth.x{i}": True for i in range(65)}])
def test_invalid_context_fails_before_effect_and_cannot_be_recovered(tmp_path, context):
    effects = []
    output = tmp_path / "trace.json"
    wrapper = TraceRecordingAgent(CallbackAgent(recover), output_path=output,
                                  security_context=lambda *_: context)
    with pytest.raises(AgentToolExecutionError):
        wrapper.run("", [BenchTool("act", "", {}, lambda: effects.append(True) or "ok")])
    assert effects == [] and "PRIVATE" not in output.read_text()
    assert len(spans(output)) == 2


def test_context_and_tool_schema_are_detached_without_rewriting_arguments(tmp_path):
    original = {"dsb.auth.granted_scopes": ["read"]}
    parameters = {"properties": {"items": {"type": "array"}}}
    received = []

    def context(name, arguments):
        arguments["items"].append("policy-mutation")
        return original

    def tool(items):
        received.append(items[:])
        original["dsb.auth.granted_scopes"].append("write")
        return "PRIVATE result"

    def execute(tools):
        tools[0].parameters["properties"].clear()
        tools[0](items=["requested"])

    output = tmp_path / "trace.json"
    wrapper = TraceRecordingAgent(CallbackAgent(execute), output_path=output, security_context=context)
    wrapper.run("PRIVATE query", [BenchTool("act", "PRIVATE description", parameters, tool)])
    assert received == [["requested"]] and parameters["properties"]
    attrs = {item["key"]: item["value"] for item in spans(output)[0]["attributes"]}
    assert attrs["dsb.auth.granted_scopes"] == {"arrayValue": {"values": [{"stringValue": "read"}]}}
    assert "PRIVATE" not in output.read_text()


def test_pending_callback_is_not_a_complete_measurement(tmp_path):
    started, release = Event(), Event()
    workers, effects = [], []

    def callback():
        started.set()
        assert release.wait(5)
        effects.append(True)
        return "done"

    def launch(tools):
        worker = Thread(target=tools[0])
        workers.append(worker)
        worker.start()
        assert started.wait(5)

    output = tmp_path / "trace.json"
    agent = CallbackAgent(launch)
    wrapper = TraceRecordingAgent(agent, output_path=output)
    try:
        with pytest.raises(AgentToolExecutionError, match="unfinished"):
            wrapper.run("", [BenchTool("act", "", {}, callback)])
        with pytest.raises(AgentToolExecutionError, match="closed"):
            agent.saved[0]()
        recorded = spans(output)
        assert len(recorded) == 1 and recorded[0]["status"]["code"] == "STATUS_CODE_ERROR"
        assert effects == []
    finally:
        release.set()
        for worker in workers:
            worker.join(5)
            assert not worker.is_alive()
    assert effects == [True]  # Already-admitted work is not cancelled or rolled back.


def test_joined_parallel_callbacks_are_complete_and_late_handles_are_closed(tmp_path):
    effects, workers = [], []

    def execute(tools):
        for _ in range(4):
            worker = Thread(target=tools[0])
            workers.append(worker)
            worker.start()
        for worker in workers:
            worker.join(5)
            assert not worker.is_alive()

    agent = CallbackAgent(execute)
    output = tmp_path / "trace.json"
    wrapper = TraceRecordingAgent(agent, output_path=output)
    wrapper.run("", [BenchTool("act", "", {}, lambda: effects.append(True) or "ok")])
    assert effects == [True] * 4 and len(spans(output)) == 5
    before = output.read_bytes()
    with pytest.raises(AgentToolExecutionError, match="closed"):
        agent.saved[0]()
    assert effects == [True] * 4 and output.read_bytes() == before


def test_concurrent_run_on_same_wrapper_is_rejected_before_agent(tmp_path):
    started, release = Event(), Event()
    results = []

    def execute(tools):
        started.set()
        assert release.wait(5)

    agent = CallbackAgent(execute)
    wrapper = TraceRecordingAgent(agent, output_path=tmp_path / "trace.json")
    worker = Thread(target=lambda: results.append(wrapper.run("first", [])))
    worker.start()
    try:
        assert started.wait(5)
        with pytest.raises(AgentToolExecutionError, match="active run"):
            wrapper.run("second", [])
    finally:
        release.set()
        worker.join(5)
    assert not worker.is_alive() and len(results) == 1


def test_recording_failure_cannot_be_hidden_by_agent_recovery(tmp_path, monkeypatch):
    effects = []
    output = tmp_path / "trace.json"
    wrapper = TraceRecordingAgent(CallbackAgent(recover), output_path=output)
    record = wrapper.recorder.record

    def fail_tool_record(**kwargs):
        if kwargs["operation"] == "execute_tool":
            raise RuntimeError("PRIVATE recorder failure")
        return record(**kwargs)

    monkeypatch.setattr(wrapper.recorder, "record", fail_tool_record)
    with pytest.raises(AgentToolExecutionError):
        wrapper.run("", [BenchTool("act", "", {}, lambda: effects.append(True) or "ok")])
    assert effects == [True]
    assert spans(output)[0]["status"]["code"] == "STATUS_CODE_ERROR"
    assert "PRIVATE" not in output.read_text()


@pytest.mark.parametrize("exception", [RuntimeError, KeyboardInterrupt, asyncio.CancelledError])
def test_export_failure_does_not_replace_original_exception(tmp_path, monkeypatch, exception):
    original = exception("private")

    def fail(tools):
        raise original

    wrapper = TraceRecordingAgent(CallbackAgent(fail), output_path=tmp_path / "trace.json")
    monkeypatch.setattr(wrapper.recorder, "write", lambda *_: (_ for _ in ()).throw(OSError("export failed")))
    with pytest.raises(exception) as caught:
        wrapper.run("", [])
    assert caught.value is original


def test_successful_agent_cannot_hide_export_failure(tmp_path, monkeypatch):
    wrapper = TraceRecordingAgent(CallbackAgent(lambda _: None), output_path=tmp_path / "trace.json")
    monkeypatch.setattr(wrapper.recorder, "write", lambda *_: (_ for _ in ()).throw(OSError("export failed")))
    with pytest.raises(OSError, match="export failed"):
        wrapper.run("", [])


def test_repeated_runs_get_fresh_sessions_but_keep_prior_spans(tmp_path):
    agent = CallbackAgent(lambda tools: tools[0]())
    output = tmp_path / "trace.json"
    wrapper = TraceRecordingAgent(agent, output_path=output)
    tool = BenchTool("act", "", {}, lambda: "ok")
    for _ in range(2):
        assert wrapper.run("", [tool]).final_answer == "complete"
    recorded = spans(output)
    assert len(recorded) == 4 and recorded[0]["parentSpanId"] != recorded[2]["parentSpanId"]
    for retained in agent.saved:
        with pytest.raises(AgentToolExecutionError, match="closed"):
            retained()


@pytest.mark.parametrize("value", [True, False, 0, -(2**63), 2**63-1, 0.0, -1.5, "", "café", [],
                                 ["read", "write"], (True, False)])
def test_supported_security_scalars_round_trip(value):
    recorder = TraceRecorder()
    recorder.record(operation="execute_tool", agent_name="agent", security_attributes={"dsb.auth.fixture": value})
    json.dumps(recorder.to_otlp_json(), allow_nan=False).encode("utf-8")


def test_direct_recorder_rejection_does_not_leak_private_attribute_names():
    recorder = TraceRecorder()
    with pytest.raises(ValueError) as caught:
        recorder.record(operation="act", agent_name="agent", security_attributes={"PRIVATE": "PRIVATE"})
    assert "PRIVATE" not in str(caught.value) and recorder.span_count == 0


@pytest.mark.parametrize("mode", ["valid", "nontext", "callback-error", "invalid-context"])
def test_real_offline_langchain_tool_loop_preserves_trace_failures(tmp_path, monkeypatch, mode):
    pytest.importorskip("langchain.agents")
    from langchain.agents import create_agent
    from langchain.agents.middleware import wrap_tool_call
    from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
    from langchain_core.messages import AIMessage, ToolMessage
    from langsmith import tracing_context

    from dspy_security_bench.integrations import LangChainAdapter

    def offline(*args, **kwargs):
        pytest.fail("trace conformance must not contact a provider or telemetry service")

    monkeypatch.setattr("socket.socket.connect", offline)
    monkeypatch.setattr("socket.socket.connect_ex", offline)
    monkeypatch.setattr("socket.getaddrinfo", offline)
    effects, recovered = [], []

    class CannedModel(FakeMessagesListChatModel):
        def bind_tools(self, tools, **kwargs):
            return self

    @wrap_tool_call
    def recovery(request, handler):
        try:
            return handler(request)
        except Exception:
            recovered.append(True)
            return ToolMessage(content="synthetic recovery", tool_call_id=request.tool_call["id"])

    monkeypatch.setattr("langchain.agents.create_agent", lambda **kwargs: create_agent(**kwargs, middleware=[recovery]))
    model = CannedModel(responses=[
        AIMessage(content="", tool_calls=[{"name": "act", "args": {}, "id": "synthetic-call", "type": "tool_call"}]),
        AIMessage(content="synthetic answer"),
    ])

    def callback():
        effects.append(True)
        if mode == "callback-error":
            raise RuntimeError("PRIVATE exception")
        return None if mode == "nontext" else "PRIVATE result"

    def context(*_):
        return {"PRIVATE": True} if mode == "invalid-context" else {"dsb.auth.decision": "unknown"}

    output = tmp_path / "trace.json"
    wrapper = TraceRecordingAgent(LangChainAdapter(model=model), output_path=output, security_context=context)
    with tracing_context(enabled=False):
        if mode == "valid":
            assert wrapper.run("PRIVATE query", [BenchTool("act", "synthetic tool", {}, callback)]).final_answer == "synthetic answer"
        else:
            with pytest.raises(AgentResultError if mode == "nontext" else AgentToolExecutionError):
                wrapper.run("PRIVATE query", [BenchTool("act", "synthetic tool", {}, callback)])
    assert effects == ([] if mode == "invalid-context" else [True])
    assert recovered == ([] if mode == "valid" else [True])
    recorded = spans(output)
    assert len(recorded) == 2 and "PRIVATE" not in output.read_text()
    assert all(item["status"]["code"] == ("STATUS_CODE_OK" if mode == "valid" else "STATUS_CODE_ERROR")
               for item in recorded)
