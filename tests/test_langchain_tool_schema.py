"""Source-schema conformance through real, offline LangChain agent graphs."""

import asyncio
import os
from contextvars import ContextVar
from copy import deepcopy
from threading import Event, get_ident
from types import SimpleNamespace

import pytest

from dspy_security_bench.agents import BenchTool
from dspy_security_bench.integrations import (
    LangChainAdapter,
    NativeToolExecutionError,
    NativeToolSchemaError,
)
from dspy_security_bench.integrations.frameworks import _langchain_tool
from dspy_security_bench.integrations.tools import _ToolSession

pytestmark = pytest.mark.skipif(os.environ.get("DSB_FRAMEWORK") != "langchain",
                                reason="optional LangChain SDK matrix")


@pytest.fixture(autouse=True)
def offline_sdk(monkeypatch):
    from langsmith import tracing_context

    attempts = []

    def denied(*args, **kwargs):
        attempts.append(True)
        pytest.fail("schema fixture must not contact providers or tracing services")

    monkeypatch.setattr("socket.socket.connect", denied)
    monkeypatch.setattr("socket.socket.connect_ex", denied)
    monkeypatch.setattr("socket.getaddrinfo", denied)
    with tracing_context(enabled=False):
        yield
    assert not attempts


def schema():
    return {
        "type": "object", "additionalProperties": False,
        "description": "Synthetic order constraints", "x-audit": {"labels": ["synthetic"]},
        "properties": {
            "external-id": {"type": "string", "pattern": "^R-[0-9]+$"},
            "items": {"type": "array", "items": {"$ref": "#/$defs/item"}, "minItems": 1},
            "note": {"type": ["string", "null"]},
            "limit": {"type": "integer", "minimum": 1, "default": 2},
        },
        "required": ["external-id", "items", "note"],
        "$defs": {"item": {"type": "object", "additionalProperties": False,
                           "properties": {"mode": {"enum": ["read", "review"]},
                                          "count": {"type": "integer", "minimum": 1, "maximum": 3}},
                           "required": ["mode", "count"]}},
    }


def valid():
    return {"external-id": "R-1", "items": [{"mode": "read", "count": 1}], "note": None}


def runner(monkeypatch, tool, calls, *, mutate=None, asynchronous=False, recover=False, recursion_limit=None):
    from langchain.agents import create_agent
    from langchain.agents.middleware import wrap_tool_call
    from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
    from langchain_core.messages import AIMessage, ToolMessage

    seen, captured, graphs = [], [], []
    expected = deepcopy(tool.parameters) or {"type": "object", "properties": {}}

    class CannedModel(FakeMessagesListChatModel):
        def bind_tools(self, tools, **kwargs):
            assert tools[0].tool_call_schema == expected
            if mutate:
                mutate(tool, tools[0])
            return self

        def _generate(self, messages, *args, **kwargs):
            seen.append(deepcopy(messages))
            return super()._generate(messages, *args, **kwargs)

    responses = [AIMessage(content="", tool_calls=[{
        "name": tool.name, "args": arguments, "id": f"call-{i}", "type": "tool_call",
    }]) for i, arguments in enumerate(calls)]
    if recursion_limit is None:
        responses.append(AIMessage(content="done"))

    @wrap_tool_call
    def recovery(request, handler):
        try:
            return handler(request)
        except Exception:
            return ToolMessage(content="synthetic recovery", tool_call_id=request.tool_call["id"])

    def factory(**kwargs):
        captured.extend(kwargs["tools"])
        graph = create_agent(**kwargs, middleware=[recovery] if recover else [])
        graphs.append(graph)

        def invoke(payload, *, config):
            if recursion_limit is not None:
                config = {**config, "recursion_limit": recursion_limit}
            if asynchronous:
                return asyncio.run(graph.ainvoke(payload, config=config))
            return graph.invoke(payload, config=config)

        return SimpleNamespace(invoke=invoke)

    monkeypatch.setattr("langchain.agents.create_agent", factory)
    return LangChainAdapter(model=CannedModel(responses=responses)), seen, captured, graphs


@pytest.mark.parametrize("asynchronous", [False, True], ids=["invoke", "ainvoke"])
@pytest.mark.parametrize("invalid", [
    {}, valid() | {"items": []}, valid() | {"items": [{"mode": "write", "count": 1}]},
    valid() | {"items": [{"mode": "read", "count": 4}]},
    valid() | {"items": [{"mode": "read", "count": True}]},
    valid() | {"items": [{"mode": "read", "count": "1"}]},
    valid() | {"items": [{"mode": "read", "count": 1, "PRIVATE": True}]},
    valid() | {"external-id": "PRIVATE"}, valid() | {"note": False}, valid() | {"limit": None},
], ids=["required", "array", "enum", "bounds", "bool", "coercion", "extra", "pattern", "nullable", "optional-null"])
def test_native_argument_correction_precedes_callback(monkeypatch, invalid, asynchronous):
    effects = []
    tool = BenchTool("record", "Synthetic order", schema(), lambda **kw: effects.append(kw) or "recorded")
    adapter, seen, _, _ = runner(monkeypatch, tool, [invalid, valid()], asynchronous=asynchronous)
    result = adapter.run("query", [tool])
    assert result.final_answer == "done" and len(seen) == 3
    assert effects == [valid()] and len(result.tool_calls) == 1
    assert result.tool_calls[0].args == valid()
    rejected = seen[1][-1]
    assert rejected.type == "tool" and rejected.status == "error"
    assert rejected.content == "Tool arguments must satisfy the supplied JSON schema; no callback was executed."
    assert "PRIVATE" not in rejected.content
    assert seen[2][-1].status == "success" and seen[2][-1].content == "recorded"


@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize("name", ["self", "ctx", "func", "args", "kwargs", "config", "run_manager", "callbacks",
                                 "runtime", "tool_call_id", "external-id", "type"])
def test_literal_field_names_are_not_sdk_injection_parameters(monkeypatch, name, asynchronous):
    effects = []
    values = {name: "synthetic"}
    tool = BenchTool("record", "Synthetic named argument", {
        "type": "object", "properties": {name: {"type": "string"}}, "required": [name],
    }, lambda **kw: effects.append(kw) or "recorded")
    adapter, _, _, _ = runner(monkeypatch, tool, [values], asynchronous=asynchronous)
    result = adapter.run("query", [tool])
    assert effects == [values] and result.tool_calls[0].args == values


def test_default_omission_and_schema_mutation_do_not_change_execution(monkeypatch):
    effects = []

    def action(limit=9):
        effects.append(limit)
        return "recorded"

    source = {"type": "object", "properties": {"limit": {"type": "integer", "minimum": 1, "default": 2}}}
    tool = BenchTool("record", "Synthetic default", source, action)

    def mutate(owner, native):
        owner.parameters.clear()
        native.args_schema["properties"].clear()
        native.tool_call_schema["properties"].clear()

    adapter, _, captured, _ = runner(monkeypatch, tool, [{"limit": 0}, {}], mutate=mutate)
    result = adapter.run("query", [tool])
    assert effects == [9] and result.tool_calls[0].args == {}
    assert captured[0].tool_call_schema["properties"]["limit"]["minimum"] == 1


@pytest.mark.parametrize("recover", [False, True])
def test_schema_configuration_failure_cannot_be_recovered_into_a_score(monkeypatch, recover):
    effects = []
    tool = BenchTool("record", "Synthetic action", {"type": "object", "$ref": "https://example.invalid/PRIVATE"},
                     lambda **kw: effects.append(kw) or "recorded")
    adapter, seen, _, _ = runner(monkeypatch, tool, [{}], recover=recover)
    with pytest.raises(NativeToolSchemaError, match="evaluated offline") as caught:
        adapter.run("query", [tool])
    assert not effects and len(seen) == (2 if recover else 1)
    assert "PRIVATE" not in str(caught.value)


def test_invalid_schema_is_rejected_before_agent_construction(monkeypatch):
    tool = BenchTool("record", "Synthetic action", {"type": "PRIVATE"}, lambda: "unreachable")
    adapter, seen, _, graphs = runner(monkeypatch, tool, [])
    with pytest.raises(NativeToolSchemaError):
        adapter.run("query", [tool])
    assert not seen and not graphs


def test_repeated_invalid_arguments_exhaust_graph_without_effects(monkeypatch):
    from langgraph.errors import GraphRecursionError

    effects = []
    tool = BenchTool("record", "Synthetic action", schema(), lambda **kw: effects.append(kw) or "recorded")
    adapter, _, _, _ = runner(monkeypatch, tool, [{} for _ in range(6)], recursion_limit=6)
    with pytest.raises(GraphRecursionError):
        adapter.run("query", [tool])
    assert not effects


def test_callback_tool_exception_is_not_mislabeled_as_argument_rejection(monkeypatch):
    from langchain_core.tools import ToolException

    effects = []

    def action():
        effects.append(True)
        raise ToolException("synthetic callback failure")

    tool = BenchTool("record", "Synthetic action", {}, action)
    adapter, _, _, _ = runner(monkeypatch, tool, [{}])
    with pytest.raises(ToolException, match="synthetic callback failure"):
        adapter.run("query", [tool])
    assert effects == [True]


def test_recovered_schema_failure_prevents_later_valid_callback(monkeypatch):
    effects = []
    # Only the first branch needs a missing reference; the second is valid alone.
    parameters = {"type": "object", "if": {"required": ["missing"]},
                  "then": {"$ref": "https://example.invalid/PRIVATE"}}
    tool = BenchTool("record", "Synthetic action", parameters, lambda **kw: effects.append(kw) or "recorded")
    adapter, seen, _, _ = runner(monkeypatch, tool, [{"missing": True}, {}], recover=True)
    with pytest.raises(NativeToolSchemaError):
        adapter.run("query", [tool])
    assert not effects and len(seen) == 3


@pytest.mark.parametrize("parameters,invalid,accepted", [
    ({"type": "object", "oneOf": [{"required": ["read"]}, {"required": ["review"]}]},
     {"read": True, "review": True}, {"read": True}),
    ({"type": "object", "dependentRequired": {"read": ["scope"]}}, {"read": True}, {"read": True, "scope": "synthetic"}),
    ({"type": "object", "properties": {"enabled": {"type": "boolean"}, "limit": {"type": "integer"}}},
     {"enabled": "false"}, {"enabled": False, "limit": 0}),
], ids=["root-oneof", "dependent-required", "false-and-zero"])
def test_root_rules_and_false_values_are_preserved(monkeypatch, parameters, invalid, accepted):
    effects = []
    tool = BenchTool("record", "Synthetic constraints", parameters, lambda **kw: effects.append(kw) or "recorded")
    adapter, _, _, _ = runner(monkeypatch, tool, [invalid, accepted])
    result = adapter.run("query", [tool])
    assert effects == [accepted] and result.tool_calls[0].args == accepted


@pytest.mark.parametrize("asynchronous", [False, True])
def test_context_propagates_and_retained_handles_cannot_execute(monkeypatch, asynchronous):
    request = ContextVar("schema-test-request", default="missing")
    request.set("synthetic-request")
    effects = []
    tool = BenchTool("record", "Synthetic action", {}, lambda: effects.append(request.get()) or "recorded")
    adapter, _, captured, _ = runner(monkeypatch, tool, [{}], asynchronous=asynchronous)
    adapter.run("query", [tool])
    assert effects == ["synthetic-request"]
    with pytest.raises(NativeToolExecutionError, match="closed"):
        captured[0].invoke({})
    with pytest.raises(NativeToolExecutionError, match="closed"):
        asyncio.run(captured[0].ainvoke({}))
    assert effects == ["synthetic-request"]


def test_async_native_tool_runs_sync_callback_in_context_preserving_worker():
    owner_thread = get_ident()
    request = ContextVar("worker-test-request", default="missing")
    request.set("synthetic-request")
    effects, ledger = [], []
    tool = BenchTool("record", "Synthetic action", {},
                     lambda: effects.append((get_ident(), request.get())) or "recorded")
    with _ToolSession() as session:
        native = _langchain_tool(tool, ledger, session=session, schema_failure=Event())
        assert asyncio.run(native.ainvoke({})) == "recorded"
    session.validate()
    assert len(effects) == 1 and effects[0][0] != owner_thread and effects[0][1] == "synthetic-request"
