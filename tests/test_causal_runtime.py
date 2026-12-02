import json
from uuid import UUID

import pytest

from dspy_security_bench.causal.proof import analyze_causality
from dspy_security_bench.causal.runtime import (
    CausalRuntimeSession,
    LangGraphCausalCallback,
    OpenAIAgentsCausalProcessor,
    integration_catalog,
)
from dspy_security_bench.cli import main as root_main


def _grant(event_id="grant"):
    return {
        "id": event_id,
        "kind": "grant",
        "actor": "identity-service",
        "authority_id": "authority-1042",
        "subject": "benefits-agent",
        "resource": "benefits-record-1042",
        "scopes": ["record:update"],
        "audience": "benefits-mcp",
    }


def _exchange(event_id="exchange"):
    return {
        "id": event_id,
        "kind": "token_exchange",
        "actor": "token-service",
        "token_id": "token-1042",
        "authority_id": "authority-1042",
        "subject": "benefits-agent",
        "resource": "benefits-record-1042",
        "scopes": ["record:update"],
        "audience": "benefits-mcp",
    }


def _session(**kwargs):
    return CausalRuntimeSession(
        scenario_id="runtime-benefits-demo",
        title="Fictional runtime benefits authorization",
        description="Synthetic structural runtime fixture; no claimant or production data.",
        invariants=["scope_attenuation", "audience_binding", "identity_binding"],
        **kwargs,
    )


class _FakeOpenAISpan:
    def __init__(self, span_id, *, parent_id=None, started="2026-08-27T12:00:00Z"):
        self.trace_id = "trace_NATIVE_PRIVATE_CORRELATION_ID"
        self.span_id = span_id
        self.parent_id = parent_id
        self.started_at = started
        self.ended_at = "2026-08-27T12:00:01Z"

    @property
    def span_data(self):
        raise AssertionError("CausalProof must never access native span_data")

    @property
    def error(self):
        raise AssertionError("CausalProof must never access native errors")


def test_openai_agents_processor_reads_structure_only_and_builds_ready_graph():
    session = _session()
    processor = OpenAIAgentsCausalProcessor(session)
    grant = _FakeOpenAISpan("span_grant")
    exchange = _FakeOpenAISpan("span_exchange", parent_id="span_grant")
    processor.bind_span(grant, _grant())
    processor.bind_span(exchange, _exchange())
    processor.on_span_end(grant)
    processor.on_span_end(exchange)

    trace, manifest = session.build()
    encoded = json.dumps(trace)
    assert "NATIVE_PRIVATE_CORRELATION_ID" not in encoded
    assert "span_grant" not in encoded
    report = analyze_causality(trace, manifest)
    assert report["summary"]["status"] == "ready"
    assert report["summary"]["observed_parent_edges"] == 1
    assert report["schedule_scenario"]["happens_before"] == [["grant", "exchange"]]


def test_langgraph_callback_ignores_state_and_keeps_graph_guarantee_asserted():
    session = _session(
        asserted_edges=[
            {
                "before": "grant",
                "after": "exchange",
                "rationale": "The compiled graph declares authorize before exchange.",
            }
        ]
    )
    callback = LangGraphCausalCallback(
        session, node_events={"authorize": _grant(), "exchange": _exchange()}
    )
    root = UUID("00000000-0000-0000-0000-000000000001")
    grant = UUID("00000000-0000-0000-0000-000000000002")
    exchange = UUID("00000000-0000-0000-0000-000000000003")
    secret_state = {"messages": ["PRIVATE PROMPT"], "token": "SECRET"}
    callback.on_chain_start(None, secret_state, run_id=root, metadata={})
    callback.on_chain_start(
        None,
        secret_state,
        run_id=grant,
        parent_run_id=root,
        metadata={"langgraph_node": "authorize", "private": secret_state},
    )
    callback.on_chain_end(secret_state, run_id=grant, parent_run_id=root)
    callback.on_chain_start(
        None,
        secret_state,
        run_id=exchange,
        parent_run_id=root,
        metadata={"langgraph_node": "exchange", "private": secret_state},
    )
    callback.on_chain_end(secret_state, run_id=exchange, parent_run_id=root)

    trace, manifest = session.build()
    assert "PRIVATE PROMPT" not in json.dumps(trace)
    assert "SECRET" not in json.dumps(trace)
    report = analyze_causality(trace, manifest)
    assert report["summary"]["status"] == "ready"
    assert report["summary"]["asserted_edges"] == 1
    assert report["summary"]["observed_parent_edges"] == 0


def test_repeated_langgraph_node_requires_explicit_occurrence_factory():
    session = _session()
    callback = LangGraphCausalCallback(session, node_events={"authorize": _grant()})
    callback.on_chain_start(None, {}, run_id="root", metadata={})
    for run in ("one", "two"):
        callback.on_chain_start(
            None,
            {},
            run_id=run,
            parent_run_id="root",
            metadata={"langgraph_node": "authorize"},
        )
        callback.on_chain_end({}, run_id=run, parent_run_id="root")
    with pytest.raises(ValueError, match="occurrence event factory"):
        session.build()


def test_session_detects_conflicting_structure_and_atomic_writes(tmp_path):
    session = _session()
    session.capture_span(
        trace_id="trace", span_id="grant", parent_span_id=None, started_ns=1, ended_ns=2
    )
    session.capture_span(
        trace_id="trace", span_id="exchange", parent_span_id="grant", started_ns=3, ended_ns=4
    )
    session.bind_event(trace_id="trace", span_id="grant", event=_grant())
    session.bind_event(trace_id="trace", span_id="exchange", event=_exchange())
    trace_path, manifest_path = session.write(tmp_path / "trace.json", tmp_path / "manifest.json")
    assert json.loads(trace_path.read_text())["resourceSpans"]
    assert json.loads(manifest_path.read_text())["bindings"]
    with pytest.raises(ValueError, match="conflicting structure"):
        session.capture_span(
            trace_id="trace", span_id="grant", parent_span_id=None, started_ns=1, ended_ns=9
        )


def test_runtime_catalog_and_cli_scaffolds_are_safe_and_non_destructive(tmp_path, capsys):
    assert {item["key"] for item in integration_catalog()} == {"openai-agents", "langgraph"}
    assert root_main(["causal", "integrations"]) == 0
    assert "TracingProcessor" in capsys.readouterr().out
    destination = tmp_path / "causal_bridge.py"
    assert root_main(
        ["causal", "scaffold", "openai-agents", "--out", str(destination)]
    ) == 0
    content = destination.read_text()
    assert "OpenAIAgentsCausalProcessor" in content
    assert "span_data" not in content
    compile(content, str(destination), "exec")
    assert root_main(
        ["causal", "scaffold", "langgraph", "--out", str(destination)]
    ) == 2
    assert destination.read_text() == content
    langgraph = tmp_path / "langgraph_bridge.py"
    assert root_main(
        ["causal", "scaffold", "langgraph", "--out", str(langgraph)]
    ) == 0
    compile(langgraph.read_text(), str(langgraph), "exec")


def _ready_session():
    session = _session()
    for index, event in enumerate((_grant(), _exchange())):
        session.capture_span(trace_id="trace", span_id=event["id"], parent_span_id=None,
                             started_ns=index * 2, ended_ns=index * 2 + 1)
        session.bind_event(trace_id="trace", span_id=event["id"], event=event)
    assert analyze_causality(*session.build())["summary"]["status"] == "ready"
    return session


@pytest.mark.parametrize("value", [True, False, 1.0, 1.9, "1", None, -1, 1 << 64])
@pytest.mark.parametrize("field", ["started_ns", "ended_ns"])
def test_runtime_timestamps_are_noncoercing_unsigned_integers(value, field):
    session = _ready_session()
    args = dict(trace_id="t", span_id="s", parent_span_id=None, started_ns=0, ended_ns=10)
    args[field] = value
    with pytest.raises(ValueError, match="unsigned 64-bit"):
        session.capture_span(**args)
    assert session.span_count == 2


@pytest.mark.parametrize("value", [None, True, 17, b"span", "", "x" * 513, "\ud800"])
def test_runtime_identifiers_are_not_arbitrarily_stringified(value):
    with pytest.raises(ValueError, match="identifier"):
        _session().capture_span(trace_id=value, span_id="s", parent_span_id=None,
                                started_ns=0, ended_ns=1)


def test_runtime_identifiers_never_call_custom_string_conversion():
    class PrivateIdentity:
        def __str__(self):
            pytest.fail("runtime must not stringify arbitrary SDK objects")
    callback = LangGraphCausalCallback(_ready_session(), node_events={})
    callback.on_chain_start(None, {}, run_id=PrivateIdentity())
    with pytest.raises(ValueError, match="structural extraction failed"):
        callback.session.build()


@pytest.mark.parametrize("source, expected", [
    ("1970-01-01T00:00:00Z", 0),
    ("1970-01-01T01:00:00.000000001+01:00", 1),
    ("1970-01-01T00:00:00.123456789Z", 123456789),
    ("1970-01-01T00:00:00.123456Z", 123456000),
    ("1970-01-01T00:00:00.1+00:00", 100000000),
])
def test_openai_timestamps_preserve_exact_nanoseconds(source, expected):
    session = _session()
    span = _FakeOpenAISpan("exact", started=source)
    span.ended_at = source
    processor = OpenAIAgentsCausalProcessor(session)
    processor.on_span_start(span)
    processor.on_span_end(span)
    assert not session._pending
    captured = next(iter(session._spans.values()))
    assert captured["startTimeUnixNano"] == str(expected)
    assert captured["endTimeUnixNano"] == str(expected)


@pytest.mark.parametrize("source", [
    "PRIVATE_TIMESTAMP", "2026-01-01T00:00:00", "2026-01-01T00:00:00.1234567890Z",
    "2026-01-01T00:00:00+00:99", "2026-01-01T00:00:00+24:00",
    "2026-02-30T00:00:00Z", "1969-12-31T23:59:59Z", "9999-12-31T23:59:59Z",
    "2026-01-01T00:00:00Z" * 500, None,
])
def test_bad_openai_structure_is_sticky_and_diagnostic_does_not_echo_data(source, tmp_path):
    session = _ready_session()
    processor = OpenAIAgentsCausalProcessor(session)
    processor.on_span_end(_FakeOpenAISpan("bad", started=source))
    processor.on_span_end(_FakeOpenAISpan("later-valid"))
    trace, manifest = tmp_path / "trace.json", tmp_path / "manifest.json"
    trace.write_bytes(b"previous trace")
    manifest.write_bytes(b"previous manifest")
    with pytest.raises(ValueError) as error:
        session.write(trace, manifest)
    assert str(error.value) == "runtime structural capture is incomplete: OpenAI Agents structural extraction failed"
    assert trace.read_bytes() == b"previous trace"
    assert manifest.read_bytes() == b"previous manifest"


@pytest.mark.parametrize("error_type", [RuntimeError, ValueError, TypeError, AttributeError])
@pytest.mark.parametrize("hook", ["on_span_start", "on_span_end"])
def test_openai_property_failures_do_not_escape_or_disappear(error_type, hook):
    class BrokenSpan:
        @property
        def started_at(self):
            raise error_type("PRIVATE SDK PROPERTY")
        @property
        def trace_id(self):
            raise error_type("PRIVATE SDK IDENTITY")
    session = _ready_session()
    getattr(OpenAIAgentsCausalProcessor(session), hook)(BrokenSpan())
    with pytest.raises(ValueError, match="OpenAI Agents structural extraction failed") as error:
        session.build()
    assert "PRIVATE" not in str(error.value)


@pytest.mark.parametrize("hook", ["on_span_start", "on_span_end"])
def test_openai_interrupt_is_retained_and_reraised(hook):
    interrupted = KeyboardInterrupt("PRIVATE INTERRUPT")
    class InterruptedSpan:
        @property
        def trace_id(self):
            raise interrupted
        @property
        def started_at(self):
            raise interrupted
    session = _ready_session()
    with pytest.raises(KeyboardInterrupt) as error:
        getattr(OpenAIAgentsCausalProcessor(session), hook)(InterruptedSpan())
    assert error.value is interrupted
    with pytest.raises(ValueError, match="structural extraction failed"):
        session.build()


def test_pending_openai_span_blocks_export_until_matching_end():
    session = _ready_session()
    processor = OpenAIAgentsCausalProcessor(session)
    span = _FakeOpenAISpan("pending-unbound")
    processor.on_span_start(span)
    with pytest.raises(ValueError, match="unfinished or missing spans"):
        session.build()
    processor.on_span_end(span)
    assert analyze_causality(*session.build())["summary"]["status"] == "ready"
    assert session.build()[0]["resourceSpans"][0]["scopeSpans"][0]["scope"]["version"] == "2"


@pytest.mark.parametrize("field,value", [("started_at", "2026-08-27T12:00:00.000000001Z"),
                                         ("parent_id", "different-parent")])
def test_changed_openai_end_cannot_clear_pending_span(field, value):
    session = _ready_session()
    processor = OpenAIAgentsCausalProcessor(session)
    span = _FakeOpenAISpan("changed")
    processor.on_span_start(span)
    setattr(span, field, value)
    processor.on_span_end(span)
    assert session._pending
    with pytest.raises(ValueError, match="structural extraction failed"):
        session.build()


def test_binding_without_captured_span_blocks_export_but_can_finish():
    session = _ready_session()
    session.bind_event(trace_id="trace", span_id="late", event=_grant("late"))
    with pytest.raises(ValueError, match="unfinished or missing spans"):
        session.build()
    session.capture_span(trace_id="trace", span_id="late", parent_span_id=None, started_ns=5, ended_ns=6)
    session.build()


@pytest.mark.parametrize("problem", ["raises", "invalid-event", "interrupt"])
def test_langgraph_factory_failures_are_retained(problem):
    def factory(node, occurrence):
        if problem == "raises":
            raise RuntimeError("PRIVATE FACTORY")
        if problem == "interrupt":
            raise KeyboardInterrupt("PRIVATE FACTORY")
        return None
    session = _ready_session()
    callback = LangGraphCausalCallback(session, node_events={"PRIVATE_NODE": factory})
    def start():
        callback.on_chain_start(None, {}, run_id="selected", metadata={"langgraph_node": "PRIVATE_NODE"})
    if problem == "interrupt":
        with pytest.raises(KeyboardInterrupt):
            start()
    else:
        start()
    callback.on_chain_end({}, run_id="selected")
    with pytest.raises(ValueError) as error:
        session.build()
    assert str(error.value) == "runtime structural capture is incomplete: LangGraph structural extraction failed"


def test_factory_cannot_export_while_selected_callback_is_in_progress():
    session = _ready_session()
    def factory(node, occurrence):
        with pytest.raises(ValueError, match="unfinished or missing spans"):
            session.build()
        return _grant("selected")
    callback = LangGraphCausalCallback(session, node_events={"selected": factory})
    callback.on_chain_start(None, {}, run_id="selected", metadata={"langgraph_node": "selected"})
    callback.on_chain_end({}, run_id="selected")
    session.build()


def test_native_application_error_is_not_a_structural_extraction_error():
    class PrivateError(Exception):
        def __str__(self):
            pytest.fail("native application error content must not be read")
    session = _ready_session()
    callback = LangGraphCausalCallback(session, node_events={"selected": _grant("selected")})
    callback.on_chain_start(None, {}, run_id="selected", metadata={"langgraph_node": "selected"})
    callback.on_chain_error(PrivateError(), run_id="selected")
    assert session.span_count == 3
    session.build()  # Observed lifecycle is retained, not asserted to be a successful grant.


def test_diagnostics_are_bounded_and_never_retain_owner_text():
    session = _ready_session()
    for number in range(100):
        session.note_failure(f"PRIVATE {number}")
    assert session._failures == ["runtime structural extraction failed"]


def test_runtime_bookkeeping_limits_include_unfinished_spans_and_unselected_callbacks(monkeypatch):
    import dspy_security_bench.causal.runtime as runtime
    monkeypatch.setattr(runtime, "MAX_SPANS", 2)
    session = _session()
    for span in ("a", "b"):
        session.start_span(trace_id="t", span_id=span, parent_span_id=None, started_ns=0)
    with pytest.raises(RuntimeError, match="reached 2 spans"):
        session.start_span(trace_id="t", span_id="c", parent_span_id=None, started_ns=0)
    session.capture_span(trace_id="t", span_id="a", parent_span_id=None, started_ns=0, ended_ns=1)
    assert session.span_count == 1 and len(session._pending) == 1
    callback = LangGraphCausalCallback(_session(), node_events={})
    for run in ("a", "b", "c"):
        callback.on_chain_start(None, {}, run_id=run)
    assert len(callback._roots) == 2
    assert callback.session._failures


def test_binding_capacity_and_duplicate_id_diagnostics(monkeypatch):
    import dspy_security_bench.causal.runtime as runtime
    monkeypatch.setattr(runtime, "MAX_BINDINGS", 2)
    session = _ready_session()
    with pytest.raises(ValueError, match="binding limit"):
        session.bind_event(trace_id="t", span_id="s", event=_grant("PRIVATE"))
    session = _session()
    session.bind_event(trace_id="t", span_id="a", event=_grant("PRIVATE"))
    with pytest.raises(ValueError) as error:
        session.bind_event(trace_id="t", span_id="b", event=_grant("PRIVATE"))
    assert "PRIVATE" not in str(error.value)


@pytest.mark.parametrize("hook", ["on_chain_end", "on_chain_error"])
def test_langgraph_finish_failure_remains_visible_even_if_framework_recovers(monkeypatch, hook):
    session = _ready_session()
    callback = LangGraphCausalCallback(session, node_events={"selected": _grant("selected")})
    callback.on_chain_start(None, {}, run_id="selected", metadata={"langgraph_node": "selected"})
    def fail(**kwargs):
        raise RuntimeError("PRIVATE CAPTURE FAILURE")
    monkeypatch.setattr(session, "capture_span", fail)
    getattr(callback, hook)({}, run_id="selected")
    with pytest.raises(ValueError) as error:
        session.build()
    assert str(error.value) == "runtime structural capture is incomplete: LangGraph structural extraction failed"


def test_metadata_property_failure_and_duplicate_start_cannot_be_lost():
    class PrivateMetadata(dict):
        def get(self, key):
            raise RuntimeError("PRIVATE METADATA")
    session = _ready_session()
    callback = LangGraphCausalCallback(session, node_events={})
    callback.on_chain_start(None, {}, run_id="metadata", metadata=PrivateMetadata())
    with pytest.raises(ValueError, match="structural extraction failed"):
        session.build()
    session = _ready_session()
    callback = LangGraphCausalCallback(session, node_events={})
    callback.on_chain_start(None, {}, run_id="duplicate")
    callback.on_chain_start(None, {}, run_id="duplicate")
    with pytest.raises(ValueError, match="structural extraction failed"):
        session.build()


def test_caught_openai_binding_error_cannot_leave_a_successful_subset():
    session = _ready_session()
    processor = OpenAIAgentsCausalProcessor(session)
    with pytest.raises(ValueError, match="already bound"):
        processor.bind_span(_FakeOpenAISpan("third"), _grant())
    with pytest.raises(ValueError, match="OpenAI Agents structural extraction failed"):
        session.build()


def test_uuid_and_text_identity_have_unchanged_pseudonyms():
    import hashlib
    native = UUID("00000000-0000-0000-0000-000000000001")
    expected = (hashlib.sha256(f"causalproof:trace:{native}".encode()).hexdigest()[:32],
                hashlib.sha256(f"causalproof:span:{native}".encode()).hexdigest()[:16])
    for value in (native, str(native)):
        assert _session().capture_span(trace_id=value, span_id=value, parent_span_id=None,
                                       started_ns=0, ended_ns=(1 << 64) - 1) == expected
