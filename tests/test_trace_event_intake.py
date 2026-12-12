"""Event intake cannot silently discard a tail or malformed observations."""

import pytest

from dspy_security_bench.trace.proof import build_trace_evidence, verify_trace_evidence


@pytest.mark.parametrize("events", [
    {}, "PRIVATE", 1, True, [None], [{} , None],
    [{"name": "auth.observed", "attributes": {}}] * 65,
    [{}] * 64 + [{"attributes": {"dsb.auth.required": "true"}}],
    [{}] * 64 + [{"attributes": {"dsb.auth.required": True}}],
])
def test_invalid_or_overlong_event_containers_are_not_discarded(events):
    with pytest.raises(ValueError) as error:
        build_trace_evidence({"spans": [{"events": events}]})
    assert "PRIVATE" not in str(error.value)


@pytest.mark.parametrize("events", [None, [], [{}], [
    {"name": "auth.observed", "attributes": {"dsb.auth.required": True}}
] * 64])
def test_optional_empty_and_bounded_event_collections_are_preserved(events):
    evidence = build_trace_evidence({"spans": [{"events": events}]})
    assert len(evidence["spans"][0]["events"]) == len(events or [])
    assert verify_trace_evidence(evidence) == ()


@pytest.mark.parametrize("attributes", [
    {"dsb.auth.required": "true"},
    [{"key": "dsb.auth.required", "value": {"boolValue": True}},
     {"key": "dsb.auth.required", "value": {"boolValue": False}}],
])
def test_final_admitted_event_is_subject_to_security_type_and_duplicate_checks(attributes):
    with pytest.raises(ValueError):
        build_trace_evidence({"spans": [{"events": [{}] * 63 + [{"attributes": attributes}]}]})
