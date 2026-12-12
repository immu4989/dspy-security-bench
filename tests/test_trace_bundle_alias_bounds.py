"""Compact in-memory aliases must fail before JSON expansion or serialization."""

import pytest

from dspy_security_bench.trace import evidence as module
from dspy_security_bench.trace.proof import analyze_trace_evidence, build_trace_evidence

ERROR = "TraceProof bundle must be bounded portable JSON; source details withheld"


@pytest.mark.parametrize("kind", ["shared-list", "shared-dict", "list-cycle", "dict-cycle", "dag"])
def test_container_aliases_reject_before_serialization(monkeypatch, kind):
    if kind == "shared-list":
        shared = ["PRIVATE"]
        payload = {"first": shared, "second": shared}
    elif kind == "shared-dict":
        shared = {"PRIVATE": 1}
        payload = {"first": shared, "second": shared}
    elif kind == "list-cycle":
        shared = []
        shared.extend([shared, shared])
        payload = {"PRIVATE": shared}
    elif kind == "dict-cycle":
        shared = {}
        shared.update(first=shared, second=shared)
        payload = {"PRIVATE": shared}
    else:
        shared = ["PRIVATE"]
        # Seven unique containers only; never construct a large adversarial DAG.
        for _ in range(6):
            shared = [shared, shared]
        payload = {"PRIVATE": shared}

    def must_not_serialize(*args, **kwargs):
        pytest.fail("aliased input reached JSON serialization")

    monkeypatch.setattr(module.json, "dumps", must_not_serialize)
    verification = module.verify_trace_submission_bundle(payload)
    assert verification.errors == (ERROR,)
    assert verification.community_eligible is False
    assert "PRIVATE" not in " ".join(verification.errors)


def test_equal_independent_containers_and_reused_scalars_remain_valid_json():
    scalar = "reused text"
    payload = {
        "first": [{"value": scalar}],
        "second": [{"value": scalar}],
        "scalars": [scalar, scalar, None, None, True, True, 1, 1],
    }
    result = module._bundle_snapshot(payload)
    assert result == payload
    assert result is not payload
    assert result["first"] is not result["second"]


def test_normal_generated_submission_remains_admitted():
    evidence = build_trace_evidence({"spans": [{
        "traceId": "a" * 32, "spanId": "b" * 16,
        "startTimeUnixNano": "100", "endTimeUnixNano": "200",
        "attributes": {"gen_ai.operation.name": "invoke_agent"},
    }]})
    bundle = module.build_trace_submission_bundle(
        evidence, analyze_trace_evidence(evidence), submitter="outside team",
        runtime="external runtime", source_repository_url="https://github.com/example/agent",
    )
    assert module._bundle_snapshot(bundle) == bundle
    verification = module.verify_trace_submission_bundle(bundle)
    assert verification.errors == () and verification.community_eligible is True
