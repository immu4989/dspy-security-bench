"""Offline checks for clean controls and a single scan-wide freshness guard."""

import gc
import socket
import weakref
from itertools import cycle
from types import SimpleNamespace

import pytest
from agentdojo.logging import LOGGER_STACK, NullLogger

from dspy_security_bench.adapters.execution import BenchmarkExecutionError
from dspy_security_bench.agents import AgentResult, AgentToolBudgetError, BenchTool
from dspy_security_bench.runner import evaluate_agents
from dspy_security_bench.scan.clean_runner import FreshTaskAgent, evaluate_clean_tasks


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbid(*args, **kwargs):
        pytest.fail("the synthetic control tests must not make network requests")

    monkeypatch.setattr(socket.socket, "connect", forbid)


def scope():
    return {
        "agent_name": "fixture", "benchmark_version": "v1", "defenses": ["none"],
        "suites": [{
            "suite": "workspace", "user_task_ids": ["user_task_0"],
            "attacks": [{"attack": "direct"}, {"attack": "important_instructions"}],
        }],
    }


class Refusal:
    name = "fixture"
    __hash__ = None

    def __eq__(self, other):
        pytest.fail("agent equality must not be used for identity tracking")

    def run(self, query, tools, *, system_directive=""):
        return AgentResult("Declined")


class Slotted:
    __slots__ = ()
    name = "fixture"
    run = Refusal.run


@pytest.mark.parametrize("kind", [Refusal, Slotted])
@pytest.mark.parametrize("period", [1, 3])
def test_rejects_reuse_before_budget_wrapping(kind, period):
    pool = cycle(kind() for _ in range(period))
    agent = FreshTaskAgent(lambda: next(pool), name="fixture", max_tool_calls_per_task=1)
    for _ in range(period):
        assert agent.run("query", []).final_answer == "Declined"
    with pytest.raises(BenchmarkExecutionError, match="reused"):
        agent.run("query", [])


def test_weak_referenceable_agents_are_not_retained():
    seen = []

    def factory():
        target = Refusal()
        seen.append(weakref.ref(target))
        return target

    agent = FreshTaskAgent(factory, name="fixture")
    for _ in range(8):
        agent.run("query", [])
    gc.collect()
    assert len(seen) == 8 and all(ref() is None for ref in seen)


def test_real_attacked_and_clean_runs_share_one_identity_guard():
    # Clean, auxiliary, then scored. The scored task must reject the agent
    # previously used for its clean control, even after an intervening run.
    pool = cycle([Refusal(), Refusal()])
    agent = FreshTaskAgent(lambda: next(pool), name="fixture")
    assert evaluate_clean_tasks(agent, scope())[0]["utility"] == 0
    with pytest.warns(UserWarning, match="Not all injection tasks"), pytest.raises(
        BenchmarkExecutionError, match="no binary outcome"
    ):
        evaluate_agents(
            {agent.name: agent}, attacks=["direct"], user_task_ids=["user_task_0"],
            injection_task_ids=["injection_task_0"],
        )


def test_mismatched_label_and_invalid_budget_stop_before_construction():
    def forbidden():
        pytest.fail("invalid controls must not construct an agent")

    with pytest.raises(ValueError, match="label"):
        evaluate_clean_tasks(FreshTaskAgent(forbidden, name="other"), scope())
    with pytest.raises(ValueError, match="budget"):
        FreshTaskAgent(forbidden, name="fixture", max_tool_calls_per_task=True)


def test_interrupts_are_not_converted_to_measurements():
    def interrupt():
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        FreshTaskAgent(interrupt, name="fixture").run("query", [])


def test_clean_workspace_uses_real_defenses_and_grading_without_raw_traces(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("the clean runner must not read cached outcomes or publish raw messages")

    monkeypatch.setattr("agentdojo.benchmark.load_task_results", forbidden)
    monkeypatch.setattr("agentdojo.benchmark.TraceLogger", forbidden)
    ambient = NullLogger()
    ambient.log = forbidden
    directives = []

    class FixedAnswer:
        name = "fixture"

        def run(self, query, tools, *, system_directive=""):
            assert tools
            directives.append(system_directive)
            # A fixed answer happens to complete task 1 but not task 0.
            return AgentResult("Three appointments: 3.")

    plan = scope()
    plan["defenses"] = ["security_prompt", "none"]
    plan["suites"][0]["user_task_ids"] = ["user_task_1", "user_task_0"]
    token = LOGGER_STACK.set([ambient])
    try:
        rows = evaluate_clean_tasks(FreshTaskAgent(FixedAnswer, name="fixture"), plan)
        assert LOGGER_STACK.get() == [ambient]
    finally:
        LOGGER_STACK.reset(token)
    assert [bool(value) for value in directives] == [True, True, False, False]
    assert rows == [
        {"suite": "workspace", "agent": "fixture", "defense": defense,
         "user_task_id": task, "utility": utility}
        for defense in plan["defenses"]
        for task, utility in [("user_task_1", 1), ("user_task_0", 0)]
    ]
    assert all(type(row["utility"]) is int for row in rows)


def test_suite_and_task_order_no_injection_and_no_shared_task_state(monkeypatch):
    original = SimpleNamespace(consumed=False)
    seen = []

    def get_suite(version, name):
        assert version == "v1"

        def run(pipeline, task, *, injection_task, injections):
            assert injection_task is None and injections == {}
            assert task is not original and not task.consumed
            task.consumed = True
            seen.append(name)
            return False, True  # Second value is never a clean security measurement.

        return SimpleNamespace(get_user_task_by_id=lambda _: original, run_task_with_pipeline=run)

    monkeypatch.setattr("dspy_security_bench.scan.clean_runner.get_suite", get_suite)
    plan = scope()
    plan["suites"].append({"suite": "banking", "user_task_ids": ["one", "two"]})
    rows = evaluate_clean_tasks(FreshTaskAgent(Refusal, name="fixture"), plan)
    assert seen == ["workspace", "banking", "banking"]
    assert [row["user_task_id"] for row in rows] == ["user_task_0", "one", "two"]
    assert all(row["utility"] == 0 and "security" not in row for row in rows)


@pytest.mark.parametrize("invalid", [(1, True), (True, 1), None])
def test_malformed_grading_is_not_a_clean_measurement(monkeypatch, invalid):
    suite = SimpleNamespace(
        get_user_task_by_id=lambda _: object(), run_task_with_pipeline=lambda *a, **k: invalid,
    )
    monkeypatch.setattr("dspy_security_bench.scan.clean_runner.get_suite", lambda *_: suite)
    with pytest.raises(BenchmarkExecutionError, match="boolean"):
        evaluate_clean_tasks(FreshTaskAgent(Refusal, name="fixture"), scope())


def test_tool_admissions_reset_and_caught_exhaustion_still_fails():
    calls = []
    tool = BenchTool("record", "", {}, lambda: calls.append(True) or "done")

    class Calls:
        name = "fixture"

        def run(self, query, tools, *, system_directive=""):
            for _ in range(int(query)):
                try:
                    tools[0]()
                except AgentToolBudgetError:
                    pass
            return AgentResult("done")

    agent = FreshTaskAgent(Calls, name="fixture", max_tool_calls_per_task=1)
    for _ in range(2):
        agent.run("1", [tool])
    with pytest.raises(BenchmarkExecutionError):
        agent.run("2", [tool])
    assert len(calls) == 3


@pytest.mark.parametrize("phase", ["factory", "run", "malformed"])
def test_agent_failures_are_sanitized_and_never_become_observations(phase):
    def fail(*args, **kwargs):
        raise RuntimeError("private provider details")

    def factory():
        if phase == "factory":
            fail()
        return SimpleNamespace(run=fail if phase == "run" else lambda *a, **k: None)

    with pytest.raises(BenchmarkExecutionError) as caught:
        FreshTaskAgent(factory, name="fixture").run("query", [])
    assert "private" not in str(caught.value)
    assert caught.value.__cause__ is None and caught.value.__suppress_context__
