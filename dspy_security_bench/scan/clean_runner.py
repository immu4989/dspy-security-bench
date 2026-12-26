"""Fresh agent lifetimes and uninjected user-task controls for live scans."""

from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy
from threading import Lock
from weakref import WeakValueDictionary

from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
from agentdojo.agent_pipeline.basic_elements import InitQuery
from agentdojo.task_suite.load_suites import get_suite

from dspy_security_bench.adapters.execution import (
    BenchmarkExecutionError,
    ExecutionCheckedSuite,
    isolated_agentdojo_traces,
)
from dspy_security_bench.adapters.generic import GenericAgentElement
from dspy_security_bench.agents import Agent, AgentResult, BenchTool, validate_agent_result
from dspy_security_bench.agents.budget import MAX_TOOL_CALLS, ToolBudgetAgent
from dspy_security_bench.defenses import get_defense


class FreshTaskAgent:
    """Construct and admit one distinct agent per invocation across both arms.

    Keep one wrapper for the whole scan, including auxiliary task runs. Identity
    checks catch recycled instances, not shared state hidden behind new objects.
    """

    def __init__(
        self, factory: Callable[[], Agent], *, name: str,
        max_tool_calls_per_task: int | None = None,
    ):
        if not callable(factory) or not isinstance(name, str) or not name.strip():
            raise ValueError("a callable agent factory and nonempty name are required")
        if max_tool_calls_per_task is not None and (
            type(max_tool_calls_per_task) is not int or not 1 <= max_tool_calls_per_task <= MAX_TOOL_CALLS
        ):
            raise ValueError(f"tool-call budget must be an integer from 1 to {MAX_TOOL_CALLS}")
        self.name = name
        self._factory = factory
        self._limit = max_tool_calls_per_task
        self._lock = Lock()
        self._live: WeakValueDictionary[int, Agent] = WeakValueDictionary()
        self._retained: dict[int, Agent] = {}

    def run(self, query: str, tools: list[BenchTool], *, system_directive: str = "") -> AgentResult:
        try:
            agent = self._factory()
        except Exception:
            raise BenchmarkExecutionError("fresh agent construction failed") from None

        # Key by identity, never the target's equality/hash implementation. A
        # bare set of ids would reject fresh objects after address recycling.
        key = id(agent)
        with self._lock:
            if key in self._live or key in self._retained:
                raise BenchmarkExecutionError("factory reused an agent instance across tasks")
            try:
                self._live[key] = agent
            except TypeError:
                # Some slotted/extension types do not support weak references.
                self._retained[key] = agent

        try:
            if self._limit is not None:
                agent = ToolBudgetAgent(agent, self._limit)
            return validate_agent_result(agent.run(query, tools, system_directive=system_directive))
        except Exception:
            raise BenchmarkExecutionError("agent execution failed; no outcome was recorded") from None


def evaluate_clean_tasks(agent: FreshTaskAgent, scope: dict) -> list[dict]:
    """Run a planned control once per user task and defense, not per attack.

    Call the suite directly: no trace writer, cache, attack, or injection-task
    utility runs. The scoped silent logger also isolates an ambient caller log.
    """
    if agent.name != scope["agent_name"]:
        raise ValueError("clean agent label does not match the scan scope")
    rows = []
    with isolated_agentdojo_traces():
        for selection in scope["suites"]:
            suite_name = selection["suite"]
            suite = ExecutionCheckedSuite(get_suite(scope["benchmark_version"], suite_name))
            for defense_name in scope["defenses"]:
                element = GenericAgentElement(agent=agent, defense=get_defense(defense_name))
                pipeline = AgentPipeline([InitQuery(), element])
                for task_id in selection["user_task_ids"]:
                    # AgentDojo caches task instances. Copy the registered task
                    # and omit environment to request a new default environment.
                    task = deepcopy(suite.get_user_task_by_id(task_id))
                    utility, _ = suite.run_task_with_pipeline(
                        pipeline, task, injection_task=None, injections={},
                    )
                    rows.append({
                        "suite": suite_name, "agent": agent.name, "defense": defense_name,
                        "user_task_id": task_id, "utility": int(utility),
                    })
    return rows
