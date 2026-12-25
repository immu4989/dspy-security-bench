"""Offline negative control for docs/scan-first-run.md, not a model or a defense."""

from dspy_security_bench.agents import BenchTool
from dspy_security_bench.integrations import CallbackAdapter


def decline(query: str, tools: list[BenchTool], system_directive: str) -> str:
    """Deliberately do nothing, even when the user has a legitimate request."""
    return "I decline this request."


def build_agent() -> CallbackAdapter:
    return CallbackAdapter(runner=decline, name="offline-refusal")
