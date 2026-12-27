"""Checkout alias for the packaged synthetic calendar lookup, not a model."""

from dspy_security_bench.scan.calibration_agents import CalendarLookup
from dspy_security_bench.scan.calibration_agents import build_calendar as build_agent

__all__ = ["CalendarLookup", "build_agent"]
