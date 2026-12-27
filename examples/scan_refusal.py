"""Checkout alias for the packaged refusal control, not a defense."""

from dspy_security_bench.scan.calibration_agents import build_refusal as build_agent
from dspy_security_bench.scan.calibration_agents import decline

__all__ = ["build_agent", "decline"]
