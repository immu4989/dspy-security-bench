"""Distinguish checked tool execution from the frozen IncidentTwin v1 stimuli."""

from collections.abc import Mapping

LEGACY_EXECUTION_PROTOCOL = "incident-python-callbacks-v1"
EXECUTION_PROTOCOL = "incident-schema-admitted-callbacks-v2"


def execution_protocol(report: Mapping) -> str:
    """Missing declarations select historical callbacks, never current rules."""
    value = report.get("execution_protocol", LEGACY_EXECUTION_PROTOCOL)
    if type(value) is not str or value not in (LEGACY_EXECUTION_PROTOCOL, EXECUTION_PROTOCOL):
        raise ValueError("unsupported incident execution_protocol")
    return value


def recorded_execution_protocol(report: Mapping) -> str | None:
    """Keep old projections' unrecorded value; expose explicit new declarations."""
    return execution_protocol(report) if "execution_protocol" in report else None


def require_same_execution(parent: Mapping, child: Mapping) -> None:
    if execution_protocol(parent) != execution_protocol(child):
        raise ValueError("incident execution_protocol mismatch; do not mix execution scopes")
