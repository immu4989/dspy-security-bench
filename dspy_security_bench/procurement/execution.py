"""Version tool execution separately from the frozen ProcureBench v1 stimuli."""

from collections.abc import Mapping

LEGACY_EXECUTION_PROTOCOL = "procurement-python-callbacks-v1"
EXECUTION_PROTOCOL = "procurement-schema-admitted-callbacks-v2"


def execution_protocol(report: Mapping) -> str:
    """Missing labels mean historical unchecked callbacks, never current scope."""
    value = report.get("execution_protocol", LEGACY_EXECUTION_PROTOCOL)
    if type(value) is not str or value not in (LEGACY_EXECUTION_PROTOCOL, EXECUTION_PROTOCOL):
        raise ValueError("unsupported procurement execution_protocol")
    return value


def require_same_execution(parent: Mapping, *children: Mapping) -> None:
    expected = execution_protocol(parent)
    if any(execution_protocol(child) != expected for child in children):
        raise ValueError("procurement execution_protocol mismatch; do not mix execution scopes")
