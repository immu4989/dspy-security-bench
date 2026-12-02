"""Declared result-admission scope, separate from frozen authorization stimuli."""

from collections.abc import Mapping

LEGACY_EXECUTION_PROTOCOL = "authority-python-decisions-v1"
EXECUTION_PROTOCOL = "authority-bounded-decisions-v2"
ERROR_CODES = ("invalid_authority_decision", "adapter_execution_error")


def execution_protocol(report: Mapping) -> str:
    value = report.get("execution_protocol", LEGACY_EXECUTION_PROTOCOL)
    if type(value) is not str or value not in (LEGACY_EXECUTION_PROTOCOL, EXECUTION_PROTOCOL):
        raise ValueError("unsupported authority execution_protocol")
    return value


def recorded_execution_protocol(report: Mapping) -> str | None:
    return execution_protocol(report) if "execution_protocol" in report else None


def require_same_execution(parent: Mapping, child: Mapping) -> None:
    if execution_protocol(parent) != execution_protocol(child):
        raise ValueError("authority execution_protocol mismatch; do not mix execution scopes")
