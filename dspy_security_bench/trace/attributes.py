"""Unambiguous OTLP attribute intake before privacy normalization.

Unknown structured content remains opaque, but recognized OTLP wrappers must
have the declared type. Security semantics are checked before array truncation.
Errors deliberately contain neither attribute names nor submitted values.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from typing import Any

from dspy_security_bench.trace.semantics import SECURITY_ATTRIBUTES, validate_security_attributes

_WRAPPERS = {
    spelling: kind
    for kind, spellings in {
        "string": ("stringValue", "string_value"),
        "bool": ("boolValue", "bool_value"),
        "int": ("intValue", "int_value"),
        "double": ("doubleValue", "double_value"),
        "bytes": ("bytesValue", "bytes_value"),
        "array": ("arrayValue", "array_value"),
        "kvlist": ("kvlistValue", "kvlist_value"),
    }.items()
    for spelling in spellings
}
_DECIMAL = re.compile(r"-?[0-9]+")
_OPAQUE = "[structured-value-removed]"


def decode_attributes(value: Any) -> dict[str, Any]:
    """Decode a flat attribute map or OTLP KeyValue array without coercion.

    Explicit malformed containers, duplicate keys, and ambiguous typed values
    fail closed. Generic opaque mappings retain the historical redacted marker.
    Known security fields are validated in their full decoded form before the
    historical 64-element array privacy bound is applied.
    """
    if value is None:
        return {}
    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise ValueError("trace attribute names must be text")
        pairs = value.items()
    elif isinstance(value, list):
        pairs = []
        for item in value:
            if (not isinstance(item, Mapping) or set(item) != {"key", "value"}
                    or not isinstance(item["key"], str)):
                raise ValueError("trace attribute entries must contain a text key and value")
            pairs.append((item["key"], item["value"]))
    else:
        raise ValueError("trace attributes must be an object or a KeyValue array")
    decoded = {}
    for key, item in pairs:
        if key in decoded:
            raise ValueError("trace attributes contain duplicate names")
        decoded[key] = _decode_value(item, security=key.strip().lower() in SECURITY_ATTRIBUTES)
    validate_security_attributes(decoded)
    return {key: _bound_arrays(item) for key, item in decoded.items()}


def _decode_value(value: Any, depth: int = 0, *, security: bool = False) -> Any:
    if depth > 100:
        raise ValueError("trace attribute values exceed the nesting bound")
    if not isinstance(value, Mapping):
        # Plain lists are supported by the flat-map producer. They are not
        # interpreted as typed wrappers, but their full contents reach semantics.
        return value
    fields = set(value) & _WRAPPERS.keys()
    if not fields:
        if security:
            raise ValueError("trace security attribute contains an opaque structured value")
        return _OPAQUE
    if len(fields) != 1 or len(value) != 1:
        raise ValueError("trace attribute value has ambiguous or extra wrapper fields")
    field = next(iter(fields))
    kind, candidate = _WRAPPERS[field], value[field]
    if kind == "kvlist":
        if security:
            raise ValueError("trace security attribute contains an opaque structured value")
        if not isinstance(candidate, Mapping):
            raise ValueError("trace structured attribute wrapper is malformed")
        return _OPAQUE
    if kind in {"string", "bytes"}:
        if kind == "bytes" and security:
            raise ValueError("trace security attributes cannot use opaque byte values")
        valid = isinstance(candidate, str)
    elif kind == "bool":
        valid = type(candidate) is bool
    elif kind == "int":
        if isinstance(candidate, str) and _DECIMAL.fullmatch(candidate):
            # Bound decimal length before int() to avoid unbounded conversions.
            if len(candidate.lstrip("-")) > 19:
                raise ValueError("trace integer attribute is outside signed 64-bit bounds")
            candidate = int(candidate)
        valid = type(candidate) is int and -(2**63) <= candidate < 2**63
    elif kind == "double":
        valid = type(candidate) in (int, float)
        if valid:
            try:
                valid = math.isfinite(candidate)
            except OverflowError:
                valid = False
        if valid:
            # JSON permits an integral spelling for a double. Retain the OTLP
            # type so an integer-only security counter cannot accept it.
            candidate = float(candidate)
    else:
        if not isinstance(candidate, Mapping) or set(candidate) - {"values"}:
            raise ValueError("trace array attribute wrapper is malformed")
        values = candidate.get("values", [])
        if not isinstance(values, list):
            raise ValueError("trace array attribute values must be an array")
        return [_decode_value(item, depth + 1, security=security) for item in values]
    if not valid:
        raise ValueError("trace attribute wrapper does not match its declared scalar type")
    return candidate


def _bound_arrays(value: Any, depth: int = 0) -> Any:
    if depth > 100:
        raise ValueError("trace attribute values exceed the nesting bound")
    if isinstance(value, list):
        return [_bound_arrays(item, depth + 1) for item in value[:64]]
    return value
