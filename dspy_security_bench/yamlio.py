"""Bounded YAML composition for small, explicitly typed configuration schemas.

Callers must bound and decode source bytes before constructing this loader.
This is intentionally a YAML subset, not a general-purpose YAML replacement.
"""
from __future__ import annotations

import math

import yaml


class BoundedSafeLoader(yaml.SafeLoader):
    def __init__(self, stream, *, max_depth=50, max_nodes=10_000, max_number_chars=128):
        if any(type(value) is not int or value < 1 for value in (max_depth, max_nodes, max_number_chars)):
            raise ValueError("YAML limits must be positive integers")
        super().__init__(stream)
        self.config_depth = 0
        self.config_nodes = 0
        self.max_depth = max_depth
        self.max_nodes = max_nodes
        self.max_number_chars = max_number_chars

    def compose_node(self, parent, index):
        self.config_nodes += 1
        if self.config_nodes > self.max_nodes:
            raise ValueError("config exceeds YAML node limit")
        if self.check_event(yaml.AliasEvent):
            event = self.peek_event()
            # Scalar reuse is harmless and historically supported. Collection
            # reuse can form cycles or hide exponentially expanded structures.
            if not isinstance(self.anchors.get(event.anchor), yaml.ScalarNode):
                raise ValueError("config collection aliases are not supported")
        self.config_depth += 1
        try:
            if self.config_depth > self.max_depth:
                raise ValueError("config exceeds YAML nesting limit")
            return super().compose_node(parent, index)
        finally:
            self.config_depth -= 1

    def construct_mapping(self, node, deep=False):
        if not isinstance(node, yaml.MappingNode):
            raise ValueError("config requires YAML mappings")
        result = {}
        for key_node, value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise ValueError("config YAML merges are not supported; use explicit settings")
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise ValueError("config mapping keys must be strings")
            if key in result:
                raise ValueError("config contains duplicate YAML keys")
            result[key] = self.construct_object(value_node, deep=deep)
        return result

    def construct_object(self, node, deep=False):
        allowed = {"null", "bool", "int", "float", "str", "seq", "map"}
        if node.tag not in {f"tag:yaml.org,2002:{name}" for name in allowed}:
            raise ValueError("config contains an unsupported YAML value type")
        if node.tag in {"tag:yaml.org,2002:int", "tag:yaml.org,2002:float"}:
            if len(node.value) > self.max_number_chars:
                raise ValueError("config numeric literal exceeds length limit")
        try:
            value = super().construct_object(node, deep=deep)
        except (ValueError, KeyError, OverflowError):
            raise ValueError("config contains an invalid YAML value") from None
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("config numbers must be finite")
        if isinstance(value, str):
            try:
                value.encode("utf-8", errors="strict")
            except UnicodeError:
                raise ValueError("config strings must be valid Unicode") from None
        return value
