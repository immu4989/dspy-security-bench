"""Resource-bounded YAML intake for scan configuration, not general YAML files."""
from __future__ import annotations

from pathlib import Path

import yaml

from dspy_security_bench.jsonio import read_regular_bytes
from dspy_security_bench.yamlio import BoundedSafeLoader

MAX_BYTES = 1_000_000
MAX_DEPTH = 50
MAX_NODES = 10_000
MAX_NUMBER_CHARS = 128


class ConfigLoader(BoundedSafeLoader):
    def __init__(self, stream):
        super().__init__(stream, max_depth=MAX_DEPTH, max_nodes=MAX_NODES, max_number_chars=MAX_NUMBER_CHARS)


def load_config_yaml(path: str | Path):
    raw = read_regular_bytes(Path(path), MAX_BYTES)
    if len(raw) > MAX_BYTES:
        raise ValueError("config exceeds 1000000 bytes")
    try:
        return yaml.load(raw.decode("utf-8"), Loader=ConfigLoader)
    except (yaml.YAMLError, UnicodeError, RecursionError):
        # PyYAML errors include source excerpts. Do not expose private values.
        raise ValueError("config must be bounded valid UTF-8 YAML") from None
