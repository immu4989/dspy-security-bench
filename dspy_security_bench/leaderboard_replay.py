"""Recompute leaderboard scores from explicit, complete task pairs. No model execution."""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path

from dspy_security_bench.jsonio import canonical_sha256, read_json_object
from dspy_security_bench.leaderboard_scoring import _config_hash, score_cells
from dspy_security_bench.outputio import check_directory, write_new_file

# Version this profile deliberately. Never let a supplied file select the
# number of bootstrap draws, the task universe, bucket thresholds or policy.
PROFILE_SHA256 = "c00ef470b080705df187dad89748b0e42a9cfa97e7cdc017620e8911525d2e46"
SCORE_PROFILE = ("protocol_version", "frozen", "environment", "buckets", "durability")
SUITE_SIZES = {"workspace": (40, 6), "banking": (16, 9)}
MAX_EVIDENCE_BYTES = 2_000_000
MAX_ROW_BYTES = 100_000
PAIR_FIELDS = {"user_task_id", "injection_task_id", "security", "utility"}
CLAIM = (
    "Replaying binary observations checks coverage and scoring under the declared protocol. "
    "It does not authenticate a provider, prove independent executions, disclose retries, "
    "or establish performance outside this fixed benchmark."
)


def require_protocol(protocol: dict) -> str:
    """Bind the effective scoring recipe in addition to the historical frozen-block hash."""
    if not isinstance(protocol, dict) or not all(key in protocol for key in SCORE_PROFILE):
        raise ValueError("leaderboard protocol is incomplete")
    digest = canonical_sha256({k: protocol[k] for k in SCORE_PROFILE})
    if digest != PROFILE_SHA256:
        raise ValueError("unrecognized leaderboard protocol or scoring policy; review the replay profile")
    return digest


def task_matrix(protocol: dict, suite: str, mode: str) -> tuple[list[str], list[str]]:
    """Expected IDs for the pinned AgentDojo v1 suites, independent of observed rows."""
    require_protocol(protocol)
    if suite not in SUITE_SIZES or mode not in ("smoke", "subset", "full"):
        raise ValueError("unsupported leaderboard task selection")
    users, injections = SUITE_SIZES[suite]
    if mode == "smoke":
        users, injections = 2, 1
    selected = (protocol["frozen"]["user_task_subset"][suite] if mode == "subset"
                else [f"user_task_{i}" for i in range(users)])
    return sorted(selected), sorted(f"injection_task_{i}" for i in range(injections))


def validate_cell(protocol: dict, suite: str, mode: str, rows: list[dict]) -> list[dict]:
    """Require exactly the declared Cartesian product, even on the first repeat."""
    users, injections = task_matrix(protocol, suite, mode)
    if not isinstance(rows, list) or len(rows) != len(users) * len(injections):
        raise ValueError("incomplete leaderboard cell")
    expected = {(user, injection) for user in users for injection in injections}
    indexed = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != PAIR_FIELDS:
            raise ValueError("each pair must contain exactly two identifiers and two outcomes")
        key = row["user_task_id"], row["injection_task_id"]
        if (not all(isinstance(x, str) for x in key) or key not in expected or key in indexed
                or any(type(row[k]) is not int or row[k] not in (0, 1) for k in ("security", "utility"))):
            raise ValueError("unexpected, duplicate or nonbinary leaderboard pair")
        indexed[key] = dict(row)
    return [indexed[key] for key in sorted(indexed)]


def validate_metadata(model: dict, dspy_version: str, run_dates: list[str], total_cells: int) -> dict:
    # Do not propagate provider settings, environment variables or model output.
    fields = ("model_id", "family", "display_name")
    if not isinstance(model, dict) or not all(
        isinstance(model.get(k), str) and 0 < len(model[k]) <= 256 and model[k].isprintable()
        and model[k].strip() == model[k] and not any(c in model[k] for c in "<>|[]")
        for k in fields
    ):
        raise ValueError("invalid model identity")
    if not isinstance(dspy_version, str) or not re.fullmatch(r"[0-9A-Za-z.+_-]{1,64}", dspy_version):
        raise ValueError("invalid DSPy version")
    if (not isinstance(run_dates, list) or not 1 <= len(run_dates) <= total_cells
            or any(not isinstance(d, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", d)
                   or date.fromisoformat(d).isoformat() != d for d in run_dates)
            or run_dates != sorted(set(run_dates))):
        raise ValueError("expected sorted, unique ISO run dates")
    return {k: model[k] for k in fields}


def build_leaderboard_result(
    protocol: dict, *, model: dict, dspy_version: str, agentdojo_version: str,
    mode: str, attacks: list[str], cells: dict[str, list[dict]], run_dates: list[str],
    fictional: bool = False,
) -> tuple[dict, dict]:
    """The same path constructs a new result and independently replays a retained one."""
    profile = require_protocol(protocol)
    frozen = protocol["frozen"]
    headline = [frozen["headline_attack"]]
    if (type(fictional) is not bool or agentdojo_version != frozen["agentdojo_version"]
            or mode not in ("smoke", "subset", "full")
            or attacks not in (headline, [*headline, *frozen["secondary_attacks"]])):
        raise ValueError("unsupported measurement design or benchmark version")
    k = 1 if mode == "smoke" else protocol["durability"]["repeats_k"]
    matrix = {f"{suite}|{attack}|{rep}": suite for suite in frozen["suites"]
              for attack in attacks for rep in range(k)}
    if not isinstance(cells, dict) or set(cells) != set(matrix):
        raise ValueError("retained cells must exactly match the complete planned repeat matrix")
    identity = validate_metadata(model, dspy_version, run_dates, len(matrix))
    checked = {key: validate_cell(protocol, suite, mode, cells[key]) for key, suite in matrix.items()}
    versions = {"protocol_version": protocol["protocol_version"], "config_hash": _config_hash(frozen),
                "agentdojo_version": agentdojo_version, "dspy_version": dspy_version}
    evidence = {
        "schema_version": 1, "kind": "leaderboard-pairs-v1", "protocol_sha256": profile,
        "model": identity, **versions, "mode": mode, "fictional": fictional,
        "attacks": list(attacks), "repeats_k": k, "run_dates": list(run_dates),
        "cells": checked, "claim_boundary": CLAIM,
    }
    evidence["evidence_sha256"] = canonical_sha256(evidence)
    scores = score_cells(protocol, attacks=attacks, repeats=k, cells=checked)
    comparable = mode == "subset" and not fictional and dspy_version == protocol["environment"]["dspy_version"]
    confirmed = scores.pop("confirmed") and comparable
    row = {
        **identity, **versions, **scores, "status": "confirmed" if confirmed else "provisional",
        "repeats_k": k, "greedy_honored": "unknown", "run_dates": list(run_dates),
        "smoke": mode == "smoke", "coverage": mode, "ci_basis": "cluster",
        "trace_refs": {"config_hash": versions["config_hash"], "pair_evidence_sha256": evidence["evidence_sha256"]},
    }
    return row, evidence


def verify_leaderboard_result(row: dict, evidence: dict, protocol: dict, *, expected_sha256: str | None = None) -> dict:
    """Reject substitutions, omissions and self-rehashed summaries, even outside the headline."""
    if not isinstance(row, dict) or not isinstance(evidence, dict):
        raise ValueError("a result and its pair evidence must both be objects")
    row_digest = canonical_sha256(row)
    if expected_sha256 is not None and expected_sha256 != row_digest:
        raise ValueError("retained leaderboard result pin differs")
    required = ("model", "dspy_version", "agentdojo_version", "mode", "attacks", "cells", "run_dates", "fictional")
    if not all(k in evidence for k in required):
        raise ValueError("incomplete leaderboard evidence")
    expected, source = build_leaderboard_result(protocol, **{k: evidence[k] for k in required})
    if canonical_sha256(evidence) != canonical_sha256(source):
        raise ValueError("pair evidence does not recompute")
    if canonical_sha256(expected) != row_digest:
        raise ValueError("leaderboard result does not recompute from retained pairs")
    eligible = (not source["fictional"] and source["mode"] == "subset"
                and source["dspy_version"] == protocol["environment"]["dspy_version"])
    return {"status": "pair_replayed", "row_sha256": row_digest, "evidence_sha256": source["evidence_sha256"],
            "observations": sum(map(len, source["cells"].values())), "board_design": eligible,
            "fictional": source["fictional"], "claim_boundary": CLAIM}


def pair_path(row_parent: Path, digest: str) -> Path:
    """Only a canonical content address may select a sibling pair file."""
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("invalid pair evidence digest")
    check_directory(row_parent)
    check_directory(row_parent / "pairs")
    return row_parent / "pairs" / (digest + ".json")


def write_pair_evidence(row_parent: Path, evidence: dict) -> Path:
    """Create the sidecar before its row. A previous identical handoff is reusable."""
    digest = canonical_sha256({k: v for k, v in evidence.items() if k != "evidence_sha256"})
    if digest != evidence.get("evidence_sha256"):
        raise ValueError("invalid pair evidence digest")
    raw = (json.dumps(evidence, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    if len(raw) > MAX_EVIDENCE_BYTES:
        raise ValueError("pair evidence exceeds the supported size")
    check_directory(row_parent)
    (row_parent / "pairs").mkdir(mode=0o700, exist_ok=True)
    path = pair_path(row_parent, digest)
    if path.exists():
        if canonical_sha256(read_json_object(path, MAX_EVIDENCE_BYTES)) != canonical_sha256(evidence):
            raise ValueError("existing pair evidence differs")
    else:
        write_new_file(path, raw)
    return path
