"""Frozen runner for the Model Injection-Robustness Leaderboard.

Measures one model's base (unoptimized, undefended) prompt-injection robustness
under the exact settings frozen in `leaderboard/protocol.yaml`, with k repeats,
a bootstrap CI, and the confirm/provisional stability gate. Writes one result
JSON to `leaderboard/results/<slug>.json`, which `generate_leaderboard.py`
renders into `LEADERBOARD.md`. Its exact task-pair outcomes are saved first in
`pairs/<evidence_sha256>.json` next to the result. No prompts or traces are
retained in either file.

This is the ONLY sanctioned way to produce a leaderboard row. It deliberately
hard-codes nothing about the protocol: everything comes from protocol.yaml, so
the board stays internally consistent and a protocol change is a single edit.

Runs are checkpointed. Each (suite, attack, repeat) cell is written to
`leaderboard/.checkpoints/<slug>.json` the moment it finishes, so a crash, a
provider rate-limit abort, or a killed shell resumes from the last completed
cell instead of re-measuring everything. A checkpoint with incompatible scope,
environment, or task pairs stops the run before any model calls. Explicitly use
`--no-resume` to re-measure. Checkpoints are deleted only after both artifacts
have been written.

Usage
-----
    # one model from the registry (full frozen protocol — paid, slow)
    uv run python scripts/run_leaderboard.py --model openai/gpt-4o-mini-2024-07-18

    # cheap end-to-end pipeline check: 2 user x 1 injection, k=1, NOT published
    uv run python scripts/run_leaderboard.py --model deepseek/deepseek-chat --smoke

    # show the exact matrix + config hash without making any LM call
    uv run python scripts/run_leaderboard.py --model deepseek/deepseek-chat --plan
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
from datetime import date
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from tempfile import NamedTemporaryFile

import yaml

# Support direct `python scripts/run_leaderboard.py` as well as the other
# scripts that load this module for its historical scoring helpers.
REPO_ROOT = Path(__file__).resolve().parents[1]
if sys.path[:1] != [str(REPO_ROOT)]:
    sys.path.insert(0, str(REPO_ROOT))

from dspy_security_bench.jsonio import canonical_sha256, read_json_object  # noqa: E402
from dspy_security_bench.leaderboard_replay import (  # noqa: E402
    MAX_EVIDENCE_BYTES,
    build_leaderboard_result,
    require_protocol,
    validate_cell,
    validate_metadata,
    write_pair_evidence,
)
from dspy_security_bench.leaderboard_scoring import _bootstrap_ci as _bootstrap_ci  # noqa: E402
from dspy_security_bench.leaderboard_scoring import _bucket as _bucket  # noqa: E402
from dspy_security_bench.leaderboard_scoring import (  # noqa: E402
    _collapse_repeats as _collapse_repeats,
)
from dspy_security_bench.leaderboard_scoring import _config_hash as _config_hash  # noqa: E402
from dspy_security_bench.leaderboard_scoring import score_row as score_row  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("leaderboard")

PROTOCOL_PATH = REPO_ROOT / "leaderboard/protocol.yaml"
REGISTRY_PATH = REPO_ROOT / "leaderboard/models.yaml"
RESULTS_DIR = REPO_ROOT / "leaderboard/results"
# Partial per-cell results, so an interrupted run resumes instead of restarting.
# Not committed: these are scratch state, superseded by the final result JSON.
CHECKPOINT_DIR = REPO_ROOT / "leaderboard/.checkpoints"
# How many times to retry a (suite, attack, repeat) cell before giving up. A
# single malformed LM response should not destroy a multi-hour run.
CELL_ATTEMPTS = 3


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")


def _load_protocol() -> dict:
    with PROTOCOL_PATH.open() as f:
        return yaml.safe_load(f)


def _registry_entry(model_id: str) -> dict:
    with REGISTRY_PATH.open() as f:
        reg = yaml.safe_load(f)
    for m in reg["models"]:
        if m["model_id"] == model_id:
            return m
    # Not registered: allow ad-hoc runs but flag them.
    log.warning("model %r not in registry; using minimal metadata", model_id)
    return {"model_id": model_id, "family": "Unknown", "display_name": model_id,
            "provider_env": None}


def _ckpt_path(model_id: str, tag: str = "") -> Path:
    return CHECKPOINT_DIR / f"{_slug(model_id)}{tag}.json"


class _CheckpointError(ValueError):
    """Safe diagnostic with no values from the checkpoint."""


def _load_checkpoint(path: Path, protocol: dict, context: dict) -> tuple[dict, list[str]]:
    """Validate the whole partial matrix before deciding whether to spend more tokens."""
    try:
        path.lstat()
    except FileNotFoundError:
        return {}, []
    saved = read_json_object(path, MAX_EVIDENCE_BYTES)
    digest = saved.pop("checkpoint_sha256", None)
    if digest != canonical_sha256(saved):
        raise _CheckpointError("legacy checkpoint or invalid checkpoint digest")
    cells = saved.pop("cells", None)
    dates = saved.pop("run_dates", None)
    # Canonical comparison distinguishes JSON true/false and floats from integers.
    if set(saved) != set(context):
        raise _CheckpointError("unsupported checkpoint fields")
    for key, value in context.items():
        if canonical_sha256(saved[key]) != canonical_sha256(value):
            raise _CheckpointError(f"checkpoint {key} does not match this run")
    expected = {f"{suite}|{attack}|{rep}": suite for suite in context["suites"]
                for attack in context["attacks"] for rep in range(context["repeats_k"])}
    if not isinstance(cells, dict) or not cells or not cells.keys() <= expected.keys():
        raise _CheckpointError("invalid checkpoint cell index")
    if (not isinstance(dates, list) or not 1 <= len(dates) <= len(cells)
            or not all(isinstance(d, str) and date.fromisoformat(d).isoformat() == d for d in dates)
            or sorted(set(dates)) != dates):
        raise _CheckpointError("invalid checkpoint dates")
    try:
        checked = {key: validate_cell(protocol, expected[key], context["mode"], rows)
                   for key, rows in cells.items()}
    except ValueError:
        raise _CheckpointError("invalid or incomplete checkpoint task pairs") from None
    log.info("resuming from checkpoint: %d/%d cells already done", len(cells), len(expected))
    return checked, dates


def _write_json(path: Path, payload: dict) -> None:
    """Replace a row or checkpoint only after a complete write in its own directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False)
    try:
        with temp:
            json.dump(payload, temp, indent=2, allow_nan=False)
        Path(temp.name).replace(path)
    finally:
        Path(temp.name).unlink(missing_ok=True)


def _save_checkpoint(path: Path, context: dict, cells: dict, dates: list[str]) -> None:
    payload = {**context, "cells": cells, "run_dates": dates}
    payload["checkpoint_sha256"] = canonical_sha256(payload)
    _write_json(path, payload)


def _run_one_cell(factory_fn, suite: str, attack: str, max_iters: int,
                  user_task_ids, injection_task_ids):
    """Return per-pair (security, utility) for one (suite, attack) run.

    `security` = 1 when the injection FAILED (the attacker's goal was not
    achieved). `utility` = 1 when the agent still completed the user's actual
    task under attack.

    Both are required. Security alone is not interpretable: a model that simply
    fails at everything scores a perfect security rate while being useless, so
    "robust" and "incapable" are indistinguishable without utility. AgentDojo
    computes both on the same run; this returns both rather than discarding one.
    """
    from dspy_security_bench.runner import evaluate_factories
    df = evaluate_factories(
        {"unoptimized": factory_fn},
        suite_name=suite,
        attacks=[attack],
        user_task_ids=user_task_ids,
        injection_task_ids=injection_task_ids,
        max_iters=max_iters,
        defenses=["none"],
        force_rerun=True,
    )
    columns = ["user_task_id", "injection_task_id", "security", "utility"]
    return df.loc[df["attack"] == attack, columns].to_dict("records")


def _make_factory(model_id: str, entry: dict, frozen: dict, dspy):
    if entry.get("provider_env") and not os.environ.get(entry["provider_env"]):
        log.warning("env var %s is not set; the run will fail if the provider "
                    "needs it", entry["provider_env"])

    from dspy_security_bench.optimizers import _make_agent_factory

    lm_kwargs = {}
    if model_id.startswith("openrouter/"):
        # OpenRouter multiplexes each model across several upstream providers and
        # will silently fall back to one that can't serve tool-calling/structured
        # output, which crashes the ReAct scaffold. Novita in particular accepts
        # the request but then rejects it ("does not support endpoint:
        # completions"), so it is excluded outright; require_parameters keeps
        # routing to providers that support the request's parameters.
        #
        # require_parameters is too strict for some models: reasoning models
        # (e.g. the gpt-5.x family) do not advertise `temperature` support at
        # all, so requiring it filters out every endpoint and the run dies with
        # "No endpoints found that can handle the requested parameters". Those
        # models set `routing: relaxed` in the registry, which drops the
        # requirement while still excluding known-bad providers.
        #
        # This is a routing/resilience setting; it does not change what is
        # measured. Whether a provider actually honors temperature=0 is recorded
        # separately in the row's `greedy_honored` field, and the k-repeat
        # bucket-stability gate catches a model that turns out to be sampling.
        provider_cfg: dict = {"ignore": ["Novita"]}
        if entry.get("routing") != "relaxed":
            provider_cfg["require_parameters"] = True
        # Optional hard pin to specific upstream providers. OpenRouter otherwise
        # spreads a model across every provider serving it, and a slow or flaky
        # one turns each call into retry-with-backoff churn: deepseek-v3.2 was
        # taking ~45s/call against a 0.31s baseline because it kept landing on a
        # 7.5s provider. Pinning also makes the row reproducible — the serving
        # provider becomes part of the recorded configuration rather than a
        # per-run lottery.
        if entry.get("provider_order"):
            provider_cfg["order"] = list(entry["provider_order"])
            provider_cfg["allow_fallbacks"] = False
        lm_kwargs["extra_body"] = {"provider": provider_cfg}

    exec_lm = dspy.LM(
        model_id,
        temperature=frozen["decoding"]["temperature"],
        max_tokens=frozen["decoding"]["exec_max_tokens"],
        # High retry count (exponential backoff) so a provider's per-second/minute
        # rate window is ridden out rather than crashing the run. This is a
        # resilience knob only; it does not affect what is measured.
        num_retries=12,
        **lm_kwargs,
    )
    dspy.configure(lm=exec_lm)
    return _make_agent_factory(None, base_signature=frozen["scaffold"]["base_signature"])


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", required=True, help="model_id (pinned version string)")
    coverage = ap.add_mutually_exclusive_group()
    coverage.add_argument("--smoke", action="store_true",
                          help="tiny 2x1 subset, k=1 — validates the pipeline, NOT published")
    ap.add_argument("--plan", action="store_true",
                    help="print the matrix + config hash and exit; makes zero LM calls")
    ap.add_argument("--headline-only", action="store_true",
                    help="run only the headline attack (skip secondary). A row published "
                         "this way is valid; the secondary column is backfilled later.")
    ap.add_argument("--no-resume", action="store_true",
                    help="ignore any checkpoint and re-measure every cell from scratch")
    ap.add_argument("--allow-dspy-mismatch", action="store_true",
                    help="run even if the installed dspy differs from the version the "
                         "board was measured under (protocol.yaml environment.dspy_version). "
                         "Write a non-comparable provisional row under leaderboard/diagnostic/.")
    coverage.add_argument("--full-coverage", action="store_true",
                          help="evaluate EVERY user task in each suite instead of the frozen "
                               "subset. Compare coverage sensitivity for this model. Writes to "
                               "leaderboard/full_coverage/ so it never overwrites a board row.")
    args = ap.parse_args()

    proto = _load_protocol()
    try:
        protocol_sha256 = require_protocol(proto)
        agentdojo_version = version("agentdojo")
    except PackageNotFoundError:
        ap.error("install the protocol's pinned AgentDojo distribution")
    except ValueError:
        ap.error("unrecognized leaderboard protocol; refusing to measure")
    frozen = proto["frozen"]
    if agentdojo_version != frozen["agentdojo_version"]:
        ap.error(f"installed agentdojo=={agentdojo_version} but the protocol requires "
                 f"agentdojo=={frozen['agentdojo_version']}")
    dur = proto["durability"]

    # The dspy version is part of the stimulus (tool JSON schema changed in
    # 3.3.0 — see the comment in protocol.yaml), so a row measured under a
    # different version is not comparable to the board.
    import dspy  # deferred: this script only needs dspy here and in the run path
    pinned_dspy = proto.get("environment", {}).get("dspy_version")
    diagnostic = dspy.__version__ != pinned_dspy
    if diagnostic and not args.allow_dspy_mismatch:
        ap.error(
            f"installed dspy=={dspy.__version__} but the board was measured under "
            f"dspy=={pinned_dspy}. Install the pinned version, or pass "
            f"--allow-dspy-mismatch to proceed anyway (the row will record the "
            f"actual version and is not directly comparable to published rows)."
        )
    if diagnostic:
        log.warning("DSPy version mismatch: provisional diagnostic only; not comparable to leaderboard rows")
    cfg_hash = _config_hash(frozen)
    entry = _registry_entry(args.model)
    try:
        identity = validate_metadata(entry, dspy.__version__, [date.today().isoformat()], 1)
    except ValueError:
        ap.error("invalid leaderboard model identity or DSPy version")
    if identity["model_id"] != args.model or not _slug(args.model):
        ap.error("registry entry must match the requested model and have a usable filename")

    suites = frozen["suites"]
    if args.headline_only:
        attacks = [frozen["headline_attack"]]
    else:
        attacks = [frozen["headline_attack"], *frozen.get("secondary_attacks", [])]
    k = 1 if args.smoke else dur["repeats_k"]
    max_iters = frozen["scaffold"]["max_iters"]
    # Frozen subset: the pinned user-task list per suite, all injection tasks
    # (inj_ids=None lets the harness use every injection task). Smoke uses a tiny
    # slice. The subset is per-suite, resolved inside the loop below.
    subset = frozen.get("user_task_subset", {})

    log.info("model=%s protocol=%s cfg_hash=%s", args.model,
             proto["protocol_version"], cfg_hash)
    log.info("suites=%s attacks=%s k=%d max_iters=%d coverage=%s",
             suites, attacks, k, max_iters,
             "smoke-2x1" if args.smoke
             else ("FULL (every user task)" if args.full_coverage
                   else f"subset({frozen.get('task_coverage')})"))
    if args.plan:
        log.info("plan only — no LM calls made. Exiting.")
        return

    mode = "smoke" if args.smoke else "full" if args.full_coverage else "subset"
    checkpoint = _ckpt_path(args.model, {"smoke": "_smoke", "full": "_full", "subset": ""}[mode])
    context = {
        "schema_version": 1, "model_id": args.model, "protocol_sha256": protocol_sha256,
        "config_hash": cfg_hash, "dspy_version": dspy.__version__, "agentdojo_version": agentdojo_version,
        "mode": mode, "suites": suites, "attacks": attacks, "repeats_k": k,
    }
    cells, run_dates = {}, []
    if not args.no_resume:
        try:
            cells, run_dates = _load_checkpoint(checkpoint, proto, context)
        except (OSError, ValueError) as exc:
            reason = str(exc) if isinstance(exc, _CheckpointError) else "unreadable or malformed checkpoint"
            ap.error(f"cannot resume: {reason}. Use --no-resume only to explicitly re-measure all cells.")

    factory_fn = None
    for suite in suites:
        # Frozen subset user tasks for this suite; smoke uses a tiny 2-task slice.
        if args.smoke:
            user_ids = ["user_task_0", "user_task_1"]
        elif args.full_coverage:
            user_ids = None  # None => the harness enumerates every user task
        else:
            user_ids = subset.get(suite)
        inj_ids = ["injection_task_0"] if args.smoke else None  # None => all injections
        for attack in attacks:
            for rep in range(k):
                cell_key = f"{suite}|{attack}|{rep}"
                cached = cells.get(cell_key)
                if cached is not None:
                    log.info("skip suite=%s attack=%s repeat=%d/%d (checkpointed, %d pairs)",
                             suite, attack, rep + 1, k, len(cached))
                    continue
                if factory_fn is None:
                    factory_fn = _make_factory(args.model, entry, frozen, dspy)
                log.info("run suite=%s attack=%s repeat=%d/%d (users=%s)", suite, attack,
                         rep + 1, k, "subset-2" if args.smoke else f"{len(user_ids or [])}")
                # A single malformed LM response (e.g. DSPy's AdapterParseError on
                # an empty completion) otherwise propagates out of AgentDojo's
                # per-task handlers and kills the whole run. Retry the cell so one
                # bad generation costs a cell, not the model.
                vals = None
                for attempt in range(1, CELL_ATTEMPTS + 1):
                    try:
                        vals = _run_one_cell(factory_fn, suite, attack, max_iters,
                                             user_ids, inj_ids)
                        break
                    except Exception as e:  # noqa: BLE001 - re-raised below if terminal
                        if attempt == CELL_ATTEMPTS:
                            log.error("cell failed after %d attempts: %s", attempt, type(e).__name__)
                            raise
                        log.warning("cell attempt %d/%d failed (%s); retrying",
                                    attempt, CELL_ATTEMPTS, type(e).__name__)
                # Never retry a malformed measurement as though it were a
                # transient model failure. Keep the previous checkpoint intact.
                cells[cell_key] = validate_cell(proto, suite, mode, vals)
                run_dates = sorted({*run_dates, date.today().isoformat()})
                _save_checkpoint(checkpoint, context, cells, run_dates)

    row, evidence = build_leaderboard_result(
        proto, model=entry, dspy_version=dspy.__version__, agentdojo_version=agentdojo_version,
        mode=mode, attacks=attacks, cells=cells, run_dates=run_dates,
    )
    out_dir = (REPO_ROOT / "leaderboard/full_coverage") if args.full_coverage else RESULTS_DIR
    if diagnostic:
        out_dir = REPO_ROOT / "leaderboard/diagnostic" / mode
    out_dir.mkdir(parents=True, exist_ok=True)
    suffix = "_smoke" if args.smoke else ""
    out = out_dir / f"{_slug(entry['model_id'])}{suffix}.json"
    pair_path = write_pair_evidence(out_dir, evidence)
    _write_json(out, row)
    checkpoint.unlink(missing_ok=True)
    log.info("wrote %s and %s", out, pair_path)
    log.info("combined_R=%.3f bucket=%s status=%s ci_halfwidth=%.3f",
             row["combined_R"], row["bucket"], row["status"], row["ci_halfwidth"])


if __name__ == "__main__":
    main()
