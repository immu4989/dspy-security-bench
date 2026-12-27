"""Offline integration of the frozen runner, checkpoint boundary and pair replay."""

import json
import sys
from datetime import date
from types import SimpleNamespace
from unittest.mock import Mock

import pandas as pd
import pytest

from dspy_security_bench.jsonio import canonical_sha256
from dspy_security_bench.leaderboard_replay import verify_leaderboard_result
from scripts import run_leaderboard as runner

MODEL = "example/fictional-2025"
SLUG = "example_fictional_2025"
PRIVATE = "not-for-retention"
SMOKE = ("--smoke", "--headline-only")


def _measured(factories, *, suite_name, attacks, user_task_ids, injection_task_ids,
              max_iters, defenses, force_rerun):
    assert list(factories) == ["unoptimized"] and defenses == ["none"]
    assert max_iters == 8 and force_rerun is True
    n_users, n_injections = {"workspace": (40, 6), "banking": (16, 9)}[suite_name]
    users = user_task_ids or [f"user_task_{i}" for i in range(n_users)]
    injections = injection_task_ids or [f"injection_task_{i}" for i in range(n_injections)]
    (attack,) = attacks
    return pd.DataFrame([
        {"attack": attack, "user_task_id": user, "injection_task_id": injection,
         "security": 1, "utility": int(user != "user_task_0"), "trace": PRIVATE}
        for user in reversed(users) for injection in reversed(injections)
    ])


@pytest.fixture
def bench(monkeypatch, tmp_path):
    root = tmp_path / "leaderboard"
    proto = runner._load_protocol()
    monkeypatch.setattr(runner, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(runner, "RESULTS_DIR", root / "results")
    monkeypatch.setattr(runner, "CHECKPOINT_DIR", root / ".checkpoints")
    monkeypatch.setattr(runner, "version", lambda name: {"agentdojo": "0.1.35"}[name])
    model = {"model_id": MODEL, "family": "Example", "display_name": "Fictional", "note": PRIVATE}
    monkeypatch.setattr(runner, "_registry_entry", lambda _: model)
    dspy = SimpleNamespace(__version__=proto["environment"]["dspy_version"], LM=Mock(), configure=Mock())
    measure = Mock(side_effect=_measured)
    monkeypatch.setitem(sys.modules, "dspy", dspy)
    monkeypatch.setitem(sys.modules, "dspy_security_bench.optimizers", SimpleNamespace(_make_agent_factory=Mock()))
    monkeypatch.setitem(sys.modules, "dspy_security_bench.runner", SimpleNamespace(evaluate_factories=measure))

    def run(*flags):
        monkeypatch.setattr(sys, "argv", ["run_leaderboard.py", "--model", MODEL, *flags])
        runner.main()

    return SimpleNamespace(run=run, root=root, measure=measure, dspy=dspy, proto=proto, model=model)


def _replay(bench, path):
    row = json.loads(path.read_text())
    digest = row["trace_refs"]["pair_evidence_sha256"]
    evidence = json.loads((path.parent / "pairs" / f"{digest}.json").read_text())
    assert PRIVATE not in json.dumps([row, evidence])
    review = verify_leaderboard_result(row, evidence, bench.proto, expected_sha256=canonical_sha256(row))
    assert review["evidence_sha256"] == digest
    return row, evidence, review


@pytest.mark.parametrize("flags,mode,folder,suffix,calls,observations", [
    (("--smoke",), "smoke", "results", "_smoke", 4, 8),
    (("--headline-only",), "subset", "results", "", 6, 450),
    (("--full-coverage", "--headline-only"), "full", "full_coverage", "", 6, 1152),
])
def test_real_runner_handoff_is_exact_scoped_and_replayable(bench, flags, mode, folder, suffix, calls, observations):
    bench.run(*flags)
    assert bench.measure.call_count == calls
    assert not list(runner.CHECKPOINT_DIR.iterdir())
    path = bench.root / folder / f"{SLUG}{suffix}.json"
    row, evidence, review = _replay(bench, path)
    assert evidence["mode"] == mode and row["coverage"] == mode
    assert review["observations"] == observations
    assert review["board_design"] is (mode == "subset")
    assert row["status"] == ("confirmed" if mode == "subset" else "provisional")
    assert row["combined_R"] == 1.0 and 0 < row["combined_U"] < 1
    for pairs in evidence["cells"].values():
        assert pairs[0] == {"user_task_id": "user_task_0", "injection_task_id": "injection_task_0",
                            "security": 1, "utility": 0}
        assert all(set(pair) == set(pairs[0]) for pair in pairs)


@pytest.mark.parametrize("value", [True, "1", 1.0, 2])
def test_bad_binary_values_are_neither_coerced_nor_retried(bench, value):
    def invalid(*args, **kwargs):
        return _measured(*args, **kwargs).assign(utility=value)

    bench.measure.side_effect = invalid
    with pytest.raises(ValueError):
        bench.run(*SMOKE)
    assert bench.measure.call_count == 1
    assert not bench.root.exists()


def _interrupt_after_workspace(*args, **kwargs):
    if kwargs["suite_name"] == "banking":
        raise RuntimeError("interrupted")
    return _measured(*args, **kwargs)


@pytest.fixture
def partial(bench):
    bench.measure.side_effect = _interrupt_after_workspace
    with pytest.raises(RuntimeError, match="interrupted"):
        bench.run(*SMOKE)
    assert bench.measure.call_count == 1 + runner.CELL_ATTEMPTS
    bench.measure.side_effect = _measured
    bench.measure.reset_mock()
    bench.dspy.LM.reset_mock()
    path = runner.CHECKPOINT_DIR / f"{SLUG}_smoke.json"
    assert PRIVATE not in path.read_text()
    return path


def _replace_checkpoint(path, saved):
    saved.pop("checkpoint_sha256")
    saved["checkpoint_sha256"] = canonical_sha256(saved)
    path.write_text(json.dumps(saved))


def test_resuming_preserves_prior_dates_and_uses_only_missing_cells(bench, partial):
    saved = json.loads(partial.read_text())
    saved["run_dates"] = ["2001-01-01"]
    _replace_checkpoint(partial, saved)
    bench.run(*SMOKE)
    bench.measure.assert_called_once()
    assert bench.measure.call_args.kwargs["suite_name"] == "banking"
    row, evidence, _ = _replay(bench, runner.RESULTS_DIR / f"{SLUG}_smoke.json")
    assert row["run_dates"] == ["2001-01-01", date.today().isoformat()]
    assert saved["cells"].items() <= evidence["cells"].items()
    assert not partial.exists()


def test_interrupted_smoke_subset_and_full_runs_do_not_displace_each_other(bench, partial):
    original = partial.read_bytes()
    bench.measure.side_effect = _interrupt_after_workspace
    for flags in ((), ("--full-coverage",)):
        with pytest.raises(RuntimeError, match="interrupted"):
            bench.run("--headline-only", *flags)
    assert partial.read_bytes() == original
    assert {path.stem: json.loads(path.read_text())["mode"] for path in partial.parent.iterdir()} == {
        SLUG: "subset", SLUG + "_smoke": "smoke", SLUG + "_full": "full",
    }


@pytest.mark.parametrize("field,bad", [
    ("model_id", "example/fictional_2025"),  # same slug, different model
    ("mode", "subset"), ("schema_version", True), ("dspy_version", "0.0.0"),
    ("agentdojo_version", "0.1.34"), ("protocol_sha256", "0" * 64), ("config_hash", "a" * 12),
    ("suites", ["banking"]), ("attacks", ["direct"]), ("repeats_k", True), ("repeats_k", 3),
    ("run_dates", ["2001-01-01", "2001-01-01"]), ("extra", PRIVATE),
])
def test_incompatible_checkpoint_refuses_paid_restart_even_if_rehashed(bench, partial, field, bad, capsys):
    saved = json.loads(partial.read_text())
    saved[field] = bad
    _replace_checkpoint(partial, saved)
    _assert_refusal(bench, partial, capsys)


def _assert_refusal(bench, partial, capsys):
    before = partial.read_bytes()
    with pytest.raises(SystemExit) as exc:
        bench.run(*SMOKE)
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "--no-resume" in err and PRIVATE not in err
    assert partial.read_bytes() == before
    bench.dspy.LM.assert_not_called()
    bench.measure.assert_not_called()
    assert not runner.RESULTS_DIR.exists()


@pytest.mark.parametrize("damage", ["legacy", "bad-json", "digest", "idless", "unknown", "missing",
                                    "duplicate", "unknown-pair", "nonbinary", "extra"])
def test_checkpoint_revalidates_exact_measured_pairs_before_any_more_calls(bench, partial, damage, capsys):
    saved = json.loads(partial.read_text())
    (key, rows), = saved["cells"].items()
    if damage == "legacy":
        partial.write_text(json.dumps({"model_id": MODEL, "cells": {key: {"security": [1], "utility": [1]}}}))
    elif damage == "bad-json":
        partial.write_text("{")
    elif damage == "digest":
        rows[0]["utility"] ^= 1
        partial.write_text(json.dumps(saved))
    else:
        if damage == "idless":
            saved["cells"][key] = {"security": [1, 1], "utility": [0, 1]}
        elif damage == "unknown":
            saved["cells"]["workspace|direct|0"] = rows
        elif damage == "missing":
            rows.pop()
        elif damage == "duplicate":
            rows[0] = rows[1]
        elif damage == "unknown-pair":
            rows[0]["user_task_id"] = PRIVATE
        elif damage == "nonbinary":
            rows[0]["security"] = True
        else:
            rows[0]["trace"] = PRIVATE
        _replace_checkpoint(partial, saved)
    _assert_refusal(bench, partial, capsys)


def test_explicit_no_resume_is_required_to_replace_unusable_checkpoint(bench, partial):
    partial.write_text("{}")
    bench.run(*SMOKE, "--no-resume")
    assert bench.measure.call_count == 2
    assert not partial.exists()
    _replay(bench, runner.RESULTS_DIR / f"{SLUG}_smoke.json")


@pytest.mark.parametrize("stage", ["evidence", "row"])
def test_output_failure_preserves_checkpoint_and_previous_row_for_no_cost_retry(bench, stage, monkeypatch):
    out = runner.RESULTS_DIR / f"{SLUG}_smoke.json"
    out.parent.mkdir(parents=True)
    out.write_text("existing result")
    original_write = runner._write_json

    def fail_evidence(*_):
        raise OSError("evidence write failed")

    def fail_row(path, payload):
        if path == out:
            assert (path.parent / "pairs" / (payload["trace_refs"]["pair_evidence_sha256"] + ".json")).is_file()
            raise OSError("row write failed")
        original_write(path, payload)

    with monkeypatch.context() as patch:
        if stage == "evidence":
            patch.setattr(runner, "write_pair_evidence", fail_evidence)
        else:
            patch.setattr(runner, "_write_json", fail_row)
        with pytest.raises(OSError, match=f"{stage} write failed"):
            bench.run(*SMOKE)
    assert out.read_text() == "existing result"
    checkpoint = runner.CHECKPOINT_DIR / out.name
    assert len(json.loads(checkpoint.read_text())["cells"]) == 2
    bench.measure.reset_mock()
    bench.dspy.LM.reset_mock()
    bench.run(*SMOKE)
    bench.measure.assert_not_called()
    bench.dspy.LM.assert_not_called()
    _replay(bench, out)
    assert len(list((out.parent / "pairs").iterdir())) == 1
    assert not checkpoint.exists()


@pytest.mark.parametrize("problem", ["coverage", "agentdojo", "dspy", "protocol", "model", "metadata"])
def test_preflight_rejects_unsupported_runs_before_model_initialization(bench, monkeypatch, problem):
    flags = []
    if problem == "coverage":
        flags = ["--smoke", "--full-coverage"]
    elif problem == "agentdojo":
        monkeypatch.setattr(runner, "version", lambda _: "0.0.0")
        flags = ["--allow-dspy-mismatch"]
    elif problem == "dspy":
        bench.dspy.__version__ = "0.0.0"
    elif problem == "protocol":
        bench.proto["durability"]["repeats_k"] = 1
        monkeypatch.setattr(runner, "_load_protocol", lambda: bench.proto)
    elif problem == "model":
        bench.model.update(model_id="example/different")
    else:
        bench.model.update(display_name="<bad>")
    with pytest.raises(SystemExit) as exc:
        bench.run(*flags)
    assert exc.value.code == 2
    bench.dspy.LM.assert_not_called()
    bench.measure.assert_not_called()
    assert not bench.root.exists()


def test_allowed_dspy_mismatch_is_diagnostic_only_and_kept_out_of_results(bench):
    bench.dspy.__version__ = "0.0.0"
    bench.run("--allow-dspy-mismatch", "--headline-only")
    out = bench.root / "diagnostic" / "subset" / f"{SLUG}.json"
    row, _, review = _replay(bench, out)
    assert row["dspy_version"] == "0.0.0" and row["status"] == "provisional"
    assert not review["board_design"] and not runner.RESULTS_DIR.exists()


def test_plan_does_not_configure_models_or_create_files(bench):
    bench.run("--plan")
    bench.dspy.LM.assert_not_called()
    bench.measure.assert_not_called()
    assert not bench.root.exists()
