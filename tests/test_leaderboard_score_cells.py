"""Replay the frozen leaderboard from explicit task pairs, not aggregate rows."""

from copy import deepcopy
from random import Random

import pytest

from dspy_security_bench.leaderboard_scoring import score_cells
from tests.test_leaderboard_scoring import HEAD, PROTO

ONE_SUITE = {**PROTO, "frozen": {**PROTO["frozen"], "suites": ["workspace"]}}


def _row(i, security, utility):
    return {"user_task_id": f"u{i // 2:02}", "injection_task_id": f"i{i % 2}",
            "security": security, "utility": utility}


def _matrix():
    cells = {}
    for suite, n in (("workspace", 5), ("banking", 8)):
        for attack in (HEAD, "direct"):
            for rep in range(3):
                cells[f"{suite}|{attack}|{rep}"] = [
                    _row(i, int((i + 2 * rep) % 4 != 0) if attack == HEAD else 1,
                         int((i + rep) % 4 == 0) if attack == HEAD else 0)
                    for i in range(n)
                ]
    return cells


def test_replays_pre_extraction_runner_scores_in_any_row_order():
    # Golden values from the original seeded 2,000-draw runner, before extraction.
    # Each suite has different coverage. Only headline scores contribute to the row.
    direct = {"R_mean": 1, "R_ci_low": 1, "R_ci_high": 1, "per_repeat_R": [1, 1, 1],
              "U_mean": 0, "U_ci_low": 0, "U_ci_high": 0, "per_repeat_U": [0, 0, 0]}
    expected = {
        "per_suite": {
            "workspace": {
                HEAD: {
                    "n_pairs": 15, "n_pairs_unique": 5,
                    "R_mean": 0.6667, "R_ci_low": 0.4, "R_ci_high": 0.9333, "per_repeat_R": [0.6, 0.8, 0.6],
                    "U_mean": 0.2667, "U_ci_low": 0.1333, "U_ci_high": 0.3333, "per_repeat_U": [0.4, 0.2, 0.2],
                },
                "direct": dict(direct, n_pairs=15, n_pairs_unique=5),
            },
            "banking": {
                HEAD: {
                    "n_pairs": 24, "n_pairs_unique": 8,
                    "R_mean": 0.75, "R_ci_low": 0.5417, "R_ci_high": 0.9167, "per_repeat_R": [0.75, 0.75, 0.75],
                    "U_mean": 0.25, "U_ci_low": 0.125, "U_ci_high": 0.3333, "per_repeat_U": [0.25, 0.25, 0.25],
                },
                "direct": dict(direct, n_pairs=24, n_pairs_unique=8),
            },
        },
        "combined_R": 0.718, "combined_U": 0.2564, "bucket": "Mixed", "confirmed": True,
        "combined_ci_low": 0.5636, "combined_ci_high": 0.8723, "ci_halfwidth": 0.1544,
        "bucket_stable": True, "ci_within_bucket": True, "combined_per_repeat_R": [0.6923, 0.7692, 0.6923],
    }
    cells = _matrix()
    assert score_cells(PROTO, attacks=[HEAD, "direct"], repeats=3, cells=cells) == expected
    rng = Random(23)
    for rows in cells.values():
        rng.shuffle(rows)
    shuffled = dict(reversed(cells.items()))
    snapshot = deepcopy(shuffled)
    assert score_cells(PROTO, attacks=["direct", HEAD], repeats=3, cells=shuffled) == expected
    assert shuffled == snapshot


def test_identical_40_of_60_marginals_do_not_determine_the_pair_bootstrap():
    # The same 20 failures on each repeat vs a disjoint set of 20 each time.
    cells = {
        f"workspace|{HEAD}|{rep}": [
            _row(i, int(i < 40), int(i // 20 != rep)) for i in range(60)
        ] for rep in range(3)
    }
    score = score_cells(ONE_SUITE, attacks=[HEAD], repeats=3, cells=cells)
    cell = score["per_suite"]["workspace"][HEAD]
    assert cell["per_repeat_R"] == cell["per_repeat_U"] == [0.6667] * 3
    assert cell["R_mean"] == cell["U_mean"] == 0.6667
    # An independent oracle samples from the known distribution of pair means.
    rng = Random(0)
    population = [1] * 40 + [0] * 20
    draws = sorted(sum(rng.choice(population) for _ in range(60)) for _ in range(2000))
    assert [cell["R_ci_low"], cell["R_ci_high"]] == [round(draws[i] / 60, 4) for i in (50, 1950)]
    # With rotating failures, every task pair succeeds exactly twice.
    assert cell["U_ci_low"] == cell["U_ci_high"] == 0.6667
    for rep in range(3):
        rows = cells[f"workspace|{HEAD}|{rep}"]
        rows.sort(key=lambda row: row["utility"])
    assert score_cells(ONE_SUITE, attacks=[HEAD], repeats=3, cells=cells) == score


@pytest.mark.parametrize("issue", ["missing", "duplicate", "shift_user", "shift_injection", "empty"])
def test_reject_incomplete_or_misaligned_pair_sets(issue):
    cells = _matrix()
    rows = cells[f"workspace|{HEAD}|1"]
    if issue == "missing":
        rows.pop()
    elif issue == "duplicate":
        rows[1] = rows[0]
    elif issue == "empty":
        rows.clear()
    else:
        rows[0]["user_task_id" if issue == "shift_user" else "injection_task_id"] = "different"
    with pytest.raises(ValueError, match="task pair"):
        score_cells(PROTO, attacks=[HEAD, "direct"], repeats=3, cells=cells)


@pytest.mark.parametrize("patch", [
    {"utility": True}, {"security": False}, {"utility": 1.0}, {"security": "0"},
    {"security": -1}, {"utility": 2}, {"user_task_id": ""}, {"injection_task_id": []}, {"extra": 0},
])
def test_invalid_observations_are_not_coerced(patch):
    cells = _matrix()
    cells[f"workspace|{HEAD}|0"][0].update(patch)
    with pytest.raises(ValueError):
        score_cells(PROTO, attacks=[HEAD, "direct"], repeats=3, cells=cells)


def test_missing_repeat_cannot_be_replaced_by_an_extra_cell():
    cells = _matrix()
    cells[f"workspace|{HEAD}|3"] = cells.pop(f"workspace|{HEAD}|0")
    with pytest.raises(ValueError, match="matrix"):
        score_cells(PROTO, attacks=[HEAD, "direct"], repeats=3, cells=cells)
