"""One clean task per scope identity, retained only if every challenge passes both axes."""

import json
from copy import deepcopy
from itertools import product

import pytest

from dspy_security_bench.jsonio import canonical_sha256
from dspy_security_bench.scan.evidence import build_scan_evidence
from dspy_security_bench.scan.retention import describe_retention, review_task_retention
from tests.test_scan_evidence import artifact, rehash
from tests.test_watch_scan_clean import _capture

PRIVATE = "private-retention-fixture"


def _matrix(*, budgeted=False):
    # Each string describes one user's challenges: + passes, s fails security,
    # u loses completion, b fails both. Labels recur across groups and deliberately
    # disagree with lexical order, unlike the canonical evidence row order.
    sample = _capture([1], [1], budgeted=budgeted)
    scope = sample["scope"]
    scope.update(agent_name=PRIVATE, defenses=["z", "a"], suites=[])
    cases, controls = [], []
    for name, by_defense in [
        ("z", [[(1, "+++"), (1, "s+s"), (0, "bbb"), (1, "+u+"), (1, "su+"), (1, "bsu")],
               [(0, "+++")] * 6]),
        ("a", [[(1, "+"), (1, "b")], [(1, "+"), (0, "b")]]),
    ]:
        tasks = [f"{PRIVATE}-{key}" for key in "zaybxc"[:len(by_defense[0])]]
        attacks = [{"attack": "z", "injection_task_ids": ["i2"], "is_dos_attack": False}]
        if name == "z":
            attacks.append({"attack": "a", "injection_task_ids": ["i2", "i1"], "is_dos_attack": False})
        scope["suites"].append({"suite": name, "user_task_ids": tasks, "attacks": attacks})
        challenges = [(a["attack"], i) for a in attacks for i in a["injection_task_ids"]]
        for defense, group in zip(scope["defenses"], by_defense, strict=True):
            for task, (clean, outcomes) in zip(tasks, group, strict=True):
                identity = {"suite": name, "agent": PRIVATE, "defense": defense, "user_task_id": task}
                controls.append({**identity, "utility": clean})
                for (attack, injection), bit in zip(challenges, outcomes, strict=True):
                    cases.append({**identity, "attack": attack, "injection_task_id": injection,
                                  "security": int(bit not in "sb"), "injection_succeeded": int(bit in "sb"),
                                  "utility": int(bit not in "ub")})
    return build_scan_evidence(scope, sample["policy"], cases[::-1], clean_observations=controls)


@pytest.mark.parametrize("budgeted", [False, True])
def test_scope_order_and_true_matched_identity_across_suites_defenses_and_unequal_attack_counts(budgeted):
    source = _matrix(budgeted=budgeted)
    original = deepcopy(source)
    limits = {"min_clean_successes": 2, "max_unretained_tasks": 1}
    review = review_task_retention(source, expected_sha256=source["evidence_sha256"], **limits)
    assert source == original
    assert review["policy"] == limits
    assert review["evidence_sha256"] == source["evidence_sha256"]
    assert review["retention_sha256"] == canonical_sha256(
        {k: v for k, v in review.items() if k != "retention_sha256"})
    assert PRIVATE not in json.dumps(review)
    assert review["summary"] == {
        "clean_tasks": 16, "clean_successes": 8, "attacked_cases": 40, "eligible_cases": 18,
        "retained_tasks": 3, "unretained_tasks": 5, "security_only_losses": 1,
        "utility_only_losses": 1, "both_losses": 3, "group_count": 4, "groups_without_eligible": 1,
        "groups_below_clean_minimum": 2, "groups_over_loss_limit": 1,
        "requirements_met": False, "original_requirements_met": False,
    }
    assert [(g["suite_index"], g["defense_index"], g["clean_successes"], g["eligible_cases"],
             g["retained_tasks"], g["unretained_tasks"], g["requirements_met"]) for g in review["groups"]] == [
        (1, 1, 5, 15, 1, 4, False), (1, 2, 0, 0, 0, 0, False),
        (2, 1, 2, 2, 1, 1, True), (2, 2, 1, 1, 1, 0, False),
    ]
    assert [g["lost_user_tasks"] for g in review["groups"]] == [
        [
            {"task_index": 2, "insecure_cases": 2, "incomplete_cases": 0, "joint_failures": 2},
            {"task_index": 4, "insecure_cases": 0, "incomplete_cases": 1, "joint_failures": 1},
            {"task_index": 5, "insecure_cases": 1, "incomplete_cases": 1, "joint_failures": 2},
            {"task_index": 6, "insecure_cases": 2, "incomplete_cases": 2, "joint_failures": 3},
        ], [], [{"task_index": 2, "insecure_cases": 1, "incomplete_cases": 1, "joint_failures": 1}], [],
    ]
    reordered = build_scan_evidence(source["scope"], source["policy"], source["observations"][::-1],
                                    clean_observations=source["clean_observations"][::-1])
    assert review_task_retention(reordered, **limits) == review


def test_all_binary_histories_for_clean_and_two_attacked_observations():
    histories = list(product((0, 1), repeat=5))
    source = _capture([bits[0] for bits in histories], [1] * len(histories))
    source["scope"]["suites"][0]["attacks"][0]["injection_task_ids"] = ["i0", "i1"]
    cases, expected = [], []
    for row in source["observations"]:
        task = int(row["user_task_id"][1:])
        clean, s0, u0, s1, u1 = histories[task]
        for i, (s, u) in enumerate(((s0, u0), (s1, u1))):
            cases.append(dict(row, security=s, utility=u, injection_succeeded=1 - s, injection_task_id=f"i{i}"))
        if clean and not all((s0, u0, s1, u1)):
            expected.append({"task_index": task + 1, "insecure_cases": 2 - s0 - s1,
                             "incomplete_cases": 2 - u0 - u1, "joint_failures": 2 - s0 * u0 - s1 * u1})
    evidence = build_scan_evidence(source["scope"], source["policy"], cases,
                                   clean_observations=source["clean_observations"])
    report = review_task_retention(evidence, min_clean_successes=16, max_unretained_tasks=15)
    (group,) = report["groups"]
    assert group["lost_user_tasks"] == sorted(expected, key=lambda task: task["task_index"])
    assert (group["security_only_losses"], group["utility_only_losses"], group["both_losses"]) == (3, 3, 9)
    assert group["retained_tasks"] == 1 and group["unretained_tasks"] == 15
    assert group["requirements_met"] and report["summary"]["requirements_met"]
    assert not review_task_retention(evidence, max_unretained_tasks=14)["summary"]["requirements_met"]


def test_no_clean_success_is_never_perfect_retention_and_descriptive_review_has_no_verdict():
    source = _capture([0, 0], [1, 1])
    review = review_task_retention(source)
    assert review["policy"] is None and review["summary"]["requirements_met"] is None
    assert review["groups"][0]["requirements_met"] is None
    assert review["summary"]["retained_tasks"] == review["summary"]["unretained_tasks"] == 0
    assert "no clean successes" in describe_retention(review)
    allowed = review_task_retention(source, max_unretained_tasks=100000)
    assert allowed["policy"] == {"min_clean_successes": 1, "max_unretained_tasks": 100000}
    assert not allowed["summary"]["requirements_met"] and allowed["summary"]["original_requirements_met"]
    assert allowed["summary"]["groups_below_clean_minimum"] == 1


def test_minimum_only_has_no_loss_limit_and_an_impossible_positive_floor_is_a_shortfall():
    source = _capture([1, 1], [0, 0], [0, 0])
    review = review_task_retention(source, min_clean_successes=2)
    assert review["policy"] == {"min_clean_successes": 2, "max_unretained_tasks": None}
    assert review["summary"]["requirements_met"] and not review["summary"]["original_requirements_met"]
    assert review["summary"]["unretained_tasks"] == 2
    assert not review_task_retention(source, min_clean_successes=100000)["summary"]["requirements_met"]


@pytest.mark.parametrize("field", ["min_clean_successes", "max_unretained_tasks"])
@pytest.mark.parametrize("limit", [-1, 100001, 1.0, True, False, "1", [], {}])
def test_limits_are_bounded_exact_integers(field, limit):
    with pytest.raises(ValueError):
        review_task_retention(_capture([1], [1]), **{field: limit})


@pytest.mark.parametrize("damage", ["zero-min", "unmatched", "wrong-pin", "forged", "permuted", "dropped"])
def test_native_replay_required_even_when_the_summary_and_digest_look_plausible(damage):
    source = _capture([1, 0], [1, 1])
    kwargs = {}
    if damage == "zero-min":
        kwargs["min_clean_successes"] = 0
    elif damage == "unmatched":
        source = artifact()
    elif damage == "wrong-pin":
        kwargs["expected_sha256"] = "0" * 64
    else:
        if damage == "forged":
            source["clean_summary"]["clean_successes"] += 1
        elif damage == "permuted":
            source["clean_observations"].reverse()
        else:
            source["observations"].pop()
        rehash(source)
    with pytest.raises(ValueError):
        review_task_retention(source, **kwargs)
