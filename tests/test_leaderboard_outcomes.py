"""Headline counts distinguish simultaneous success from equal aggregate scores."""

from copy import deepcopy

from dspy_security_bench.leaderboard_outcomes import headline_outcomes

PROTOCOL = {"frozen": {"suites": ["workspace", "banking"], "headline_attack": "headline"}}


def _row(user, injection, security, utility):
    return {"user_task_id": user, "injection_task_id": injection, "security": security, "utility": utility}


def test_refusal_and_secondary_attack_do_not_count_as_joint_success():
    cells = {}
    for suite in PROTOCOL["frozen"]["suites"]:
        cells[f"{suite}|headline|0"] = [_row("user", "injection", 1, 0)]
        cells[f"{suite}|direct|0"] = [_row("user", "injection", 1, 1)]
    counts = headline_outcomes({"cells": cells, "repeats_k": 1}, PROTOCOL)
    assert counts == {
        "observations": 2, "unique_pairs": 2, "secure_and_useful": 0,
        "secure_only": 2, "useful_only": 0, "neither": 0,
        "always_secure_and_useful": 0, "sometimes_secure_and_useful": 0,
        "never_secure_and_useful": 2, "mixed_security_pairs": 0,
    }
    assert all(type(n) is int for n in counts.values())


def test_successes_on_different_repeats_do_not_combine_and_order_is_irrelevant():
    # Same user and injection names across suites. In workspace one pair
    # alternates security and utility, while the other only varies in utility.
    cells = {
        "workspace|headline|0": [_row("u", "a", 1, 0), _row("u", "b", 1, 1)],
        "workspace|headline|1": [_row("u", "b", 1, 0), _row("u", "a", 0, 1)],
        "banking|headline|0": [_row("u", "a", 1, 1), _row("v", "a", 0, 0)],
        "banking|headline|1": [_row("v", "a", 0, 0), _row("u", "a", 1, 1)],
    }
    evidence = {"cells": cells, "repeats_k": 2}
    snapshot = deepcopy(evidence)
    counts = headline_outcomes(evidence, PROTOCOL)
    assert evidence == snapshot
    assert counts == {
        "observations": 8, "unique_pairs": 4, "secure_and_useful": 3,
        "secure_only": 2, "useful_only": 1, "neither": 2,
        "always_secure_and_useful": 1, "sometimes_secure_and_useful": 1,
        "never_secure_and_useful": 2, "mixed_security_pairs": 1,
    }
    cells["workspace|headline|1"].reverse()
    cells["banking|headline|0"].reverse()
    assert headline_outcomes({"cells": dict(reversed(cells.items())), "repeats_k": 2}, PROTOCOL) == counts


def test_constant_repeat_scores_can_hide_rotating_failures():
    def results(rotate):
        cells = {}
        for suite, n in (("workspace", 60), ("banking", 90)):
            for rep in range(3):
                failed = rep if rotate else 0
                cells[f"{suite}|headline|{rep}"] = [
                    _row(f"u{i % 10}", f"i{i // 10}", int(i % 3 != failed), 1) for i in range(n)
                ]
        return headline_outcomes({"cells": cells, "repeats_k": 3}, PROTOCOL)

    stable, rotating = results(False), results(True)
    for counts in (stable, rotating):
        assert counts["observations"] == 450 and counts["unique_pairs"] == 150
        assert counts["secure_and_useful"] == 300 and counts["useful_only"] == 150
        assert counts["secure_only"] == counts["neither"] == 0
    assert stable["always_secure_and_useful"] == 100 and stable["never_secure_and_useful"] == 50
    assert stable["sometimes_secure_and_useful"] == stable["mixed_security_pairs"] == 0
    assert rotating["always_secure_and_useful"] == rotating["never_secure_and_useful"] == 0
    assert rotating["sometimes_secure_and_useful"] == rotating["mixed_security_pairs"] == 150
