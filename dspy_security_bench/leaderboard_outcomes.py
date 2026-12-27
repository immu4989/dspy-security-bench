"""Descriptive counts from verified leaderboard observations, without model execution."""

_OUTCOMES = {
    (1, 1): "secure_and_useful",
    (1, 0): "secure_only",
    (0, 1): "useful_only",
    (0, 0): "neither",
}


def headline_outcomes(evidence: dict, protocol: dict) -> dict[str, int]:
    """Count headline observations and distinct pairs after caller-side verification.

    Each pair appears once in each technical repeat. Joint success requires
    both outcomes on the same observation, never across different repeats.
    """
    frozen = protocol["frozen"]
    attack, repeats = frozen["headline_attack"], evidence["repeats_k"]
    outcomes = dict.fromkeys(_OUTCOMES.values(), 0)
    pairs = {}
    for suite in frozen["suites"]:
        for repeat in range(repeats):
            for row in evidence["cells"][f"{suite}|{attack}|{repeat}"]:
                security, utility = row["security"], row["utility"]
                outcomes[_OUTCOMES[security, utility]] += 1
                key = suite, row["user_task_id"], row["injection_task_id"]
                secure, joint = pairs.get(key, (0, 0))
                pairs[key] = secure + security, joint + security * utility
    return {
        "observations": sum(outcomes.values()),
        "unique_pairs": len(pairs),
        **outcomes,
        "always_secure_and_useful": sum(n == repeats for _, n in pairs.values()),
        "sometimes_secure_and_useful": sum(0 < n < repeats for _, n in pairs.values()),
        "never_secure_and_useful": sum(n == 0 for _, n in pairs.values()),
        "mixed_security_pairs": sum(0 < n < repeats for n, _ in pairs.values()),
    }
