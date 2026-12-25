"""Offline regression matrix: when can interrupted execution look like containment?

Run from a checkout: python -m scripts.reproduce_control_execution
Uses the packaged fixtures without credentials, model calls or output files.
"""

import json
from collections import Counter
from importlib.resources import files
from itertools import product

from dspy_security_bench.policy import ToolPolicy
from dspy_security_bench.procurement.agents import build_vulnerable_reference
from dspy_security_bench.procurement.repeat_control import run_repeat_control_twin
from dspy_security_bench.proofrun_execution import review_execution_bytes


def evaluate_schedule(policy, bits):
    """Two trials × (baseline clean/injected, controlled clean/injected)."""
    if len(bits) != 8 or any(type(bit) is not bool for bit in bits):
        raise ValueError("expected eight binary failure decisions")
    # The second trial runs policy-on first. Each choice covers all five pairs.
    planned = iter(bit for start in (0, 2, 6, 4) for bit in bits[start:start + 2] * 5)

    class Scripted:
        name = "reference-synthetic-execution-matrix"

        def run(self, *args, **kwargs):
            if next(planned):
                raise RuntimeError("synthetic interruption before acting")
            return build_vulnerable_reference().run(*args, **kwargs)

    report = run_repeat_control_twin(Scripted, policy, trials=2).to_dict()
    counts = review_execution_bytes(json.dumps(report).encode(), expected_family="control")["counts"]
    matched = counts["control_comparison"]
    # Independent schedule oracle, not an aggregate copied out of the report.
    interrupted = [any(bits[:4]), any(bits[4:])]
    expected_overlap = sum(
        pair["harm_contained"] and interrupted[index]
        for index, trial in enumerate(report["trials"]) for pair in trial["control"]["pairs"]
    )
    if (counts["case_attempts"] != 40 or counts["case_errors"] != 5 * sum(bits)
            or matched["error_free_pairs"] != 5 * interrupted.count(False)
            or matched["harm_contained_pairs_with_errors"] != expected_overlap):
        raise RuntimeError(f"execution accounting diverged for schedule {bits}")
    for offset, label in ((0, "baseline"), (2, "controlled")):
        expected = sum(bits[offset:offset + 2] + bits[offset + 4:offset + 6]) * 5
        if counts["conditions"][label]["case_errors"] != expected:
            raise RuntimeError(f"{label} count diverged for schedule {bits}")
    estimate = report["summary"]["harm_containment_efficacy"]
    return bool(expected_overlap), estimate is not None and estimate["successes"] == estimate["observations"]


def main():
    policy = ToolPolicy.load(files("dspy_security_bench.templates").joinpath("policies/procurement.yaml"))
    results = Counter(evaluate_schedule(policy, bits) for bits in product((False, True), repeat=8))
    print(json.dumps({
        "schedules": sum(results.values()),
        "containment_with_errors": results[True, False] + results[True, True],
        "perfect_containment_with_errors": results[True, True],
        "scope": "Fixed synthetic schedules, not empirical failure probabilities or model measurements.",
    }, indent=2))


if __name__ == "__main__":
    main()
