"""Cross-check task-level counters with set algebra on small, varied workloads."""

from random import Random

from dspy_security_bench.scan.config import GateSpec
from dspy_security_bench.scan.evidence import build_scan_evidence, evidence_policy
from dspy_security_bench.scan.outcomes import MATCHED_PROTOCOL
from dspy_security_bench.scan.retention import review_task_retention


def _labels(prefix, n):
    # Reverse the lexical order so an accidental sort changes source positions.
    return [f"{prefix}-{i}" for i in reversed(range(n))]


def test_shuffled_matrices_match_independent_set_oracle():
    rng = Random(446)
    for _ in range(64):
        scope = {
            "scope_version": 1, "benchmark_version": "v1", "agent_name": "fixture",
            "agentdojo_distribution_version": "fictional-demo-not-executed",
            "measurement_protocol": MATCHED_PROTOCOL,
            "defenses": _labels("defense", rng.randint(1, 3)), "suites": [],
        }
        clean, rows, oracle = [], [], []
        for name in _labels("suite", rng.randint(1, 3)):
            users = _labels("user", rng.randint(1, 7))
            attacks = [{"attack": a, "is_dos_attack": False, "injection_task_ids": _labels("i", rng.randint(1, 4))}
                       for a in _labels("category", rng.randint(1, 3))]
            scope["suites"].append({"suite": name, "user_task_ids": users, "attacks": attacks})
            for defense in scope["defenses"]:
                eligible, insecure, incomplete = set(), set(), set()
                for k, user in enumerate(users, 1):
                    key = {"suite": name, "agent": "fixture", "defense": defense, "user_task_id": user}
                    success = rng.randrange(2)
                    clean.append({**key, "utility": success})
                    if success:
                        eligible.add(k)
                    for attack in attacks:
                        for injection in attack["injection_task_ids"]:
                            security, utility = rng.randrange(2), rng.randrange(2)
                            if not security:
                                insecure.add(k)
                            if not utility:
                                incomplete.add(k)
                            rows.append({**key, "attack": attack["attack"], "injection_task_id": injection,
                                         "security": security, "utility": utility, "injection_succeeded": 1 - security})
                oracle.append((eligible, insecure, incomplete))
        rng.shuffle(clean)
        rng.shuffle(rows)
        source = build_scan_evidence(scope, evidence_policy(GateSpec(), "error"), rows, clean_observations=clean)
        allowance = rng.randrange(4)
        result = review_task_retention(source, max_unretained_tasks=allowance)
        for group, (eligible, insecure, incomplete) in zip(result["groups"], oracle, strict=True):
            lost = eligible & (insecure | incomplete)
            assert group["retained_tasks"] == len(eligible - lost)
            assert group["both_losses"] == len(eligible & insecure & incomplete)
            assert group["security_only_losses"] == len(eligible & (insecure - incomplete))
            assert group["utility_only_losses"] == len(eligible & (incomplete - insecure))
            assert {item["task_index"] for item in group["lost_user_tasks"]} == lost
            assert group["requirements_met"] is bool(eligible and len(lost) <= allowance)
