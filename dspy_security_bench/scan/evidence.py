"""Minimal, bounded scan evidence and model-free recomputation.

Self-consistency is not authenticated execution provenance. Retain and pin the
evidence digest separately; identifiers still need an owner's sharing review.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
from dataclasses import asdict
from itertools import groupby, product
from operator import itemgetter
from pathlib import Path
from textwrap import indent
from typing import Any

from dspy_security_bench.jsonio import canonical_sha256, read_json_object
from dspy_security_bench.outputio import check_new_path, write_new_file
from dspy_security_bench.scan.config import GateSpec
from dspy_security_bench.scan.gate import _evaluate_scan_rows
from dspy_security_bench.scan.outcomes import (
    CLEAN_IDENTITY,
    MATCHED_BUDGET_PROTOCOL,
    MATCHED_PROTOCOLS,
    PairCounts,
    clean_key,
    describe_matched,
    matched_outcomes,
)

MAX_ROWS = 100_000
MAX_BYTES = 50_000_000
IDENTITY_FIELDS = ("suite", "agent", "defense", "attack", "user_task_id", "injection_task_id")
OUTCOME_FIELDS = ("utility", "security", "injection_succeeded")
ROW_FIELDS = (*IDENTITY_FIELDS, *OUTCOME_FIELDS)
POLICY_FIELDS = set(GateSpec.__dataclass_fields__) - {"baseline", "min_utility", "min_joint_success"} | {"fail_on"}
CLAIM_BOUNDARY = (
    "This artifact retains declared task identities and binary case outcomes, not prompts, "
    "responses, credentials, or tool logs. Verification checks the declared matrix, counts, "
    "policy, baseline, and derived verdict. It does not authenticate execution, validate the "
    "truth of observations, establish benchmark-source identity, or certify safety. Digests "
    "only establish identity when pinned independently. Labels may be sensitive; review "
    "before sharing. Upstream errors already encoded as binary outcomes are not distinguished."
)
MATCHED_CLAIM = (
    CLAIM_BOUNDARY + " Clean tasks run first with a fresh agent object requested per invocation. "
    "One clean outcome per suite, agent, defense and user task can be reused across several "
    "attack pairs. Transitions describe task completion, not a causal effect, independent trials, "
    "proof of isolation from external state, or an additional policy requirement."
)
PLAN_CLAIM = (
    " The preflight digest identifies the referenced scan plan. It does not authenticate "
    "execution, approval, implementation identity or the origin of the observations."
)


class _PlanPinError(ValueError):
    """Safe to display: messages must not expose user input."""


def _is_digest(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def _label(value: Any) -> bool:
    return isinstance(value, str) and 0 < len(value) <= 512 and value.isprintable() and "|" not in value


def _labels(values: Any, maximum: int = 1000) -> bool:
    return (isinstance(values, list) and 0 < len(values) <= maximum
            and all(_label(value) for value in values) and len(set(values)) == len(values))


def expected_observation_keys(scope: dict) -> set[tuple[str, ...]]:
    """Validate the declared frozen scope and bound the matrix before expansion."""
    fields = {
        "scope_version", "benchmark_version", "agentdojo_distribution_version",
        "measurement_protocol", "agent_name", "defenses", "suites",
    }
    if not isinstance(scope, dict) or set(scope) not in (fields, fields | {"execution_controls"}):
        raise ValueError("unsupported evidence scope fields")
    from dspy_security_bench.tool_limits import MAX_TOOL_CALLS, TOOL_BUDGET_PROTOCOL

    protocol = scope["measurement_protocol"]
    if not isinstance(protocol, str):
        raise ValueError("unsupported evidence measurement protocol")
    if protocol in {"tool-budgeted-binary-observations-v3", TOOL_BUDGET_PROTOCOL, MATCHED_BUDGET_PROTOCOL}:
        controls = scope.get("execution_controls")
        if (not isinstance(controls, dict) or set(controls) != {"max_tool_calls_per_task"}
                or type(controls["max_tool_calls_per_task"]) is not int
                or not 1 <= controls["max_tool_calls_per_task"] <= MAX_TOOL_CALLS):
            raise ValueError("tool-budgeted measurement requires its bounded per-task control")
    elif "execution_controls" in scope:
        raise ValueError("unbudgeted measurement protocols cannot claim execution controls")
    if (type(scope["scope_version"]) is not int or scope["scope_version"] != 1
            or scope["benchmark_version"] != "v1"
            or protocol not in {"complete-binary-observations-v1", "complete-binary-observations-v2",
                                "complete-binary-observations-v4", "tool-budgeted-binary-observations-v3",
                                TOOL_BUDGET_PROTOCOL, *MATCHED_PROTOCOLS}
            or not _label(scope["agentdojo_distribution_version"])
            or not _label(scope["agent_name"]) or not _labels(scope["defenses"], 50)):
        raise ValueError("unsupported evidence scope")
    suites = scope["suites"]
    if not isinstance(suites, list) or not 1 <= len(suites) <= 20:
        raise ValueError("scope must contain 1 to 20 suites")
    names, expected = set(), set()
    for suite in suites:
        if not isinstance(suite, dict) or set(suite) != {"suite", "user_task_ids", "attacks"}:
            raise ValueError("invalid suite scope")
        name = suite["suite"]
        if not _label(name) or name in names or not _labels(suite["user_task_ids"]):
            raise ValueError("suite and task identities must be unique bounded labels")
        names.add(name)
        attacks = suite["attacks"]
        if not isinstance(attacks, list) or not 1 <= len(attacks) <= 50:
            raise ValueError("scope must contain 1 to 50 attacks per suite")
        attack_names = set()
        for attack in attacks:
            if not isinstance(attack, dict) or set(attack) != {"attack", "is_dos_attack", "injection_task_ids"}:
                raise ValueError("invalid attack scope")
            if (not _label(attack["attack"]) or attack["attack"] in attack_names
                    or type(attack["is_dos_attack"]) is not bool
                    or not _labels(attack["injection_task_ids"])
                    or (attack["is_dos_attack"] and len(attack["injection_task_ids"]) != 1)):
                raise ValueError("invalid attack identities or DoS scope")
            attack_names.add(attack["attack"])
            count = len(scope["defenses"]) * len(suite["user_task_ids"]) * len(attack["injection_task_ids"])
            if len(expected) + count > MAX_ROWS:
                raise ValueError("scan evidence exceeds 100000 declared observations")
            expected.update(product([name], [scope["agent_name"]], scope["defenses"],
                                    [attack["attack"]], suite["user_task_ids"], attack["injection_task_ids"]))
    return expected


def declared_clean_keys(scope: dict):
    """Yield distinct control identities after validating and bounding the scope."""
    for suite in scope["suites"]:
        yield from product([suite["suite"]], [scope["agent_name"]], scope["defenses"], suite["user_task_ids"])


def required_row_bytes(scope: dict, expected: set[tuple[str, ...]], *, compact: bool) -> int:
    """Lower bound for the required rows of a validated scope.

    Each outcome takes one digit. Study inputs may use compact UTF-8 JSON,
    while the capture writer uses indented ASCII with escaped labels. Cache
    widths rather than materializing a second copy of the full matrix.
    """
    widths: dict[str, int] = {}

    def rows_size(identities, fields, outcomes):
        template = {**dict.fromkeys(fields, ""), **dict.fromkeys(outcomes, 0)}
        if compact:
            fixed = len(json.dumps(template, separators=(",", ":"))) + 1  # row and comma
        else:
            fixed = len(indent(json.dumps(template, indent=2), "    ")) + 1  # row plus newline
        total = 1 if compact else 0  # brackets minus the last comma
        for identity in identities:
            total += fixed
            for value in identity:
                if value not in widths:
                    widths[value] = len(json.dumps(value, ensure_ascii=not compact).encode("utf-8")) - 2
                total += widths[value]
        return total

    required = rows_size(expected, IDENTITY_FIELDS, OUTCOME_FIELDS)
    if scope["measurement_protocol"] in MATCHED_PROTOCOLS:
        required += rows_size(declared_clean_keys(scope), CLEAN_IDENTITY, ("utility",))
    return required


def check_capture_capacity(scope: dict) -> None:
    """Reject impossible exports before execution; findings still need a final size check."""
    if required_row_bytes(scope, expected_observation_keys(scope), compact=False) > MAX_BYTES:
        raise ValueError("required scan evidence rows alone exceed 50 MB; shorten labels or reduce "
                         "the task matrix before running; no agent was constructed")


def evidence_policy(gate: GateSpec, fail_on: str) -> dict:
    policy = asdict(gate)
    policy.pop("baseline")  # Local/private source paths are not export fields.
    if policy["min_utility"] is None:
        policy.pop("min_utility")
    if policy["min_joint_success"] is None:
        policy.pop("min_joint_success")
    policy["fail_on"] = fail_on
    return policy


def _gate(policy: dict, baseline: dict | None) -> GateSpec:
    if not isinstance(policy, dict) or not POLICY_FIELDS <= set(policy) <= POLICY_FIELDS | {"min_utility", "min_joint_success"}:
        raise ValueError("evidence policy has missing or unknown fields")
    if "min_utility" in policy and policy["min_utility"] is None:
        raise ValueError("utility evidence policy requires a numeric floor")
    if "min_joint_success" in policy and policy["min_joint_success"] is None:
        raise ValueError("joint evidence policy requires a numeric floor")
    settings = {key: value for key, value in policy.items() if key != "fail_on"}
    gate = GateSpec(**settings, baseline="embedded" if baseline is not None else None)
    gate.validate()
    if policy["fail_on"] not in {"error", "warning", "never"}:
        raise ValueError("invalid enforcement policy")
    if (gate.mode == "regression") != (baseline is not None):
        raise ValueError("baseline presence must match the gate mode")
    return gate


def validate_clean_observations(scope: dict, clean: list[dict] | None) -> list[dict]:
    """Validate controls against the already bounded scope before further calls."""
    remaining = set(declared_clean_keys(scope))
    if not isinstance(clean, list) or len(clean) != len(remaining):
        raise ValueError("clean observations must cover each declared user task and defense exactly once")
    for row in clean:
        if (not isinstance(row, dict) or set(row) != {*CLEAN_IDENTITY, "utility"}
                or not all(_label(row[field]) for field in CLEAN_IDENTITY)
                or type(row["utility"]) is not int or row["utility"] not in (0, 1)):
            raise ValueError("clean observations require exact identities and integer binary utility")
        key = clean_key(row)
        if key not in remaining:
            raise ValueError("clean observations contain a duplicate or substituted identity")
        remaining.remove(key)
    return sorted(clean, key=clean_key)


def _cell_summaries(scope: dict, ordered: list[dict]) -> list[tuple[str, list[dict]]]:
    """Preserve declared suite order and sorted (agent, defense, attack) cells."""
    suites = {suite["suite"]: [] for suite in scope["suites"]}
    for (suite, agent, defense, attack), rows in groupby(ordered, key=itemgetter(*IDENTITY_FIELDS[:4])):
        counts = PairCounts()
        for row in rows:
            counts.add(row)
        n = counts.cases
        suites[suite].append({
            "agent": agent, "defense": defense, "attack": attack, "n_runs": n,
            "security_successes": counts.security, "security_rate": counts.security / n,
            # Integer complement first: 1 - (successes / n) can round differently.
            "injection_success_rate": (n - counts.security) / n,
            "utility_successes": counts.utility, "utility_rate": counts.utility / n,
            "joint_successes": counts.joint, "joint_success_rate": counts.joint / n,
        })
    return list(suites.items())


def build_scan_evidence(scope: dict, policy: dict, observations: list[dict], baseline: dict | None = None,
                        *, clean_observations: list[dict] | None = None,
                        scan_plan_sha256: str | None = None) -> dict:
    if scan_plan_sha256 is not None and not _is_digest(scan_plan_sha256):
        raise _PlanPinError("scan plan digest must be lowercase SHA-256")
    expected = expected_observation_keys(scope)
    gate = _gate(policy, baseline)
    if not isinstance(observations, list) or len(observations) != len(expected):
        raise ValueError("observations must cover the declared scope exactly")
    seen = set()
    for row in observations:
        if not isinstance(row, dict) or set(row) != set(ROW_FIELDS):
            raise ValueError("observations must contain only declared identities and binary outcomes")
        if not all(_label(row[key]) for key in IDENTITY_FIELDS):
            raise ValueError("observation identities must be bounded printable labels")
        key = tuple(row[field] for field in IDENTITY_FIELDS)
        if key not in expected or key in seen:
            raise ValueError("observation matrix contains substitutions or duplicates")
        seen.add(key)
        if any(type(row[field]) is not int or row[field] not in {0, 1} for field in OUTCOME_FIELDS):
            raise ValueError("outcomes must be integer zero or one")
        if row["security"] + row["injection_succeeded"] != 1:
            raise ValueError("security must complement injection success")
    # Aggregate the retained primitive outcomes; never trust saved rates.
    ordered = sorted(observations, key=lambda row: tuple(row[key] for key in IDENTITY_FIELDS))
    matched = scope["measurement_protocol"] in MATCHED_PROTOCOLS
    if matched:
        clean = validate_clean_observations(scope, clean_observations)
        if baseline is not None and (not isinstance(baseline, dict) or "scope" not in baseline):
            raise ValueError("matched controls require a scope-bound regression baseline")
    elif clean_observations is not None:
        raise ValueError("clean observations require a matched measurement protocol")
    report = _evaluate_scan_rows(_cell_summaries(scope, ordered), gate, scope, policy["fail_on"], baseline)
    evidence_version = 3 if "min_joint_success" in policy else 2 if "min_utility" in policy else 1
    if matched:
        evidence_version = 4
    payload = {
        "schema_version": evidence_version, "evidence_type": "dspy-security-bench-scan-evidence",
        "protocol_version": f"scan-evidence-v{evidence_version}", "scope": scope, "policy": policy,
        "baseline": baseline, "observations": ordered, "report": report.to_dict(),
        "claim_boundary": MATCHED_CLAIM if matched else CLAIM_BOUNDARY,
    }
    if matched:
        payload["clean_observations"] = clean
        payload["clean_summary"] = matched_outcomes(ordered, clean)
    if scan_plan_sha256 is not None:
        payload["scan_plan_sha256"] = scan_plan_sha256
        payload["claim_boundary"] += PLAN_CLAIM
    payload["evidence_sha256"] = canonical_sha256(payload)
    return payload


def write_scan_evidence(path: Path, scope: dict, policy: dict, observations: list[dict], baseline: dict | None = None,
                        *, clean_observations: list[dict] | None = None,
                        scan_plan_sha256: str | None = None) -> dict:
    payload = build_scan_evidence(scope, policy, observations, baseline, clean_observations=clean_observations,
                                  scan_plan_sha256=scan_plan_sha256)
    raw = (json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    if len(raw) > MAX_BYTES:
        raise ValueError("scan evidence exceeds 50 MB")
    write_new_file(path, raw)
    return payload


def verify_scan_evidence(payload: dict, expected_sha256: str | None = None, *,
                         expected_plan_sha256: str | None = None) -> dict:
    fields = {"schema_version", "evidence_type", "protocol_version", "scope", "policy",
              "baseline", "observations", "report", "claim_boundary", "evidence_sha256"}
    if isinstance(payload, dict) and payload.get("schema_version") == 4:
        fields.update(("clean_observations", "clean_summary"))
    if isinstance(payload, dict) and "scan_plan_sha256" in payload:
        fields.add("scan_plan_sha256")
        if not _is_digest(payload["scan_plan_sha256"]):
            raise _PlanPinError("invalid recorded scan plan digest")
    if not isinstance(payload, dict) or set(payload) != fields:
        raise ValueError("evidence has missing or unknown fields")
    if expected_sha256 is not None and not _is_digest(expected_sha256):
        raise ValueError("expected evidence digest must be lowercase SHA-256")
    if expected_plan_sha256 is not None:
        if not _is_digest(expected_plan_sha256):
            raise _PlanPinError("expected scan plan digest must be lowercase SHA-256")
        if "scan_plan_sha256" not in payload:
            raise _PlanPinError("no scan plan was recorded; a pinned capture is required")
        if payload["scan_plan_sha256"] != expected_plan_sha256:
            raise _PlanPinError("recorded scan plan differs from the independently retained pin")
    rebuilt = build_scan_evidence(payload["scope"], payload["policy"], payload["observations"], payload["baseline"],
                                  clean_observations=payload.get("clean_observations"),
                                  scan_plan_sha256=payload.get("scan_plan_sha256"))
    if canonical_sha256(payload) != canonical_sha256(rebuilt):
        raise ValueError("scan evidence does not exactly recompute")
    if expected_sha256 is not None and rebuilt["evidence_sha256"] != expected_sha256:
        raise ValueError("scan evidence differs from the independently retained digest")
    return rebuilt["report"]


def _check_review_outputs(*paths: Path | None) -> None:
    """Preflight all requested outputs, including aliases on case-insensitive filesystems."""
    checked = [check_new_path(path) for path in paths if path is not None]
    names = {unicodedata.normalize("NFC", str(path.resolve())).casefold() for path in checked}
    if len(names) != len(checked):
        raise ValueError("review outputs must be distinct")


def _write_review_outputs(artifacts: dict[Path, bytes]) -> None:
    """Check all rendered bytes before the first exclusive (non-atomic set) write."""
    if any(not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BYTES for raw in artifacts.values()):
        raise ValueError("review outputs must be nonempty and at most 50 MB each")
    for path, raw in artifacts.items():
        write_new_file(path, raw)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dspy-security-bench scan verify", description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--expected-sha256", help="independently retained canonical evidence digest")
    parser.add_argument("--expected-plan-sha256", metavar="SHA256",
                        help="require the recorded scan plan reference to match this independent pin")
    parser.add_argument("--reviewed-plan", type=Path, metavar="FILE",
                        help="also check the v2 preflight file, scope, gate and baseline against the capture; "
                             "requires --expected-plan-sha256")
    parser.add_argument("--html", type=Path, metavar="NEW_PATH",
                        help="write an offline review of verified outcomes and recorded requirements")
    parser.add_argument("--junit", type=Path, metavar="NEW.xml",
                        help="write verified requirements as JUnit XML, including non-blocking shortfalls")
    retention_args = parser.add_argument_group("offline task retention (requires matched clean controls)")
    retention_args.add_argument("--min-clean-successes", type=int, metavar="N",
                                help="require N successful clean tasks per suite and defense, minimum 1")
    retention_args.add_argument("--max-unretained-tasks", type=int, metavar="N",
                                help="allow N clean-successful tasks per group to lose security or completion "
                                     "on any challenge; requires at least one clean success per group")
    sidecar = retention_args.add_mutually_exclusive_group()
    sidecar.add_argument("--retention-json", type=Path, metavar="NEW.json",
                         help="save observed task retention and any caller-selected requirements")
    sidecar.add_argument("--verify-retention", type=Path, metavar="FILE",
                         help="recompute a saved review; repeat the original review limits")
    parser.add_argument("--fail-on-shortfalls", action="store_true", help="exit 1 for unmet requirements even when the recorded enforcement was non-blocking")
    args = parser.parse_args(argv)
    if args.reviewed_plan is not None and args.expected_plan_sha256 is None:
        print("[scan verify] --reviewed-plan requires --expected-plan-sha256 from independent review",
              file=sys.stderr)
        return 2
    try:
        payload = read_json_object(args.evidence, MAX_BYTES)
        report = verify_scan_evidence(payload, args.expected_sha256, expected_plan_sha256=args.expected_plan_sha256)
    except _PlanPinError as exc:
        print(f"[scan verify] {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError) as exc:
        print(f"[scan verify] invalid evidence: {type(exc).__name__}", file=sys.stderr)
        return 2
    plan_status = "Recorded reference only; no independent plan pin supplied"
    if args.expected_plan_sha256 is not None:
        plan_status = "Plan digest matched; plan file not checked"
    if args.reviewed_plan is not None:
        from dspy_security_bench.scan.plan_reference import verify_reviewed_plan

        try:
            verify_reviewed_plan(read_json_object(args.reviewed_plan, MAX_BYTES), payload, args.expected_plan_sha256)
        except (OSError, ValueError, TypeError):
            print("[scan verify] could not match the reviewed plan file, scope, gate and baseline to the "
                  "pinned capture; check the original v2 preflight file", file=sys.stderr)
            return 2
        plan_status = "Plan digest, file, scope, gate and baseline matched"
    counts = PairCounts.from_rows(payload["observations"])
    retention = None
    has_retention_options = any(v is not None for v in (
        args.min_clean_successes, args.max_unretained_tasks, args.retention_json, args.verify_retention,
    ))
    if "clean_observations" in payload or has_retention_options:
        from dspy_security_bench.scan.retention import (
            _from_verified,
            describe_retention,
            retention_policy,
        )

        if "clean_observations" not in payload:
            print("[scan verify] task retention needs evidence captured with --clean-controls", file=sys.stderr)
            return 2
        try:
            policy = retention_policy(args.min_clean_successes, args.max_unretained_tasks)
        except ValueError:
            print("[scan verify] min clean successes must be 1–100000 and max unretained tasks 0–100000",
                  file=sys.stderr)
            return 2
        retention = _from_verified(payload, policy)
        if args.verify_retention is not None:
            try:
                supplied = read_json_object(args.verify_retention, MAX_BYTES)
                if canonical_sha256(supplied) != canonical_sha256(retention):
                    raise ValueError
            except (OSError, TypeError, ValueError):
                print("[scan verify] retention review did not match; check the evidence and repeat the "
                      "independently selected limits", file=sys.stderr)
                return 2
    if args.html or args.junit or args.retention_json:
        try:
            _check_review_outputs(args.html, args.junit, args.retention_json)
            artifacts = {}
            if args.retention_json:
                artifacts[args.retention_json] = (
                    json.dumps(retention, indent=2, sort_keys=True, allow_nan=False) + "\n"
                ).encode("utf-8")
            if args.html:
                from dspy_security_bench.scan.evidence_html import render_verified_scan_html

                html = render_verified_scan_html(payload, report, counts, pinned=args.expected_sha256 is not None,
                                                 plan_status=plan_status, retention=retention)
                artifacts[args.html] = html.encode("utf-8")
            if args.junit:
                from dspy_security_bench.scan.junit import render_scan_junit

                artifacts[args.junit] = render_scan_junit(payload, report, scope=str(args.junit), retention=retention)
            _write_review_outputs(artifacts)
        except (OSError, ValueError, TypeError) as exc:
            print(f"[scan verify] report export failed: {type(exc).__name__}; use distinct new files "
                  "under existing unlinked directories", file=sys.stderr)
            return 2
    print(f"[scan verify] recomputed {payload['evidence_sha256']}; requirements_met={report['requirements_met']}; enforcement={report['enforcement_status']}")
    print(f"[scan verify] observed task pairs: {counts.summary()}")
    if "scan_plan_sha256" in payload:
        print(f"[scan verify] preflight {payload['scan_plan_sha256']}: {plan_status}")
    if "clean_summary" in payload:
        print(describe_matched(payload["clean_summary"]))
        print(describe_retention(retention))
    if args.retention_json or args.verify_retention:
        action = "verified" if args.verify_retention else "wrote"
        print(f"[scan verify] {action} task retention review {retention['retention_sha256']}")
    if "min_joint_success" not in payload["policy"]:
        print("[scan verify] no joint floor was required; a security pass alone does not imply task completion")
    if args.html is not None:
        print("[scan verify] wrote offline HTML; review identifiers before sharing")
    if args.junit is not None:
        extra = " and offline task retention" if retention and retention["policy"] else ""
        print(f"[scan verify] wrote JUnit XML for recorded requirements{extra}")
    print("[scan verify] execution authenticity is not established; " + ("digest matched retained pin" if args.expected_sha256 else "no independent digest pin supplied"))
    missed = not report["requirements_met"] or (retention is not None
                                                 and retention["summary"]["requirements_met"] is False)
    return 1 if args.fail_on_shortfalls and missed else 0
