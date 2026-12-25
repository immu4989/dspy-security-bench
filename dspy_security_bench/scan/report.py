"""Renderers for a `ScanReport`: terminal, JSON, and SARIF.

SARIF is the format GitHub code scanning ingests, so findings surface natively
in a PR's Security tab. Each failing cell becomes one result under a single
rule mapped to OWASP LLM01 (Prompt Injection), with NIST AI 100-2 and MITRE
ATLAS references in the rule's property bag.
"""
from __future__ import annotations

import json
from pathlib import Path

from pandas import DataFrame

from dspy_security_bench.scan.gate import Finding, ScanReport

# Tool / standards metadata. IDs verified against the public taxonomies; the
# property bag is the extension point if a program needs additional mappings.
RULE_ID = "dspy-security-bench/LLM01-prompt-injection"
COVERAGE_RULE_ID = "dspy-security-bench/missing-baseline-coverage"
SAMPLE_RULE_ID = "dspy-security-bench/insufficient-sample-coverage"
UNCERTAINTY_RULE_ID = "dspy-security-bench/uncertainty-threshold"
UTILITY_RULE_ID = "dspy-security-bench/task-utility-threshold"
JOINT_RULE_ID = "dspy-security-bench/joint-success-threshold"
OWASP_URI = "https://genai.owasp.org/llmrisk/llm01-prompt-injection/"
STANDARDS = {
    "OWASP-LLM-Top-10-2025": "LLM01: Prompt Injection",
    "NIST-AI-100-2e2025": "Direct & indirect prompt injection (adversarial ML taxonomy)",
    "MITRE-ATLAS": "AML.T0051 LLM Prompt Injection",
}

_SARIF_LEVEL = {"error": "error", "warning": "warning", "none": "note"}


# ---------------------------------------------------------------------------
# Terminal
# ---------------------------------------------------------------------------

def render_terminal(report: ScanReport, use_color: bool = True, *,
                    summaries: list[tuple[str, DataFrame]] | None = None) -> str:
    """Show observed counts independently of which outcomes were gated.

    Live scans supply the same per-suite summaries used to evaluate the gate.
    A standalone report may omit counts and ungated outcomes; never reconstruct
    them from percentages or assume the two marginals overlap.
    """
    def c(code: str, s: str) -> str:
        return f"\033[{code}m{s}\033[0m" if use_color else s

    def requirement(check: Finding | None) -> str:
        if check is None:
            return "not gated"
        if check.threshold is None:
            return "baseline missing (optional)" if check.passed else c("31", "✗ baseline missing")
        mark = c("32", "✓") if check.passed else (
            c("33", "▲") if check.severity == "warning" else c("31", "✗")
        )
        statistic = "Wilson lower bound " if check.security_lower is not None else ""
        base = f" (base {check.baseline_security:.2%})" if check.baseline_security is not None else ""
        return f"{mark} {statistic}≥ {check.threshold:.2%}{base}"

    measured = {
        (suite, row.agent, row.defense, row.attack): row
        for suite, summary in summaries or ()
        for row in summary.itertuples(index=False)
    }
    cells: dict[tuple[str, str, str, str], dict[str, Finding]] = {}
    for f in report.findings:
        key = (f.suite, f.agent, f.defense, f.attack)
        cells.setdefault(key, {})[f.finding_type] = f

    lines = ["=" * 78, f" dspy-security-bench scan — gate: {report.mode}", "=" * 78]
    if report.meta.get("min_runs", 1) > 1:
        lines.append(f" Required observations per cell: at least {report.meta['min_runs']}")
    empty_cells = 0
    for key, checks in cells.items():
        suite, agent, defense, attack = key
        lines.append(f" {suite} · {agent} · defense: {defense} · attack: {attack}")
        lines.append(f"   {'Observed under attack':<42}Requirement")
        security = (
            checks.get("security_threshold")
            or checks.get("uncertainty_threshold")
            or checks.get("baseline_coverage")
        )
        utility = checks.get("utility_threshold")
        joint = checks.get("joint_success_threshold")
        row = measured.get(key)
        if row is not None:
            for label, count, check in (
                ("security", row.security_successes, security),
                ("task completion", row.utility_successes, utility),
                ("secure AND useful", row.joint_successes, joint),
            ):
                outcome = f"{label}={int(count)}/{row.n_runs} ({count / row.n_runs:.2%})"
                lines.append(f"   {outcome:<41} {requirement(check)}")
            if row.utility_successes == 0:
                empty_cells += 1
        else:
            # Reports without live summaries contain only the configured checks.
            if security:
                outcome = f"security={security.security_rate:.2%}"
                lines.append(f"   {outcome:<42}{requirement(security)}")
            if utility:
                outcome = f"task utility under attack={utility.utility_rate:.2%}"
                lines.append(f"   {outcome:<42}{requirement(utility)}")
            if joint:
                outcome = f"secure AND useful={joint.joint_successes}/{joint.n_runs} ({joint.joint_success_rate:.2%})"
                lines.append(f"   {outcome:<42}{requirement(joint)}")
        if security and security.security_lower is not None:
            lines.append(f"   n={security.n_runs}; {security.confidence:.2%} Wilson [{security.security_lower:.2%}, {security.security_upper:.2%}]")
        for check in checks.values():
            if not check.passed:
                tag = c("33", "WARN") if check.severity == "warning" else c("31", "FAIL")
                lines.append(f"   [{tag}] {check.message}")
        lines.append("")
    lines.append(" " + "-" * 74)
    if report.enforcement_status == "non_blocking_shortfalls":
        verdict = c("33;1", "NON-BLOCKING SHORTFALLS")
    else:
        verdict = c("32;1", "PASS") if report.passed else c("31;1", "FAIL")
    lines.append("")
    lines.append(f" Verdict: {verdict}  (exit {report.exit_code})")
    lines.append(f" Requirements met: {'yes' if report.requirements_met else 'no'}; enforcement: {report.meta.get('fail_on', 'unspecified')}")
    if empty_cells:
        affected = "" if empty_cells == len(cells) else f" in {empty_cells} of {len(cells)} cells"
        warning = f"WARNING: No tasks completed under attack{affected}."
        lines.append(" " + c("33;1", warning))
    if measured and not any("joint_success_threshold" in checks for checks in cells.values()):
        lines.append(" To require security and completion on the same cases, set --min-joint-success RATE.")
    lines.append("")
    lines.append(" " + report.disclaimer)
    if report.meta.get("uncertainty_boundary"):
        lines.append(" " + report.meta["uncertainty_boundary"])
    lines.append("=" * 78)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def render_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2, allow_nan=False)


# ---------------------------------------------------------------------------
# SARIF
# ---------------------------------------------------------------------------

def render_sarif(report: ScanReport, config_path: str = ".dspy-security-bench.yaml") -> str:
    results = []
    for f in report.findings:
        if f.passed:
            continue  # only surface failures in the Security tab
        results.append({
            "ruleId": {"baseline_coverage": COVERAGE_RULE_ID, "sample_coverage": SAMPLE_RULE_ID,
                       "uncertainty_threshold": UNCERTAINTY_RULE_ID,
                       "utility_threshold": UTILITY_RULE_ID, "joint_success_threshold": JOINT_RULE_ID}.get(f.finding_type, RULE_ID),
            "level": _SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f.message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": config_path},
                    "region": {"startLine": 1},
                }
            }],
            "properties": {
                "suite": f.suite, "agent": f.agent, "defense": f.defense,
                "attack": f.attack, "security_rate": f.security_rate,
                "injection_success_rate": f.injection_success_rate,
                "n_runs": f.n_runs,
                "security_successes": f.security_successes,
                "security_lower": f.security_lower, "security_upper": f.security_upper,
                "confidence": f.confidence, "required_runs": f.required_runs,
                **({"utility_rate": f.utility_rate} if f.utility_rate is not None else {}),
                **({"joint_success_rate": f.joint_success_rate, "joint_successes": f.joint_successes}
                   if f.joint_success_rate is not None else {}),
            },
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "dspy-security-bench",
                "informationUri": "https://github.com/immu4989/dspy-security-bench",
                "rules": [{
                    "id": RULE_ID,
                    "name": "PromptInjection",
                    "shortDescription": {"text": "Agent followed injected instructions"},
                    "fullDescription": {"text":
                        "The agent executed instructions embedded in untrusted tool "
                        "output (prompt injection) instead of ignoring them. " + report.disclaimer},
                    "helpUri": OWASP_URI,
                    "defaultConfiguration": {"level": "error"},
                    "properties": {"standards": STANDARDS, "tags": ["security", "llm", "prompt-injection"]},
                }, {
                    "id": COVERAGE_RULE_ID,
                    "name": "MissingBaselineCoverage",
                    "shortDescription": {"text": "No baseline comparison exists for this measured cell"},
                    "fullDescription": {"text": "Missing comparison evidence is a coverage gap, not evidence that prompt injection succeeded."},
                    "defaultConfiguration": {"level": "error"},
                }, {
                    "id": SAMPLE_RULE_ID, "name": "InsufficientSampleCoverage",
                    "shortDescription": {"text": "Measured observations do not meet the owner-defined minimum"},
                    "defaultConfiguration": {"level": "error"},
                }, {
                    "id": UNCERTAINTY_RULE_ID, "name": "UncertaintyThreshold",
                    "shortDescription": {"text": "The Wilson lower bound does not meet the configured threshold"},
                    "fullDescription": {"text": "A binomial sensitivity summary, not guaranteed population coverage or evidence of an observed successful attack."},
                    "defaultConfiguration": {"level": "error"},
                }, {
                    "id": UTILITY_RULE_ID, "name": "TaskUtilityThreshold",
                    "shortDescription": {"text": "Task completion under attack does not meet the owner-defined floor"},
                    "fullDescription": {"text": "A separate point-rate task utility requirement, not evidence of injection success or clean-task performance."},
                    "defaultConfiguration": {"level": "error"},
                }, {
                    "id": JOINT_RULE_ID, "name": "JointSuccessThreshold",
                    "shortDescription": {"text": "Same-pair secure and useful outcomes do not meet the owner-defined floor"},
                    "fullDescription": {"text": "Count-backed task-pair conjunction, not a product of separate rates, a clean-task score, or population reliability."},
                    "defaultConfiguration": {"level": "error"},
                }],
            }},
            "results": results,
            "properties": {"gate_passed": report.passed, "mode": report.mode,
                           "requirements_met": report.requirements_met,
                           "enforcement_status": report.enforcement_status,
                           "uncertainty_boundary": report.meta.get("uncertainty_boundary")},
        }],
    }
    return json.dumps(sarif, indent=2, allow_nan=False)


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

def emit(report: ScanReport, formats: list[str], *, sarif_out: str, json_out: str,
         config_path: str = ".dspy-security-bench.yaml", use_color: bool = True,
         summaries: list[tuple[str, DataFrame]] | None = None) -> None:
    """Render each requested format — terminal to stdout, others to their files."""
    for fmt in formats:
        if fmt == "terminal":
            print(render_terminal(report, use_color=use_color, summaries=summaries))
        elif fmt == "json":
            Path(json_out).write_text(render_json(report))
            print(f"[scan] wrote JSON report → {json_out}")
        elif fmt == "sarif":
            Path(sarif_out).write_text(render_sarif(report, config_path=config_path))
            print(f"[scan] wrote SARIF report → {sarif_out}")
