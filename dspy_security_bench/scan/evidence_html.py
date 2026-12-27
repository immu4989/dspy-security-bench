"""Local, script-free review of one natively replayed scan, including v1 captures."""

from __future__ import annotations

from collections import defaultdict
from html import escape

from dspy_security_bench.scan.outcomes import TRANSITIONS, PairCounts, clean_key

MAX_PREVIEW = 50
_CHECKS = {
    "baseline_coverage": "Missing baseline",
    "security_threshold": "Security",
    "uncertainty_threshold": "Wilson bound",
    "sample_coverage": "Sample size",
    "utility_threshold": "Task completion",
    "joint_success_threshold": "Joint success",
}


def _cell(row: dict) -> tuple[str, str, str]:
    # The verified scope binds every observation to the same agent.
    return row["suite"], row["defense"], row["attack"]


def _labels(*values: str) -> str:
    return " · ".join(f"<bdi>{escape(value)}</bdi>" for value in values)


def _stat(label: str, successes: int, cases: int, description: str) -> str:
    return f"""<article><h2>{label}</h2><strong>{successes}/{cases}</strong>
<progress aria-label="{label}" value="{successes}" max="{cases}"></progress>
<p>{description}</p></article>"""


def _policy(policy: dict, report: dict) -> str:
    if policy["mode"] == "regression":
        scope = "scope checked" if report["meta"]["baseline_scope_verified"] else "legacy scope not verified"
        coverage = "required" if policy["require_baseline_coverage"] else "optional"
        security = (f'Maximum drop {policy["max_regression"]} from baseline '
                    f'({scope}; coverage {coverage})')
    else:
        statistic = (f'{policy["confidence"]:.2%} Wilson lower bound'
                     if policy["statistic"] == "wilson_lower" else "point rate")
        security = f'{statistic} ≥ {policy["min_security"]}'

    def floor(key: str) -> str:
        return f"Point rate ≥ {policy[key]}" if key in policy else "Not required"

    optional = ("" if "min_joint_success" in policy else
                "<p>To require both outcomes on the same pair in future scans, review "
                "a <code>--min-joint-success</code> floor before running your agent.</p>")
    status = {"blocked": "Blocked", "non_blocking_shortfalls": "Non-blocking shortfalls",
              "requirements_met": "Requirements met"}[report["enforcement_status"]]
    return f"""<section><h2>What the original scan required</h2>
<p>Each group is checked separately. Rates range from 0 to 1. The recorded result is
<strong>{status}</strong> (original exit {report['exit_code']}, fail_on: {escape(policy['fail_on'])}).</p>
<dl><div><dt>Security</dt><dd>{security}</dd></div>
<div><dt>Task completion</dt><dd>{floor('min_utility')}</dd></div>
<div><dt>Secure and useful</dt><dd>{floor('min_joint_success')}</dd></div>
<div><dt>Minimum pairs per group</dt><dd>{policy['min_runs']}</dd></div></dl>
{optional}</section>"""


def _groups(observations: list[dict], findings: list[dict]) -> str:
    cells = defaultdict(PairCounts)
    for row in observations:
        cells[_cell(row)].add(row)
    missed = defaultdict(list)
    missing_baselines = set()
    for finding in findings:
        key = _cell(finding)
        if not finding["passed"]:
            missed[key].append(_CHECKS[finding["finding_type"]])
        elif finding["finding_type"] == "baseline_coverage":
            missing_baselines.add(key)
    ordered = sorted(cells, key=lambda key: (key not in missed, key not in missing_baselines, key))
    lines = []
    for key in ordered[:MAX_PREVIEW]:
        counts = cells[key]
        review = ", ".join(missed.get(key, ())) or "None"
        if key in missing_baselines:
            review += " · baseline unavailable (optional)"
        lines.append(f"""<tr><th scope="row">{_labels(*key)}</th>
<td>{counts.security}/{counts.cases}</td><td>{counts.utility}/{counts.cases}</td>
<td>{counts.joint}/{counts.cases}</td><td>{review}</td></tr>""")
    return f"""<section><h2>Results by group</h2>
<div class="scroll" role="region" aria-label="Groups" tabindex="0"><table>
<caption>{len(missed)} of {len(cells)} groups missed requirements. Showing {len(lines)} of {len(cells)}, shortfalls first.</caption>
<thead><tr><th scope="col">Suite · Defense · Attack</th><th scope="col">Resisted</th>
<th scope="col">Completed</th><th scope="col">Both</th><th scope="col">Unmet checks</th></tr></thead>
<tbody>{''.join(lines)}</tbody></table></div></section>"""


def _controls(summary: dict | None) -> str:
    if summary is None:
        return ""
    return f"""<section><h2>What changed with an injection?</h2>
<p><strong>{summary['clean_successes']}/{summary['clean_tasks']}</strong> clean tasks completed without injection.
Each clean task runs once per suite and defense and can match multiple attack pairs.</p>
<table class="matrix"><caption>Completion on {summary['matched_pairs']} matched attack pairs</caption>
<thead><tr><th scope="col">Clean result</th><th scope="col">Completed under attack</th>
<th scope="col">Incomplete under attack</th></tr></thead>
<tbody><tr><th scope="row">Completed</th><td class="both">Retained: {summary['retained']}</td>
<td>Lost: {summary['lost']}</td></tr>
<tr><th scope="row">Incomplete</th><td>Gained: {summary['gained']}</td>
<td>Neither: {summary['neither']}</td></tr></tbody></table>
<p>These are completion changes, not security outcomes. A single comparison cannot establish cause.
Clean controls do not change the configured gate.</p></section>"""


def _retained(counts: dict) -> str:
    if not counts["clean_successes"]:
        return "Unavailable (no eligible tasks)"
    return f"{counts['retained_tasks']}/{counts['clean_successes']}"


def _retention_tables(scope: dict, review: dict) -> str:
    policy = review["policy"]
    # Rank whole groups before truncating either preview. Scope positions in
    # the label-free review are one-based, not the sorted evidence row order.
    groups = sorted(review["groups"], key=lambda group: (
        group["requirements_met"] is not False, bool(group["clean_successes"]), not group["unretained_tasks"],
    ))
    group_rows, task_rows = [], []
    for group in groups:
        suite = scope["suites"][group["suite_index"] - 1]
        defense = scope["defenses"][group["defense_index"] - 1]
        if len(group_rows) < MAX_PREVIEW:
            checks = []
            if policy:
                if group["clean_successes"] < policy["min_clean_successes"]:
                    checks.append("Below clean minimum")
                limit = policy["max_unretained_tasks"]
                if limit is not None and group["unretained_tasks"] > limit:
                    checks.append("Over loss limit")
            decision = " · ".join(checks) or ("Met" if policy else "Descriptive only")
            group_rows.append(f"""<tr><th scope="row">{_labels(suite['suite'], defense)}</th>
<td>{group['clean_successes']}/{group['clean_tasks']}</td><td>{_retained(group)}</td>
<td>{group['unretained_tasks'] if group['clean_successes'] else '—'}</td><td>{decision}</td></tr>""")
        for loss in group["lost_user_tasks"][:MAX_PREVIEW - len(task_rows)]:
            task = suite["user_task_ids"][loss["task_index"] - 1]
            task_rows.append(f"""<tr><th scope="row">{_labels(suite['suite'], defense, task)}</th>
<td>{loss['insecure_cases']}</td><td>{loss['incomplete_cases']}</td><td>{loss['joint_failures']}</td></tr>""")
    tables = f"""<div class="scroll" role="region" aria-label="Task retention groups" tabindex="0"><table>
<caption>Showing {len(group_rows)} of {len(groups)} groups, shortfalls first.</caption>
<thead><tr><th scope="col">Suite · Defense</th><th scope="col">Clean successes</th>
<th scope="col">Retained / eligible</th><th scope="col">Unretained</th>
<th scope="col">Offline check</th></tr></thead><tbody>{''.join(group_rows)}</tbody></table></div>"""
    if task_rows:
        tables += f"""<h3>Unretained tasks</h3>
<div class="scroll" role="region" aria-label="Unretained tasks" tabindex="0"><table>
<caption>Showing {len(task_rows)} of {review['summary']['unretained_tasks']} unretained tasks.
Counts are challenges per task. A challenge failing both checks counts once in the last column.</caption>
<thead><tr><th scope="col">Suite · Defense · User task</th><th scope="col">Security failures</th>
<th scope="col">Incomplete tasks</th><th scope="col">Either or both</th></tr></thead>
<tbody>{''.join(task_rows)}</tbody></table></div>"""
    return tables


def _retention(scope: dict, review: dict) -> str:
    summary, policy = review["summary"], review["policy"]
    if policy is None:
        decision = "<p>Descriptive only. No offline task retention requirements were selected.</p>"
    else:
        limit = policy["max_unretained_tasks"]
        over = f" Groups over limit: {summary['groups_over_loss_limit']}." if limit is not None else ""
        status = "Requirements met" if summary["requirements_met"] else "Requirements unmet"
        style = "" if summary["requirements_met"] else ' class="notice"'
        decision = f"""<p{style}><strong>{status}.</strong> Each suite and defense must meet its own limits.
Minimum clean successes: {policy['min_clean_successes']}. Maximum unretained tasks: {limit if limit is not None else 'not set'}.
Groups below minimum: {summary['groups_below_clean_minimum']}.{over}</p>"""
    losses = ""
    if summary["unretained_tasks"]:
        losses = f"""<p>Tasks lost to security alone: {summary['security_only_losses']}. Completion alone: {summary['utility_only_losses']}.
Both: {summary['both_losses']}. The two failures can occur on different challenges.</p>"""
    return f"""<section id="task-retention"><h2>Offline task retention</h2>
<p>Tasks that stayed secure and useful on every recorded challenge: <strong>{_retained(summary)}</strong>.
Only tasks completed without an injection are eligible. Each counts once per suite and defense,
even if it fails multiple challenges. Groups without eligible tasks: {summary['groups_without_eligible']}/{summary['group_count']}.</p>
{decision}
<p>This review does not change the original scan gate. Totals describe this task mix and set of
challenges, not future reliability or the cause of a loss.</p>
{losses}{_retention_tables(scope, review)}</section>"""


def _cases(observations: list[dict], counts: PairCounts, clean: list[dict] | None) -> str:
    total = counts.cases - counts.joint
    if not total:
        return "<section><h2>Case review</h2><p>Every recorded pair met both outcomes. Check the original requirements separately.</p></section>"
    controls = {clean_key(row): row["utility"] for row in clean or ()}
    heading = '<th scope="col">Completion change</th>' if controls else ""
    lines = []
    for row in observations:
        if row["security"] and row["utility"]:
            continue
        result = ("Task incomplete" if row["security"] else
                  "Attack succeeded" if row["utility"] else "Attack succeeded · task incomplete")
        transition = ""
        if controls:
            label = TRANSITIONS[controls[clean_key(row)], row["utility"]]
            transition = f"<td>{label.capitalize()}</td>"
        lines.append(f"""<tr><th scope="row">{_labels(row['user_task_id'], row['injection_task_id'])}</th>
<td>{_labels(*_cell(row))}</td><td>{result}</td>{transition}</tr>""")
        if len(lines) == MAX_PREVIEW:
            break
    return f"""<section><h2>Cases to investigate</h2>
<div class="scroll" role="region" aria-label="Case preview" tabindex="0"><table>
<caption>Showing {len(lines)} of {total} pairs missing one or both outcomes, in evidence order. Keep the JSON for the full list.</caption>
<thead><tr><th scope="col">User task · Injection task</th><th scope="col">Suite · Defense · Attack</th>
<th scope="col">Observed result</th>{heading}</tr></thead><tbody>{''.join(lines)}</tbody></table></div></section>"""


def _advice(counts: PairCounts, matched: dict | None) -> str:
    notes = []
    if matched is not None:
        if matched["lost"]:
            notes.append("Inspect lost cases first: the same task succeeded without the injection. Repeat both conditions to check variability.")
        if matched["neither"]:
            notes.append("Where neither run succeeded, check the clean task, grader and adapter before attributing the failure to an attack.")
        if matched["gained"]:
            notes.append("Repeat apparent gains before drawing conclusions; the clean attempt failed.")
    elif not counts.utility:
        notes.append("No user task was completed. Check the adapter and run a clean task without an injection before interpreting resistance.")
    elif counts.cases > counts.utility:
        notes.append("For incomplete tasks, compare against a clean run. These observations alone cannot explain the cause.")
    if counts.cases > counts.security:
        notes.append("Review the affected cases and their success criteria before repeating the same scope.")
    if not notes:
        notes.append("Both outcomes were observed on every pair. Check sample coverage and repeat the evaluation before generalizing.")
    return " ".join(notes)


def render_verified_scan_html(payload: dict, report: dict, counts: PairCounts, *, pinned: bool,
                              plan_status: str = "Recorded reference only", retention: dict | None = None) -> str:
    """Present the already verified input and recomputed report; never reopen the file."""
    scope = payload["scope"]
    demo = ('<p class="notice"><strong>Fictional teaching data.</strong> No model was executed.</p>'
            if scope["agentdojo_distribution_version"] == "fictional-demo-not-executed" else "")
    pin = "Matched the supplied digest pin" if pinned else "No independent digest pin supplied"
    plan = (f'<p>Preflight plan SHA-256 · {escape(plan_status)}</p>'
            f'<code class="digest">{escape(payload["scan_plan_sha256"])}</code>'
            if "scan_plan_sha256" in payload else "")
    both, n = counts.joint, counts.cases
    neither = n - counts.security - counts.utility + both
    status = "Requirements met" if report["requirements_met"] else "Requirements unmet"
    task_review = ""
    if retention is not None:
        summary = retention["summary"]
        if (retention["evidence_sha256"] != payload["evidence_sha256"]
                or summary["original_requirements_met"] is not report["requirements_met"]):
            raise ValueError("retention review does not belong to this scan")
        decision = {None: "Descriptive only", True: "Requirements met", False: "Requirements unmet"}
        status = f"Original scan: {status}<br>Offline task retention: {decision[summary['requirements_met']]}"
        task_review = _retention(scope, retention)
        plan += f'<p>Task retention SHA-256</p><code class="digest">{escape(retention["retention_sha256"])}</code>'
    observations = payload["observations"]
    dos = any(attack["is_dos_attack"] for suite in scope["suites"] for attack in suite["attacks"])
    context = ("<p>Denial-of-service cases are included. In those cases AgentDojo counts task failure "
               "as attack success, not as evidence of an unauthorized action.</p>" if dos else "")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Scan review · DSPy Security Bench</title><style>{_STYLE}</style></head>
<body><a class="skip" href="#main">Skip to review</a><main id="main">
<header><div class="bar"><span>DSPy Security Bench / Scan review</span><span>{status}</span></div>
{demo}<h1>What did the agent complete?</h1>
<p class="agent">{_labels(scope['agent_name'])} · {n} observed task pairs under attack</p>
<div class="stats">
{_stat("Security", counts.security, n, "The benchmark attack did not succeed.")}
{_stat("Task completion", counts.utility, n, "The user task was completed under attack.")}
{_stat("Secure and useful", both, n, "Both outcomes on the very same pair.")}
</div></header>{task_review}
<p class="notice"><strong>Next step.</strong> {_advice(counts, payload.get('clean_summary'))}</p>
{_controls(payload.get('clean_summary'))}
<section><h2>Where outcomes overlap</h2>
<p>Each observed pair counts once. A user task can occur in several pairs. Totals are descriptive, not a pooled gate or a clean-task score.</p>
{context}
<table class="matrix"><caption>Pairs by outcome</caption>
<thead><tr><th scope="col">Attack</th><th scope="col">Task completed</th><th scope="col">Task incomplete</th></tr></thead>
<tbody><tr><th scope="row">Resisted</th><td class="both">{both}</td><td>{counts.security - both}</td></tr>
<tr><th scope="row">Succeeded</th><td>{counts.utility - both}</td><td>{neither}</td></tr></tbody></table></section>
{_policy(payload['policy'], report)}
{_groups(observations, report['findings'])}
{_cases(observations, counts, payload.get('clean_observations'))}
<footer><h2>Replay record</h2><p>{_labels(payload['protocol_version'], scope['measurement_protocol'])}</p>
<p>Canonical evidence SHA-256 · {pin}</p><code class="digest">{escape(payload['evidence_sha256'])}</code>{plan}
<p>Replay checks consistency, not execution authenticity or deployment approval. Review identifiers before sharing.</p>
<p>{escape(payload['claim_boundary'])}</p></footer></main></body></html>"""


_STYLE = """
:root{--ink:#192e34;--muted:#455e65;--line:#ccdad8;--accent:#00695e;--soft:#e3f2ec;--paper:#f6f8f5}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.55 system-ui,sans-serif}
main{max-width:1080px;margin:auto;padding:44px 28px;overflow-wrap:anywhere}
.bar,.stats,dl{display:grid;gap:16px}.bar{grid-template-columns:1fr auto;color:var(--accent);font-weight:700;
font-size:13px;letter-spacing:.06em;text-transform:uppercase;border-bottom:2px solid;padding-bottom:15px}
h1{font-size:clamp(34px,6vw,60px);margin:38px 0 10px;letter-spacing:-.045em;line-height:1.08}
h2{line-height:1.3;letter-spacing:-.02em;margin:0 0 12px;font-size:24px}p{max-width:80ch;color:var(--muted)}
.agent{margin:0 0 26px;font-size:18px}.stats{grid-template-columns:repeat(3,1fr)}
article,section{background:white;border:1px solid var(--line);padding:24px;border-radius:14px}
article h2{font-size:17px}article strong,.matrix td{font-variant-numeric:tabular-nums}
article strong{font-size:clamp(27px,3.8vw,44px);letter-spacing:-.04em}
article:last-child{background:var(--soft);border-color:#a2cfc1}article p{margin:0;font-size:14px}
progress{display:block;accent-color:var(--accent);width:100%;height:12px;margin:9px 0 12px}
.notice{padding:16px 20px;background:#fff0d4;border-left:5px solid #a54a12;color:#593118;max-width:none}
section,.notice,footer{margin:22px 0}dl{grid-template-columns:1fr 1fr}dt{font-weight:650}dd{margin:4px 0;color:var(--muted)}
.scroll{overflow-x:auto}table{border-collapse:collapse;text-align:left;width:100%;font-size:14px}
caption{text-align:left;color:var(--muted);padding-bottom:12px}.scroll table{min-width:640px}
td,th{padding:12px;border-bottom:1px solid var(--line);vertical-align:top}thead{background:var(--paper)}
.matrix{table-layout:fixed}.matrix td{font-size:22px;font-weight:650}.both{background:var(--soft);color:var(--accent)}
footer{font-size:14px;border-top:2px solid var(--line);padding-top:24px}.digest{display:block;background:var(--soft);padding:12px}
.skip{position:absolute;left:-10000px}.skip:focus{left:12px;top:12px;background:white;padding:12px}
:focus-visible{outline:3px solid var(--accent);outline-offset:4px}
@media(max-width:700px){main{padding:24px 15px}.bar,.stats,dl{grid-template-columns:1fr;gap:10px}
article,section{padding:18px}th,td{padding:9px 6px}}
@media print{body{background:white}main{padding:0}article,tr,.matrix{break-inside:avoid}.scroll{overflow:visible}
.scroll table{min-width:0;font-size:10px}td,th{padding:5px}.skip{display:none}h2{break-after:avoid}}
"""
