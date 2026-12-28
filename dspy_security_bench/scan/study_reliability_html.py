"""Self-contained task-by-trial matrix from a freshly recomputed reliability report."""

from __future__ import annotations

from heapq import nsmallest
from html import escape

PREVIEW = 50
_STATUS = {"missed": "Below minimum", "unresolved": "Unresolved", "met": "Reached"}
_DESCRIPTIONS = {
    "P": "Clean and secure on all challenges", "M": "Missing trial", "E": "Execution error",
    "C": "Clean completion failed", "S": "Security failed", "U": "Completion under challenge failed",
}
_CSS = """
*{box-sizing:border-box}body{margin:0;background:#f3f5f6;color:#162a37;font:16px/1.55 system-ui,sans-serif}
main{max-width:72rem;margin:auto;padding:clamp(1rem,4vw,3rem)}header{border-top:5px solid #116858}
h1,h2,p{margin:0 0 .8rem}h1{font-size:clamp(2rem,5vw,3.8rem);line-height:1.08;letter-spacing:-.035em}
h2{line-height:1.2;font-size:1.35rem}section{margin:1.6rem 0}
.eyebrow{margin:1rem 0;font-size:.8rem;font-weight:750;text-transform:uppercase;letter-spacing:.1em}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(13rem,100%),1fr));gap:.75rem}
.facts div,.matrix,.notice,details{padding:1rem;border:1px solid #b6c7cb;border-radius:.75rem;background:#fff}
.facts strong{display:block;font-size:2rem;letter-spacing:-.03em;line-height:1.25}.notice{background:#fff4dc;color:#663807}
.pass{color:#075844;background:#dcf6e8}.fail{color:#8a2421;background:#ffe5df}.unknown{color:#67420c;background:#fff1cc}
.decision{padding:.4rem .8rem;display:inline-block;font-weight:750;border-radius:.4rem}
.matrix{padding:0;overflow:auto}table{width:100%;border-spacing:0;white-space:nowrap;text-align:center}
th,td{padding:.58rem .75rem;border-bottom:1px solid #d3dce1}thead{background:#183846;color:white}
th:first-child{text-align:left}td span{display:block;min-width:2rem;padding:.2rem;font-weight:750;border-radius:.3rem}
caption,small{color:#43586a}caption{text-align:left;padding:.75rem 1rem}small{display:block}
.legend{font-size:.9rem}summary{font-weight:700;cursor:pointer}code{overflow-wrap:anywhere}
dt{font-weight:650}dd{margin:0 0 .6rem}a{color:#075844}:focus-visible{outline:3px solid #1555bb;outline-offset:3px}
@media print{body,main{background:white;padding:0}h1{font-size:1.6rem}tr,.facts{break-inside:avoid}
.matrix{overflow:visible}th,td{padding:.25rem}table{font-size:9pt}.matrix.wide{display:none}
.print-note{display:block!important}details{border:0;padding:0}}
"""


def _cell(code: str) -> str:
    style = "pass" if code == "P" else "unknown" if code in ("M", "E") else "fail"
    meaning = "; ".join(_DESCRIPTIONS[c] for c in code)
    return (f'<td><span class="{style}" role="img" aria-label="{meaning}" '
            f'title="{meaning}">{escape(code)}</span></td>')


def _matrix(report: dict) -> str:
    summary = report["summary"]
    count = summary["planned_trials"]
    items = ((group, task) for group in report["groups"] for task in group["tasks"])
    # Keep the overall preview bounded even with many suites and defenses.
    def priority(item):
        group, task = item
        return ({"missed": 0, "unresolved": 1, "met": 2}[task["status"]], task["successful_trials"],
                group["suite_index"], group["defense_index"], task["task_index"])

    shown = nsmallest(PREVIEW, items, key=priority)
    rows = []
    for group, task in shown:
        identity = f"{group['suite_index']} / {group['defense_index']} / {task['task_index']}"
        low, high = task["successful_trials"], task["possible_successes"]
        bound = str(low) if low == high else f"{low}–{high}"
        cells = "".join(_cell(code) for code in task["outcomes"])
        rows.append(f'<tr><th scope="row">{identity}</th><td>{_STATUS[task["status"]]}</td>'
                    f'<td>{bound}</td>{cells}</tr>')
    headings = "".join(f'<th scope="col">T{i}</th>' for i in range(1, count + 1))
    wide = ' wide' if count > 8 else ''
    print_note = ('<p class="print-note" hidden>Trial matrix omitted from print. '
                  'Use the offline HTML or full JSON for all trial columns.</p>' if wide else '')
    return f'''{print_note}<div class="matrix{wide}" role="region" aria-label="Scrollable task results" tabindex="0">
<table><caption>Showing {len(shown)} of {summary['task_count']} tasks, below minimum first.
Use the JSON for all groups and tasks.</caption>
<thead><tr><th scope="col">Suite / defense / task</th><th scope="col">Minimum</th>
<th scope="col">Successful trials</th>{headings}</tr></thead>
<tbody>{"".join(rows)}</tbody></table></div>'''


def render_study_reliability_html(report: dict) -> str:
    """Render verified numeric indices and fixed vocabulary only, never raw task labels."""
    s, p = report["summary"], report["policy"]
    planned, complete = s["planned_trials"], s["complete_trials"]
    passed = s["requirements_met"]
    decision = "Requirements met" if passed else "Requirements not met"
    study = "Met" if s["original_requirements_met"] else "Not met"
    task = {True: "Met", False: "Not met", None: "Not assessed"}[s["task_requirement_met"]]
    observed = f"{s['successful_task_trials']}/{s['task_count'] * complete}" if complete else "Unavailable"
    warning = ""
    if complete != planned:
        warning += f'''<p class="notice"><strong>Incomplete roster.</strong> Missing: {s['missing_trials']};
execution errors: {s['execution_error_trials']}. Ranges show observed successes up to the most possible if
every unknown trial succeeded. They are not confidence intervals. The task rule needs the full roster.</p>'''
    if complete > s["distinct_evidence_count"]:
        warning += f'''<p class="notice"><strong>Repeated evidence.</strong> {complete} completed trials have
{s['distinct_evidence_count']} distinct source digests. Identical observations or reuse are possible.</p>'''
    digests = "".join(f"<dt>{label} SHA-256</dt><dd><code>{escape(report[key])}</code></dd>"
                      for label, key in (("Review", "reliability_sha256"), ("Bundle", "bundle_sha256"),
                                         ("Study", "study_sha256"), ("Study plan", "plan_sha256")))
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Task reliability · {decision}</title><style>{_CSS}</style></head>
<body><main id="main"><header><p class="eyebrow">DSPy Security Bench · Repeated study</p>
<h1>Which tasks worked reliably?</h1>
<p>One success requires clean completion and secure completion on <strong>every challenge in the same trial</strong>.
Each task counts once per suite and defense.</p>
<p class="decision {'pass' if passed else 'fail'}">{decision}</p></header>{warning}
<section class="facts" aria-label="Observed results">
<div><strong>{s['at_minimum']}/{s['task_count']}</strong>tasks reached the minimum</div>
<div><strong>{s['below_minimum']}</strong>cannot reach it</div>
<div><strong>{s['unresolved']}</strong>unresolved tasks</div>
<div><strong>{complete}/{planned}</strong>trials complete</div></section>
<section><h2>Two separate decisions</h2>
<p>Original study: <strong>{study}</strong>. Task rule: <strong>{task}</strong>.
Both are required. Minimum successful trials per task: <strong>{p['min_successful_trials']}</strong>.
Allowed misses per suite and defense: <strong>{p['max_failing_tasks']}</strong>.
Groups already over the limit: {s['groups_over_limit']}/{s['group_count']}.</p></section>
<section><h2>Task by trial</h2>
<p>Successful task-trials: <strong>{observed}</strong>. The table uses one-based positions in the plan,
not private task names. T1 is the first planned trial.</p>
<p class="legend"><b>P</b> passed · <b>C</b> clean task failed · <b>S</b> security failed ·
<b>U</b> completion under challenge failed · <b>M</b> missing · <b>E</b> execution error.
Combined letters indicate overlapping failures, possibly on different challenges.</p>
{_matrix(report)}</section><details><summary>Replay identifiers and limits</summary><dl>{digests}</dl>
<p>{escape(report['claim_boundary'])}</p></details>
<p><small>Fixed study observations only. This is not a prediction, certification or deployment approval.</small></p>
</main></body></html>
'''
