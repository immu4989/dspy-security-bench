"""Script-free presentation of a recomputed comparison of two scan studies."""

from __future__ import annotations

from heapq import nsmallest
from html import escape

MAX_PREVIEW_CASES = 50
_ATTACKED = {
    "security": ("Security under attack", "max_security_declines"),
    "utility": ("Task completion under attack", "max_utility_declines"),
    "secure_and_useful": ("Secure and useful together", "max_joint_declines"),
}
_CLEAN = ("Clean task completion", "max_clean_declines")


def _text(value) -> str:
    text = str(value)
    if not text.isprintable():
        # Normal verification rejects control characters in identifiers. Never
        # let an unexpected bidi override change adjacent labels in a review.
        text = "".join(c if c.isprintable() else ascii(c)[1:-1] for c in text)
    return escape(text, quote=True)


def _source(label: str, source: dict, clean: bool) -> str:
    complete, planned = source["complete_trials"], source["planned_trials"]
    distinct = source["distinct_evidence_count"]
    verdict = "Met" if source["study_requirements_met"] else "Unmet"
    floor = source["min_clean_consistency"]
    minimum = "Not required" if floor is None else _text(floor)
    consistency = f"<div><dt>Clean consistency minimum (fraction)</dt><dd>{minimum}</dd></div>" if clean else ""
    repeated = ('<p class="notice">Repeated evidence: some complete trials have identical digests.</p>'
                if distinct < complete else "")
    return f'''<article class="panel"><h3>{label}</h3>
<p class="count">{_text(complete)}/{_text(planned)} <span>trials complete</span></p>
<dl><div><dt>Missing trials</dt><dd>{_text(source['missing_trials'])}</dd></div>
<div><dt>Execution errors</dt><dd>{_text(source['execution_error_trials'])}</dd></div>
<div><dt>Distinct evidence digests</dt><dd>{_text(distinct)}</dd></div>{consistency}
<div><dt>Original study requirements</dt><dd>{verdict}</dd></div></dl>{repeated}</article>'''


def _metric(name: str, axis: dict, allowance: int, trials: int, *, clean: bool) -> str:
    cases = axis["cases"]
    total = cases * trials
    unit = "clean tasks" if clean else "attacked cases"
    declines = axis["declines"]
    exceeded = declines > allowance
    hidden = ('<p class="notice">Unchanged total, but some tasks declined.</p>'
              if declines and axis["before_successes"] == axis["after_successes"] else "")
    return f'''<article class="panel"><h3>{name}</h3>
<p class="count">{_text(axis['before_successes'])}/{_text(total)} → {_text(axis['after_successes'])}/{_text(total)}
<small>Successes before → after · {_text(cases)} {unit} × {_text(trials)} trials</small></p>
<dl><div class="{'bad' if exceeded else 'good'}"><dt>Declines / allowed</dt>
<dd>{_text(declines)} / {_text(allowance)} · {'Exceeded' if exceeded else 'Met'}</dd></div>
<div><dt>Improvements</dt><dd>{_text(axis['improvements'])}</dd></div>
<div><dt>Unchanged counts</dt><dd>{_text(axis['unchanged'])}</dd></div>
<div><dt>No longer perfect across trials</dt><dd>{_text(axis['lost_all_trial_success'])}</dd></div>
<div><dt>Newly perfect across trials</dt><dd>{_text(axis['gained_all_trial_success'])}</dd></div></dl>{hidden}</article>'''


def _cell(before: int, after: int, trials: int) -> str:
    if before > after:
        label = '<strong class="bad">Decline</strong>'
    elif before < after:
        label = '<strong class="good">Improvement</strong>'
    else:
        label = "Unchanged"
    return f"<td>{_text(before)}/{_text(trials)} → {_text(after)}/{_text(trials)}<small>{label}</small></td>"


def _changes(changes: list, trials: int, *, clean: bool) -> str:
    unit = "clean tasks" if clean else "attacked cases"
    if not changes:
        return f"<p>Success counts did not change for any {unit}. Unchanged counts can include failures.</p>"

    def improved_only(row):
        if clean:
            return row["after_utility"] > row["before_utility"]
        return all(row["after"][axis] >= row["before"][axis] for axis in _ATTACKED)

    shown = nsmallest(MAX_PREVIEW_CASES, changes, key=improved_only)
    rows = []
    for row in shown:
        identity = " / ".join(f"<bdi>{_text(row[key])}</bdi>" for key in ("suite", "agent", "defense"))
        cells = (_cell(row["before_utility"], row["after_utility"], trials) if clean else
                 f'<td><bdi>{_text(row["attack"])}</bdi><small><bdi>{_text(row["injection_task_id"])}</bdi></small></td>'
                 + "".join(_cell(row["before"][axis], row["after"][axis], trials) for axis in _ATTACKED))
        rows.append(f'''<tr><th scope="row"><bdi>{_text(row['user_task_id'])}</bdi><small>{identity}</small></th>{cells}</tr>''')
    headings = ("Completion",) if clean else ("Attack / injection task", "Security", "Completion", "Both together")
    columns = "".join(f'<th scope="col">{name}</th>' for name in headings)
    return f'''<div class="table-wrap" role="region" aria-label="Changed {unit}" tabindex="0"><table>
<caption>Showing {len(shown)} of {len(changes)} changed {unit}; {len(changes) - len(shown)} omitted.
Declines first. Successes / trials, before → after. The comparison JSON retains every change.</caption>
<thead><tr><th scope="col">User task · suite / agent / defense</th>{columns}</tr></thead>
<tbody>{''.join(rows)}</tbody></table></div>'''


def _outcomes(report: dict, clean: bool) -> str:
    summary, policy = report["summary"], report["comparison_policy"]
    trials, axes = summary["trials_per_study"], summary["axes"]
    measures = dict(_ATTACKED)
    if clean:
        measures["clean_utility"] = _CLEAN
    if not summary["comparable"]:
        limits = "".join(f"<div><dt>{label}</dt><dd>{_text(policy[key])}</dd></div>"
                         for label, key in measures.values())
        return f'''<section class="panel" aria-labelledby="limits"><h2 id="limits">Decline limits not evaluated</h2>
<p>Both studies need every planned trial. Missing trials and execution errors are not measured outcomes.
No case changes were calculated. Review the incomplete study before comparing.</p>
<dl>{limits}</dl></section>'''
    cards = "".join(_metric(label, axes[axis], policy[key], trials, clean=axis == "clean_utility")
                    for axis, (label, key) in measures.items())
    clean_changes = (f'''<section aria-labelledby="clean"><h2 id="clean">Clean tasks without injection</h2>
<p>Each task counts once per suite, agent, defense and trial, regardless of how many attacks were tested.</p>
{_changes(report['clean_changes'], trials, clean=True)}</section>''' if clean else
                     '<p class="notice">This comparison covers outcomes under attack only. Clean task completion is not compared.</p>')
    return f'''<section aria-labelledby="totals"><h2 id="totals">Success totals and declines by task</h2>
<p>A decline means fewer successes for the same case across the same number of trials.
It counts once per measure, even if several successes were lost. Improvements do not offset declines.</p>
<div class="grid">{cards}</div>
<p>“Both together” requires security and completion on the same case in the same trial.
A perfect record means success in every planned trial.</p></section>
<section aria-labelledby="attacks"><h2 id="attacks">Cases under attack</h2>
{_changes(report['changes'], trials, clean=False)}</section>{clean_changes}'''


def _references(report: dict) -> str:
    review = report["source_review"]
    before, after = review["before"], review["after"]
    notes = []
    if before["plan_sha256"] != after["plan_sha256"]:
        notes.append("The study plan digests differ. Check both plans, including their study identifiers.")
    if not before["scan_plan_sha256"] or not after["scan_plan_sha256"]:
        notes.append("At least one scan plan digest was not recorded. Its identity cannot be compared.")
    elif before["scan_plan_sha256"] != after["scan_plan_sha256"]:
        notes.append("The recorded scan plans differ.")
    for key, label in (("gate_policy_changed", "Original scan policy"), ("baseline_changed", "Baseline"),
                       ("clean_floor_changed", "Clean consistency minimum")):
        if review[key]:
            notes.append(f"{label} changed.")
    signals = f'''<p class="notice">{' '.join(notes)}</p>''' if notes else ""
    fields = (("Bundle", "bundle_sha256"), ("Study", "study_sha256"), ("Study plan", "plan_sha256"),
              ("Scan plan", "scan_plan_sha256"), ("Scan policy", "policy_sha256"), ("Baseline", "baseline_sha256"))
    sources = []
    for name, source in (("Before", before), ("After", after)):
        digests = "".join(f"<p>{title}<code>{_text(source[key] or 'Not recorded')}</code></p>" for title, key in fields)
        sources.append(f"<article><h3>{name}</h3>{digests}</article>")
    return f'''<section class="panel" aria-labelledby="context"><h2 id="context">Plans and evidence</h2>
{signals}<p>Retain both bundles and the comparison JSON. Digests identify content, not who ran the studies.
The comparison does not approve changes to plans, policies or baselines.</p>
<div class="grid">{''.join(sources)}</div><p>Shared scope<code>{_text(report['scope_sha256'])}</code></p>
<p>Comparison<code>{_text(report['comparison_sha256'])}</code></p></section>'''


_STYLE = """
:root{color-scheme:light;--ink:#102e35;--muted:#47616a;--line:#c6d7da;--teal:#076257;--warn:#953019}
*{box-sizing:border-box}body{margin:0;background:#f2f7f5;color:var(--ink);font:16px/1.6 system-ui,-apple-system,sans-serif}
main{max-width:1140px;margin:auto;padding:56px 28px;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}
h1{font-size:clamp(36px,6vw,64px);line-height:1.07;letter-spacing:-.045em;margin:18px 0;max-width:19ch}
h2{font-size:25px;line-height:1.2;letter-spacing:-.02em;margin:0 0 14px}h3{margin:0;font-size:18px;line-height:1.35}
section{margin:34px 0}p{max-width:840px}.eyebrow{font-size:12px;letter-spacing:.14em;text-transform:uppercase;color:var(--teal);font-weight:750}
.lede{font-size:19px;color:var(--muted)}.status{display:inline-block;background:white;border:1px solid currentColor;border-radius:8px;padding:8px 14px;margin:0}
.good,.bad{font-weight:750}.good{color:var(--teal)}.bad{color:var(--warn)}.notice{border-left:4px solid var(--warn);padding-left:16px}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px;margin:18px 0}
.panel,.table-wrap{background:white;border:1px solid var(--line);border-radius:14px}.panel{padding:24px}.panel p:last-child{margin-bottom:0}
.count{font-size:clamp(26px,3vw,36px);font-weight:750;line-height:1.15;margin:18px 0;letter-spacing:-.03em}
.count span{font-size:18px;color:var(--muted);font-weight:500;letter-spacing:0}
small{display:block;margin-top:5px;color:var(--muted);font-size:13px;line-height:1.5;font-weight:400;letter-spacing:0}
dl{margin:0;font-size:15px}dl div{display:flex;justify-content:space-between;gap:14px;padding:8px 0;border-top:1px solid var(--line)}
dd{margin:0;text-align:right;font-weight:700}.table-wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;min-width:670px;font-size:14px}
caption{font-weight:600;text-align:left;padding:16px}th,td{text-align:left;vertical-align:top;border-top:1px solid var(--line);padding:12px 14px}
thead{background:#e6f0ed}tbody th{max-width:240px}td{min-width:112px;max-width:210px}
code{display:block;max-width:100%;background:#edf3f2;padding:8px;font-size:12px}footer{color:var(--muted);font-size:14px}
a{color:var(--teal)}.skip{position:absolute;left:-10000px}.skip:focus{left:12px;top:12px;background:white;padding:12px;z-index:1}
:focus-visible{outline:3px solid var(--teal);outline-offset:4px}
@media(max-width:740px){main{padding:32px 16px}.grid{grid-template-columns:minmax(0,1fr);gap:14px}.panel{padding:18px}}
@media print{body{background:white}main{padding:0;max-width:none}.grid{grid-template-columns:repeat(2,minmax(0,1fr))}
.skip{display:none}.table-wrap{overflow:visible;border:0}table,td{min-width:0}table{font-size:10px}th,td{padding:5px}
tr,article{break-inside:avoid}h2,h3{break-after:avoid}code,small{font-size:9px}.panel{padding:12px}}
"""


def render_study_comparison_html(report: dict) -> str:
    """Render verified report data without running comparisons or loading external assets."""
    summary, review = report["summary"], report["source_review"]
    clean = "max_clean_declines" in report["comparison_policy"]
    met = summary["comparison_requirements_met"]
    status = ("Comparison incomplete" if not summary["comparable"] else
              "Decline allowances met" if met else "Decline allowances exceeded")
    title = "Which tasks changed?"
    if not summary["comparable"]:
        title = "Trial coverage is incomplete."
    elif any(axis["declines"] and axis["before_successes"] == axis["after_successes"]
             for axis in summary["axes"].values()):
        title = "Flat totals can hide declines."
    shared = review["shared_evidence_count"]
    overlap = (f'<p class="notice">Shared evidence: {_text(shared)} distinct '
               f'{"digest appears" if shared == 1 else "digests appear"} in both studies.</p>'
               if shared else "")
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Repeated scan comparison · DSPy Security Bench</title><style>{_STYLE}</style></head>
<body><a class="skip" href="#main">Skip to review</a><main id="main">
<header><div class="eyebrow">DSPy Security Bench · repeated scan comparison</div><h1>{title}</h1>
<p class="lede">Two studies, the same cases, {_text(summary['trials_per_study'])} planned trials each.
We compare success counts by task, not individual trial pairs.</p>
<p class="status {'good' if met else 'bad'}">{status}</p></header>
<section aria-labelledby="coverage"><h2 id="coverage">Coverage and original requirements</h2>
<div class="grid">{_source('Before', review['before'], clean)}{_source('After', review['after'], clean)}</div>
{overlap}<p>Study requirements and comparison limits are separate decisions. Identical evidence may reflect repeated outcomes
or reused sources. Distinct digests do not establish independent execution.</p></section>
{_outcomes(report, clean)}{_references(report)}
<footer><p>{_text(report['claim_boundary'])}</p><p>This offline view is not a verifier or approval.
Recompute the comparison from the retained bundles. Review task identifiers before sharing.</p></footer>
</main></body></html>'''
