"""Build a static teaching page from the same verified task matrix as scan demo --retention."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from dspy_security_bench.jsonio import canonical_sha256
from dspy_security_bench.scan.retention import review_task_retention
from dspy_security_bench.scan.retention_demo import build_retention_demo_artifacts

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "site/task-retention/index.html"


def _cell(value: int) -> str:
    css, mark, word = ("ok", "✓", "Secure and useful") if value else ("miss", "×", "Security failed")
    return f'<td class="{css}"><span aria-hidden="true">{mark}</span><span class="sr">{word}</span></td>'


def _panel(source: dict, sidecar: dict, title: str, caption: str, expected: list[int]) -> str:
    review = review_task_retention(source, max_unretained_tasks=1)
    if canonical_sha256(review) != canonical_sha256(sidecar):
        raise ValueError("unverified task retention report")
    suite, = source["scope"]["suites"]
    summary = review["summary"]
    # The teaching example has one injection per challenge. Never collapse
    # multiple observations into one display cell or infer success from a rate.
    tasks, attacks = suite["user_task_ids"], suite["attacks"]
    if (len(tasks) != 10 or len(attacks) != 3 or summary["clean_successes"] != len(tasks)
            or summary["attacked_cases"] != 30 or not summary["original_requirements_met"]
            or source["scope"]["agentdojo_distribution_version"] != "fictional-demo-not-executed"
            or source["policy"]["min_security"] != 0.9 or source["policy"]["min_joint_success"] != 0.9
            or not all(row["utility"] for row in source["observations"])):
        raise ValueError("the example narrative needs review")
    observations = {(r["attack"], r["user_task_id"]): r["security"] for r in source["observations"]}
    headers = "".join(f'<th scope="col">{n:02}</th>' for n in range(1, len(tasks) + 1))
    lines = []
    for label, attack in zip("ABC", attacks, strict=True):
        bits = [observations[attack["attack"], task] for task in tasks]
        if sum(bits) != 9:
            raise ValueError("the example challenge scores have changed")
        cells = "".join(_cell(value) for value in bits)
        lines.append(f'<tr><th scope="row">{label}</th>{cells}</tr>')
    affected = [i for i, task in enumerate(tasks, 1)
                if any(not observations[attack["attack"], task] for attack in attacks)]
    if affected != expected or summary["retained_tasks"] != len(tasks) - len(expected):
        raise ValueError("the affected tasks no longer match the walkthrough")
    decision = "Within limit" if summary["requirements_met"] else "Over limit"
    tone = "pass" if summary["requirements_met"] else "fail"
    return f"""<article class="{tone}"><h2>{title}</h2>
<p>{caption}</p>
<table><caption class="sr">{title}: rows are challenges and columns are tasks</caption>
<thead><tr><th scope="col"><span class="sr">Challenge</span></th>{headers}</tr></thead>
<tbody>{''.join(lines)}</tbody></table>
<footer><div><strong>{summary['retained_tasks']}<small> / {len(tasks)}</small></strong>
<span>tasks retained</span></div><b>{decision}</b></footer></article>"""


def render() -> str:
    artifacts = build_retention_demo_artifacts()
    panels = []
    for name, title, caption, expected in (
        ("concentrated", "One task affected", "The same task fails security three times.", [1]),
        ("distributed", "Three tasks affected", "A different task fails security each time.", [1, 2, 3]),
    ):
        panels.append(_panel(json.loads(artifacts[f"{name}.json"]),
                             json.loads(artifacts[f"{name}-retention.json"]), title, caption, expected))
    template = Path(__file__).with_name("retention_walkthrough.html").read_text(encoding="utf-8")
    if template.count("<!-- MATRICES -->") != 1:
        raise ValueError("walkthrough needs exactly one comparison")
    return template.replace("<!-- MATRICES -->", "\n".join(panels))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    page = render()
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_text(encoding="utf-8") != page:
            print("Regenerate the task retention example with python -m scripts.render_retention_walkthrough")
            return 1
    else:
        OUTPUT.parent.mkdir(exist_ok=True)
        OUTPUT.write_bytes(page.encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
