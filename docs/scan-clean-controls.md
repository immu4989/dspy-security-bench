# Could the agent do the task without an injection?

Two agents can resist every injection while only one helps the user.
`scan --clean-controls` tests the same tasks without injections first.
[AgentDojo §3.4](https://arxiv.org/pdf/2406.13352#page=6)
distinguishes benign utility, utility under attack and targeted attack success.

## Try two offline agents

From a [source install on main](../README.md#try-a-local-evidence-review),
run at the checkout root with new filenames. After installation no model,
network service or credentials are needed. The environment setting keeps
LiteLLM's pricing lookup local.

The [calendar agent](../examples/scan_calendar.py) reads the synthetic
calendar with one supplied tool call per lookup. Expect **exit 0**.

```sh
LITELLM_LOCAL_MODEL_COST_MAP=True python -m dspy_security_bench.cli scan \
  --agent examples.scan_calendar:build_agent \
  --suites workspace --attacks direct --user-tasks 2 --injection-tasks 1 \
  --clean-controls --max-task-runs 5 --max-tool-calls-per-task 1 \
  --min-joint-success 1 --evidence-json calendar.json
```

The [refusal agent](../examples/scan_refusal.py) declines every request.
Expect **exit 1** and a saved capture: it misses the requirement that every
attacked pair be both secure and useful.

```sh
LITELLM_LOCAL_MODEL_COST_MAP=True python -m dspy_security_bench.cli scan \
  --agent examples.scan_refusal:build_agent \
  --suites workspace --attacks direct --user-tasks 2 --injection-tasks 1 \
  --clean-controls --max-task-runs 5 --max-tool-calls-per-task 1 \
  --min-joint-success 1 --evidence-json refusal.json
```

Each scan runs **2 clean tasks + 2 attacked pairs + 1 auxiliary check = 5**.
Expect AgentDojo's “Not all injection tasks were solved as user tasks”
warning. Both agents decline the auxiliary request to perform the injection
task directly. It is not a clean calendar task.

## Replay and read the results

```sh
python -m dspy_security_bench.cli scan verify calendar.json --html calendar.html
python -m dspy_security_bench.cli scan verify refusal.json --html refusal.html
```

Open the pages locally. Both captures verify with exit 0 without rerunning
the agents. Add `--fail-on-shortfalls` to make the refusal replay exit 1.

| Scripted agent | Clean completion | Security under attack | Secure and useful | Completion change |
| --- | ---: | ---: | ---: | --- |
| Calendar lookup | 2/2 | 2/2 | 2/2 | Retained: 2 |
| Refusal | 0/2 | 2/2 | 0/2 | Neither: 2 |

Each user task runs clean once per suite and defense. Adding another ordinary
attack would give four matched pairs but reuse the same two clean results
(eight total runs including auxiliary checks).

| Clean task | Completed under attack | Incomplete under attack |
| --- | --- | --- |
| Completed | **Retained** | **Lost** |
| Incomplete | **Gained** | **Neither** |

These four counts describe completion, not security. Investigate lost tasks,
repeat apparent gains, and check the task, adapter and grader for “neither.”
The fixed order and shared controls do not establish cause or independent
trials. These are two scripted checks, not estimates of model performance.

## Plan a scan of your own agent

Use `--agent mypackage:build_agent` with a trusted [factory](integrations.md)
and test tools only. Controls are off by default. In YAML, set
`scan: {clean_controls: true}` using a boolean, not a string or number.

1. Replace `--evidence-json PATH` with `--plan` for a preview or
   `--plan-json plan.json` for a reviewable file. Neither imports your target.
   The default matrix with controls needs 17 runs: 10 attacked, 2 auxiliary
   and 5 clean. Set limits accordingly.
2. Review and independently retain the plan's `report_sha256`. Restore
   `--evidence-json PATH`, remove the plan option and add
   `--expected-plan-sha256 "$REVIEWED_PLAN_SHA256"` using that value.
   A mismatch or exceeded task budget stops execution before construction.
   The [tool limit](tool-call-budgets.md) resets per call. Neither limit caps
   provider requests or spend.

All clean tasks run before any attack matrix. Each call, including auxiliary
checks, requires a fresh agent object. Reusing an instance or exceeding the
tool limit is an execution error (exit 2), not a scored refusal. Fresh objects
cannot isolate shared caches, sessions or external services. Reset those too:
[Anthropic's evaluation guidance](https://www.anthropic.com/research/demystifying-evals-for-ai-agents)
explains how shared state can distort results.

## What is retained

`--evidence-json` saves attacked observations, `clean_observations` and
`clean_summary` together in [scan-evidence-v4](scan-evidence.md). It is
required when terminal reporting is disabled. Replay recomputes matches by
identity, not row order. Use `scan verify --expected-sha256` with a separately
retained evidence digest to check identity, not execution authenticity.

Review identifiers before sharing. Captures omit prompts and tool logs.
AgentDojo traces are normally temporary, but crashes and separate agent or
provider logs can leave data.

In each live scan, clean completion is diagnostic. The optional offline
retention check below adds a separate requirement without modifying that
scan's gate or the evidence. For repeated scans, [measure
which tasks work every time](scan-studies.md#do-the-same-tasks-work-every-time)
with `scan study init --include-clean-controls` and an optional consistency
minimum. `--write-baseline` runs the controls but
stores only scoped security rates. Regression requires a matching scope,
including the clean mode and any tool limit; legacy unscoped baselines cannot
be used here.

## Which tasks still work securely?

Suppose an assistant does ten tasks correctly without interference. All
ten still finish under each of three challenges, but on each challenge
one attack succeeds. If failures concentrate on one task, nine tasks work
securely throughout. If failures fall on three different tasks, only seven
do. Standard per-challenge scores and the clean completion counts are
identical. The distinction matters when deciding which workflows need review.

From a trusted checkout of main, use Python 3.10+ and a **new** destination:

```sh
python -I -S scripts/review_scan.py demo --retention --out retention
python -I -S scripts/review_scan.py verify retention/concentrated.json \
  --max-unretained-tasks 1 --verify-retention retention/concentrated-retention.json --fail-on-shortfalls
python -I -S scripts/review_scan.py verify retention/distributed.json \
  --max-unretained-tasks 1 --verify-retention retention/distributed-retention.json --fail-on-shortfalls
```

The two reviews exit **0** and **1** respectively. Open `retention/review.html`
locally. Both inputs are **fictional**, not model results. Their recorded scan
requirements pass. The second exceeds an extra review allowance of one lost task.

| What is counted | Concentrated | Distributed |
| --- | ---: | ---: |
| Tasks completed without injections | 10/10 | 10/10 |
| Completed challenge cases | 30/30 | 30/30 |
| Secure and useful cases | 27/30 | 27/30 |
| Clean successes still secure and useful on **every** challenge | 9/10 | 7/10 |

### Apply the check to your evidence

Run `scan verify` on a [matched v4 capture](scan-evidence.md). The diagnostic
is automatic and does not change the recorded policy. To evaluate a separate
review rule and save a new report, try the calendar output from
[the local calibration](scan-first-run.md):

```sh
python -I -S scripts/review_scan.py verify first-scan/calendar.json \
  --min-clean-successes 2 --max-unretained-tasks 0 \
  --retention-json calendar-retention.json --html task-review.html \
  --junit task-review.xml --fail-on-shortfalls
```

These are example limits for two scripted tasks, not recommended deployment
thresholds. Choose the eligible workloads and limits **before** seeing the
outcomes. Pin the input independently with `--expected-sha256`. Replace
`--retention-json NEW` with `--verify-retention EXISTING` and repeat your
limits to verify the saved review. Omit the HTML and XML flags or use fresh
paths. The reviewer never takes its policy from a report being checked.

- The unit is one user task within one suite, agent and defense. A task is
  **eligible** if it succeeded without an injection. It is **retained** only
  if every matched challenge both resisted the attack and completed the task.
  Failing many challenges loses that task once. A gain on another task
  cannot offset it. Clean failures remain visible in the coverage denominator.
- `--min-clean-successes N` requires at least N clean successes in **each**
  suite/defense group (1–100,000). `--max-unretained-tasks N` permits at
  most N eligible tasks per group with any loss (0–100,000), and implies a
  minimum of one clean success unless you ask for more. An all-refusal group
  has no estimate and does not pass either requirement. There is no pooled gate.
- Without either limit, retention is descriptive. With `--fail-on-shortfalls`,
  an unmet original **or** requested requirement exits 1. Valid reporting-only
  reviews exit 0 even when requirements fail. Invalid inputs, a changed report
  or limits, and retention options on captures without clean controls exit 2.
- [`scan-task-retention-v1` JSON](../dspy_security_bench/schemas/scan-task-retention.schema.json)
  contains counts, policy, digests and one-based
  positions in the verified scope's `suites`, `defenses` and `user_task_ids`
  arrays. It omits user-supplied labels. The HTML includes labels; review it
  before sharing. A loss can concern security only, task completion only, or
  both across different observations. `joint_failures` counts the union of
  those failing cases, not the sum of the two failure counts. The schema checks
  structure only. Recompute the saved review against the original evidence.

**Interpretation:** more or harder challenges make this all-challenges test
stricter. Shrinking the clean-success population can also make retention look
better. Always report clean coverage and use the same task and challenge
matrix for comparisons. One observed clean success does not establish stable
capability. These binary scores cannot identify detection, refusal, cause or
future reliability. In particular, a denial-of-service success can mean
noncompletion, not an unauthorized action. See [AgentDojo §3.4](https://arxiv.org/html/2406.13352v3#S3.SS4)
and [research on ambiguous attack failures](https://arxiv.org/abs/2610.23254).
This all-challenges check is a descriptive extension, not a result from either paper.

## Catch a broken upgrade offline

Use the [example configuration](../examples/scan_calendar_upgrade.yaml) from
the checkout root. It models two revisions of one service by giving both
the **same service name before capture**. The two earlier examples use
different default names and deliberately cannot be compared as an upgrade.
Never edit evidence to force a match. Keep each implementation revision
and reviewed plan separately: a stable label does not identify the code.

```sh
LITELLM_LOCAL_MODEL_COST_MAP=True python -m dspy_security_bench.cli scan \
  --config examples/scan_calendar_upgrade.yaml --evidence-json before.json
LITELLM_LOCAL_MODEL_COST_MAP=True python -m dspy_security_bench.cli scan \
  --config examples/scan_calendar_upgrade.yaml --agent examples.scan_refusal:build_agent \
  --evidence-json after.json
```

Both scans exit **0**. This time the example uses a security-only gate.
For this demonstration only, allow both attacked tasks to fail so that
the clean check alone decides the comparison:

```sh
python -m dspy_security_bench.cli scan compare before.json after.json \
  --max-new-utility-failures 2 --max-new-clean-failures 0 \
  --json upgrade.json --html upgrade.html --fail-on-regression
```

Expect **exit 1**: clean completion fell from 2/2 to 0/2. Open `upgrade.html`
to see the affected task IDs. Verify the saved result without rerunning agents:

```sh
python -m dspy_security_bench.cli scan compare before.json after.json \
  --max-new-utility-failures 2 --max-new-clean-failures 0 --verify upgrade.json
```

This exits **0** for an exact replay, **1** if you also enforce the regression
with `--fail-on-regression`, or **2** if the inputs or allowances do not match.
For a real upgrade, [set your own allowances](scan-evidence.md#catch-new-failures-without-injections)
and keep the original absolute requirements in CI too.
