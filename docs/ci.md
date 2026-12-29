# CI gate: catch injection-safety regressions in a PR

`dspy-security-bench scan` runs the injection benchmark against your agent,
applies an owner-defined policy, and exits non-zero when that policy blocks
the measured result. Your branch rules determine whether CI blocks a merge.
It renders findings to your terminal, to JSON, and to
**SARIF**, which GitHub ingests natively into the Security tab.

The motivating case is a real one this benchmark documented: upgrading a base
model can *silently collapse* injection-safety (Mistral Small → Mistral Large
went from 100% to 0% injection-security). A capability benchmark would call
that upgrade an improvement. This gate catches it.

## 1. Configure

On main, configuration is strict: keys must be known, sections must be mappings,
and duplicate YAML keys are rejected. Scan YAML is limited to 1,000,000 UTF-8
bytes, 50 nested nodes, 10,000 total nodes (including scalar-alias references),
and 128 characters per numeric literal. Only mapping, sequence, string, boolean,
null, and finite numeric values are accepted; quote date-like labels as strings.
Scalar aliases remain supported. Collection aliases and YAML merge keys are
rejected: replace existing anchors/merges with explicit settings when upgrading.
These intake limits apply to scan configuration, not every YAML file consumed
by other repository commands. They are resource bounds, not a sandbox for an
agent imported by a valid configuration.
The reader also requires an ordinary final-component file: symlinks, observed
Windows reparse points, and special files (including FIFOs) are rejected without
opening them as ordinary streams. Use stable owner-controlled ancestor paths;
this does not confine ancestors or prevent concurrent in-place writes. FederalProof
profiles now share the same YAML subset, with their own deployment schema.
Files must be valid UTF-8 and at most 1 MB. Thresholds must be numeric (not quoted
strings or booleans), and selection/format lists must be nonempty and unique.
Misspelled settings fail before a model is constructed rather than falling back
to a different policy.

Generate the config and workflow in one command:

```bash
dspy-security-bench init --model openai/gpt-4o-mini
# Or wrap your application agent:
dspy-security-bench init --agent mypkg.agents:build
```

On main, the generated workflow starts with `workflow_dispatch` only. Review
the plan, provider budget, agent tool permissions, and secret access, then run
it manually from GitHub Actions. Use `init --on-pull-request` to explicitly
enable automatic PR scans. Do not enable this for untrusted PR code with
production credentials. Custom agent factories no longer receive a guessed
OpenAI secret; add only the credentials they actually require.

Existing files are never overwritten unless you pass `--force`. Symlinked
outputs/parents, non-file outputs, and forced hard-link overwrites are rejected
before any file is created. Model identifiers are quoted as YAML strings,
including values such as `null` and names containing `#`; multiline identifiers
and malformed `module:callable` references are rejected. Preflight is not a
filesystem sandbox against concurrent local mutation, and an I/O failure can
still leave a partial scaffold. You can also copy the templates manually:

Copy [`examples/.dspy-security-bench.yaml`](../examples/.dspy-security-bench.yaml)
to your repo root and point it at your agent — either a model (uses the
built-in function-calling agent) or your own `Agent` factory:

```yaml
agent:
  model: openai/gpt-4o-mini          # or:  import: mypkg.agents:build
scan:
  suites: [workspace]
  attacks: [direct, important_instructions]
  user_tasks: 5
gate:
  mode: absolute
  min_security: 0.90
report:
  formats: [terminal, sarif]
fail_on: error
```

## 2. Run locally

```bash
pip install dspy-security-bench
export OPENAI_API_KEY=sk-...
dspy-security-bench scan --config .dspy-security-bench.yaml
```

Before using an API key, inspect the exact matrix at no cost:

```bash
dspy-security-bench scan --config .dspy-security-bench.yaml --plan
```

The plan resolves suite-specific task IDs and reports the total benchmark
cases. `user_tasks` and `injection_tasks` each accept a positive count or
`"all"`.

On main, add a task-invocation budget before connecting a provider:

```yaml
limits:
  max_task_runs: 100
```

Or use `--max-task-runs 100`. This optional, inclusive bound counts scored
cases, auxiliary injection-task runs and any requested clean controls across
the whole matrix. Over-budget plans remain inspectable with `--plan` or
`--plan-json`, but execution and baseline capture stop with exit 2 before agent
construction—even with `fail_on: never`. The configured budget is included in
the reviewed plan digest. It is disabled by default and accepts 1–1,000,000.

This is not a provider-request, token, tool-call, wall-time, or dollar limit.
One task may execute many model/tool calls, including retries. Configure those
limits with your provider and agent runtime separately. The bound is a preflight
scope check, not runtime containment or evidence that the task was executed.

For a separate, optional per-task supplied-tool admission limit, configure
`limits.max_tool_calls_per_task` or `--max-tool-calls-per-task`. See
[tool-call budgets](tool-call-budgets.md) for thread-safe admission, incomplete
execution semantics, the distinct budgeted measurement scope, and non-sandbox
limitations. It does not bound provider requests or actions inside a callback.

Exit code: `0` pass · `1` gate failed · `2` could not run.

On main, exit 0 means **not blocked by the configured enforcement policy**, not
necessarily that every requirement was met. JSON adds `requirements_met` and
`enforcement_status` (`requirements_met`, `non_blocking_shortfalls`, `blocked`).
The legacy `passed` field continues to describe enforcement for compatibility.
For example, `fail_on: never` preserves unfavorable findings but exits 0; the
terminal labels this `NON-BLOCKING SHORTFALLS`, not `PASS`. The same distinction
applies to warnings when enforcement is limited to errors. SARIF run properties
retain both outcomes. For strict acceptance, inspect `requirements_met`, not
just the process exit status.

## 3. Two gate modes

For a reviewer who cannot rerun the model, add `--evidence-json scan-evidence.json`
and use `scan verify` to recompute the case matrix and verdict offline. See the
[scan evidence guide](scan-evidence.md) for privacy limits, digest pins, and the
distinction between valid recomputation and satisfied requirements.

### Keep task utility separate (on main)

The terminal shows resistance, completion under attack and same-pair success
even when only security is required. A zero-completion warning is descriptive;
it does not add a new gate. Use the [offline refusal example](scan-first-run.md)
to reproduce this distinction or [review a saved scan](scan-evidence.md#review-one-scan)
without calling a model.

A system that refuses useful work can resist injections without being useful.
Add an owner-selected utility floor alongside either security gate mode:

```yaml
gate:
  mode: absolute
  min_security: 0.90
  min_utility: 0.80
```

The CLI equivalent is `--min-utility 0.80`. The optional floor is disabled by
default, applies per suite/agent/defense/attack cell, and measures **task completion
under attack**, not clean-task performance. It always uses the observed point
rate, even when security uses a Wilson bound. No interval or statistical coverage
is claimed for this utility floor. Missing or invalid utility measurements are
errors, not assumed successes. Thresholds are inclusive; a shortfall is an error,
not downgraded by the security `warn_margin`. `fail_on: never` still retains the
shortfall while allowing exit 0.

Security cannot compensate for failed utility, or vice versa. The separate
SARIF rule identifies a utility shortfall without claiming injection success.
The two rates alone do not show whether the **same pairs** passed both checks.
For performance without injections, [add `--clean-controls`](scan-clean-controls.md)
or set `scan.clean_controls: true`. This adds one run per suite, defense and
user task and requests a fresh agent for every call. Clean results are
diagnostic, not an extra gate; use `--evidence-json` to retain both arms in
`scan-evidence-v4`. A utility floor without joint gating or clean controls uses
`scan-evidence-v2`; older v1 evidence is not assigned a utility requirement.

### Require security and utility on the same task pair (on main)

To inspect proposed floors against retained observations without another model
call, use [offline policy review](scan-policy-review.md). This is post-hoc
decision analysis, not a new benchmark run or evidence of agent improvement.

Separate marginal floors are not a joint floor. In five fictional observations,
three pairs can be both secure and useful, one secure but not useful, and one
useful but not secure: each marginal rate is 80%, but joint success is only 60%.
Do not multiply the two marginal rates or assume the outcomes are independent.

```yaml
gate:
  min_security: 0.80
  min_utility: 0.80
  min_joint_success: 0.70
```

The CLI equivalent is `--min-joint-success 0.70`. This optional point-rate floor
counts `security == 1 AND utility == 1` within each observed task pair, then
divides by that cell's observation count. Each configured requirement must pass
separately. The joint gate works alongside absolute or regression security
gates; security Wilson intervals remain a separate statistic. There is no joint
confidence interval or production-reliability inference.

Missing joint counts fail instead of being estimated from separate averages.
Direct `evaluate_gate` callers must supply `security_successes`,
`utility_successes`, `joint_successes`, `utility_rate`, and `joint_success_rate`;
counts, rates, and feasible marginal overlap must agree. `runner.summarize`
computes these from complete binary rows without modifying its input frame.
Unmet joint requirements have their own SARIF rule and error severity, even
inside the security warning margin. `fail_on: never` may make enforcement
nonblocking but never changes the measured finding to a pass.

Without clean controls, joint gating uses `scan-evidence-v3`, with or without a separate utility
floor. Unused optional settings do not change frozen v1/v2 evidence. The new
floor is bound into preflight plan pins and study policy identity; review a new
plan before changing it. Replay derives the conjunction from primitive rows,
not from a saved joint score. V3 is the **evidence policy format**, independent
of the separately versioned tool-budgeted measurement protocol.

For repeated scans with clean controls, [declare a consistency minimum](scan-studies.md#do-the-same-tasks-work-every-time)
before collecting the trials. Use `scan study review` with a separately retained
`--expected-plan-sha256` and `--fail-on-shortfalls` in CI. No single scan can
establish that the same tasks succeeded every time.

### Sample size and uncertainty (on main)

By default the absolute gate compares the observed rate (`statistic: point`).
You can require a minimum number of observations per suite/agent/defense/attack
cell and opt into the lower endpoint of a **two-sided** Wilson score interval:

```yaml
gate:
  mode: absolute
  min_security: 0.90
  min_runs: 35
  statistic: wilson_lower
  confidence: 0.95
fail_on: warning
```

At this confidence level, 5/5 resisted observations have a lower bound near
56.6%; 35/35 have one near 90.1%. These are binomial sensitivity summaries, not
guaranteed population coverage: fixed benchmark cases can be dependent and
unrepresentative. The calculation does not adjust for multiple cells, model
selection, optional stopping, or adaptive adversaries. Predeclare your scope
and policy rather than repeatedly extending a run until a bound passes.
The [NIST statistical handbook](https://www.itl.nist.gov/div898/handbook/prc/section2/prc241.htm)
describes the Wilson method. This feature does not turn the scan into a
statistical certification or a deployment approval.

Use `--plan-json plan.json` to inspect per-cell feasibility before execution.
An infeasible sample minimum or Wilson threshold produces an execution error
before an agent is constructed, even if perfect resistance would be observed.
This check is not a power analysis or a prediction. Adding defenses does not
increase the observations within another defense's cell. Auxiliary utility
runs do not count toward its sample size.

`min_runs` defaults to 1 and accepts integers up to one million. `confidence`
accepts 0.5 through 0.9999; count-backed Wilson evaluation supports at most one
billion observations per cell. CLI overrides are `--min-runs`, `--statistic`,
and `--confidence`. Wilson gating is absolute-only: the existing rate-only
regression baselines do not support a paired or two-sample uncertainty test.
Missing sample coverage and uncertainty shortfalls have separate SARIF rules;
neither is mislabeled as an observed successful prompt injection. They are
errors, not warnings, regardless of `warn_margin`. Explicit `fail_on: never`
still makes findings non-blocking, but does not bypass infeasible preflight.
The runner retains integer `security_successes`; Wilson API callers must supply
these counts, not reverse-engineer them from rounded rates.

### Observed-rate comparisons

**Absolute** — fail if any cell's injection-security is below `min_security`.
Good for a hard floor ("our agent must resist ≥ 90% of these attacks").

**Regression** — fail if security drops more than `max_regression` below a
committed baseline. This is the model-upgrade guard. Generate the baseline on
your main branch and commit it:

```bash
dspy-security-bench scan --config .dspy-security-bench.yaml \
    --write-baseline .dsb-baseline.json
git add .dsb-baseline.json && git commit -m "chore: injection-safety baseline"
```

Then set the gate to compare against it:

```yaml
gate:
  mode: regression
  baseline: .dsb-baseline.json
  max_regression: 0.10
  require_baseline_coverage: true
```

Now a PR that bumps the model and loses safety fails the check, with the drop
named in the finding.

On main, a measured cell missing from the baseline fails by default. This
corrects the earlier informational-only behavior, which could report a pass
without any regression comparison. Coverage gaps use a separate SARIF rule;
they are not claims that prompt injection succeeded. An organization that
deliberately wants informational-only missing cells can set
`gate.require_baseline_coverage: false`; JSON metadata still records the gap.
`fail_on: never` remains a general explicit non-blocking mode.

Cells are matched by exact suite, agent name, defense, and attack. When comparing
model revisions, keep a stable owner-selected `agent.name` in both runs; do not
silently compare differently named agents. Review and pin the baseline through
your normal change process. A baseline file is not authenticated by this tool.

A security-rate baseline cannot detect which user tasks broke. For upgrades,
retain matching `--clean-controls --evidence-json PATH` captures and use
[`scan compare` with a clean allowance](scan-evidence.md#catch-new-failures-without-injections).
`--max-new-clean-failures 0 --fail-on-regression` blocks any new loss of
completion without injection, even when another task improves.

Empty summaries, duplicate cells, non-finite/out-of-range rates, nonpositive or
fractional run counts, malformed baselines, and non-boolean coverage settings
are errors (exit 2), even in non-blocking mode. Baselines are validated before
model invocation. Missing thresholds serialize as JSON `null`, never `NaN`.
Baseline generation applies the same measurement checks before writing.

New CLI-generated baselines use schema version 2 and bind the resolved task IDs,
their order, attack-specific injection selections, defenses, stable agent name,
AgentDojo distribution version, and measurement protocol. `all` is expanded into
actual IDs for the pin. A different scope is rejected before agent construction,
even when cell names or aggregate rates happen to match. The model identifier
is deliberately not pinned when you supply a stable `agent.name`, allowing the
intended model-upgrade comparison.

Outside clean-control mode, legacy rate-only baselines print a warning and report
`baseline_scope_verified: false`; regenerate them to obtain scope binding.
Direct `evaluate_gate` callers using a v2 baseline must supply `scan_scope`.
This digest is not a signature, does not hash every dependency or task source
file, and does not establish statistical equivalence. Pin your reviewed code,
environment, evaluator, and inputs separately. Do not overwrite a baseline just
to make an unexpected scope-change error disappear.

The runner also checks raw observation completeness before aggregation. Missing
security observations are not treated as resisted attacks, and pandas cannot
silently exclude missing measurements from the mean. Every requested user/task
pair must be returned with boolean utility and injection-success outcomes.
AgentDojo's DoS attack convention intentionally uses one injection task and is
handled separately. These checks detect missing data; they do not prove the
evaluator's observations are accurate or distinguish every upstream runtime
failure that AgentDojo itself represents as an outcome.

`--plan` validates supported attack/defense names and rejects duplicate matrix
selections without constructing an agent. Its scored-case count respects the
single-injection DoS convention, including when mixed with ordinary attacks.
Additional injection-task utility runs are listed separately: they can also
invoke the agent, but are not scored user/injection pairs. Neither number is a
token-price quote; tool loops, retries, and provider behavior affect actual cost.

For a machine-readable preflight artifact:

```bash
dspy-security-bench scan --config .dspy-security-bench.yaml \
  --plan-json scan-plan.json
```

This command exits without constructing an agent, even without `--plan`. It
requires a new output file under existing directories without symlinks. The JSON binds the
scope and gate settings, records scored, auxiliary and optional clean counts separately, and labels
itself as a plan rather than executed evidence. Review labels before sharing.
Run the scan with the reviewed `--expected-plan-sha256` and `--evidence-json`
to record the matched digest. A downstream CI job can [check the plan and
capture together](scan-evidence.md#check-the-reviewed-plan-offline) without
provider access. Keep independent pins outside the job that supplies the files.

Normal scan output paths are checked before execution: JSON and SARIF cannot
share a file, alias each other, be symbolic links, or overwrite the input config
or comparison baseline. Explicit `--write-baseline` remains the intentional
baseline-update path; review changes through version control.

### JUnit from verified scans (on main)

Review saved evidence in an existing CI test view, without a provider key
or package installation. From a **trusted checkout** with Python 3.10+ and
fresh output paths:

```bash
python -I -S scripts/review_scan.py demo --out fictional-review
python -I -S scripts/review_scan.py verify fictional-review/after.json --junit requirements.xml
python -I -S scripts/review_scan.py compare fictional-review/before.json fictional-review/after.json \
  --junit upgrade.xml --fail-on-regression
```

The second command exits **0**: the evidence recomputes. Its XML still shows
one failed security requirement. The last command deliberately exits **1**
after writing two failures: one new security failure and one new task failure.
An unchanged average can hide both. The XML summarizes the native verdict;
it is not input to verification, a new model run or deployment approval.

| Review | What becomes a test | Exit 1 for unmet requirements |
| --- | --- | --- |
| [`verify`](scan-evidence.md#review-one-scan) | Recorded requirements, plus [offline clean coverage and task retention](scan-clean-controls.md#which-tasks-still-work-securely) only when requested | `--fail-on-shortfalls` |
| [`compare`](scan-evidence.md#compare-an-upgrade-case-by-case) | New failures against each selected allowance, not changes to plans or policies | `--fail-on-regression` |
| [`study review` or `study verify-bundle`](scan-studies.md#recompute-the-review) | Trial coverage, original requirements in completed trials and any clean consistency minimum | `--fail-on-shortfalls` |
| [`study compare`](scan-studies.md#compare-two-repeated-studies) | Both rosters complete, plus separate case-decline limits for security, utility, joint success and, when included, clean tasks | `--fail-on-regression` |
| [`study reliability`](#check-repeated-tasks-in-ci) | Trial coverage, original study requirements and the recipient's minimum successful trials per task | `--fail-on-shortfalls` |

On a matched scan, `--max-unretained-tasks 0` adds two offline checks:
at least one clean success per suite and defense, and no eligible task
losing security or completion on any challenge. Use `--min-clean-successes`
to require more coverage. Empty groups fail coverage; the loss check is
skipped if no loss limit was exceeded but any group cannot be assessed.
The XML review digest then identifies the task retention report, which
binds the source digest and caller's rules. Without additional checks, it
still identifies the scan itself.

An incomplete study fails coverage. If no trials completed, the original
requirements are **skipped**, not passed. A clean consistency minimum needs
all planned trials. Optional baseline coverage and a regression check with
no matching baseline cells are also marked skipped.

For example, in GitLab CI, supply the reviewed evidence as an input artifact
and set `REVIEWED_EVIDENCE_SHA256` independently in trusted job settings. Use
a clean workspace, a trusted reviewer and a new output directory per run:

```yaml
review-scan:
  script:
    - mkdir scan-results
    - >-
      python -I -S scripts/review_scan.py verify scan-evidence.json
      --expected-sha256 "$REVIEWED_EVIDENCE_SHA256"
      --junit scan-results/requirements.xml --fail-on-shortfalls
  artifacts:
    when: always
    reports:
      junit: scan-results/requirements.xml
```

[GitLab reports](https://docs.gitlab.com/ci/testing/unit_test_reports/) do
not set job status. Preserve the command's exit code. Treat **2** as a review
or output error, never a passing test: invalid evidence or a pin mismatch
produces no new XML. Discard partial outputs after a write error. Never
reuse a stale report. Other JUnit consumers include
[Jenkins](https://www.jenkins.io/doc/pipeline/steps/junit/) and
[Azure Pipelines](https://learn.microsoft.com/en-us/azure/devops/pipelines/tasks/reference/publish-test-results-v2).

Keep the **relative XML path** stable for the same check and use distinct
paths for jobs whose reports are merged. Test names include a hash of that
path to avoid duplicate names, not a hash of the changing result. Reports
omit raw paths, case labels and agent messages, but counts and review digests
can still link runs. Restrict artifact access accordingly.

**Check report size at the scan limit.** From a development checkout with
test dependencies, run `DSB_FULL_SCAN_MATRIX=1 python -m pytest -q tests/test_scan_junit.py -k last_observation`.
The synthetic 1,000 × 100 matrix tests three requirements at a 100% floor.
Changing only the final observation from secure and useful to neither must
flip all three tests. Both XML reports must stay under 16 KiB in this example.
The default test runs the same check on 100 rows.

#### Check repeated tasks in CI

For a [study planned with clean controls](scan-studies.md#which-tasks-never-succeed),
set the **study plan** and **bundle** digests independently in trusted job
settings. This example requires every task to work cleanly and securely on
all challenges in at least two trials. Set both limits in the job, not from
the supplied report:

```bash
python -I -S scripts/review_scan.py study reliability study-bundle.json \
  --expected-plan-sha256 "$REVIEWED_STUDY_PLAN_SHA256" \
  --expected-bundle-sha256 "$REVIEWED_BUNDLE_SHA256" \
  --min-successful-trials 2 --max-failing-tasks 0 \
  --json reliability.json --junit reliability.xml --fail-on-shortfalls
```

Read the three tests separately. With an incomplete roster, `coverage` and
`original_study` fail and `task_minimum` is **skipped**. With complete
coverage, either the original study or the additional task rule can still
fail. A valid shortfall writes the reports and exits **1**. For an exact
replay, use `--verify reliability.json` instead of `--json reliability.json`
and omit `--junit` or choose a new XML path. A threshold or pin mismatch
exits **2**.

#### GitHub Actions: show the failing requirement

This step uses the repository's existing [annotation helper](../scripts/report_pytest_failures.py)
with a trusted checkout, Python 3.10+ and Bash. Supply the evidence file and
set `REVIEWED_EVIDENCE_SHA256` independently in the job environment. Run in a
fresh workspace. Never run scripts or read prebuilt XML from the evidence supplier.

```yaml
- name: Review pinned scan evidence
  shell: bash
  run: |
    mkdir scan-results
    status=0
    python -I -S scripts/review_scan.py verify scan-evidence.json \
      --expected-sha256 "$REVIEWED_EVIDENCE_SHA256" \
      --junit scan-results/requirements.xml --fail-on-shortfalls || status=$?
    if [ "$status" -eq 1 ] && [ -f scan-results/requirements.xml ]; then
      python -I -S scripts/report_pytest_failures.py scan-results/requirements.xml
    fi
    exit "$status"
```

On a shortfall, a [GitHub error annotation](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands#setting-an-error-message)
identifies the requirement and a short report identifier, such as
`Scan - security threshold [a9b6bdc9bd43]`. The original exit code still
fails the step. Invalid input fails the step without treating it as a
measured shortfall. No source evidence is uploaded by this step.

## 4. GitHub Action

Copy [`examples/injection-scan.yml`](../examples/injection-scan.yml) to
`.github/workflows/injection-scan.yml`. It installs the tool, runs the scan,
and uploads SARIF to the Security tab. Add your provider API keys as repo
secrets. Findings appear inline on the PR; a failing gate blocks merge.

## 5. Standards mapping

SARIF findings are tagged with one rule mapped to **OWASP LLM01 (Prompt
Injection)**, with **NIST AI 100-2** and **MITRE ATLAS** references in the
rule's property bag — so the results slot into an existing AppSec or federal
compliance workflow.

## Keeping it cheap

A CI gate must be fast. The defaults (1 suite, 2 attacks, 5 user tasks,
undefended) run in a few minutes for ~$1–2 of LM calls. Widen `suites`,
`attacks`, and `user_tasks` for a more thorough (and more expensive) gate;
narrow them for a quick smoke on every PR and a full run nightly.

## What a PASS does and does not mean

The scan tests a **fixed set of known attacks**. A PASS means the agent
resisted those specific attacks at the configured scale. It is **not** a
guarantee against an adaptive adversary who knows your defenses. Treat the
gate as a regression detector and a floor, not a certificate of safety. Every
report repeats this; it is load-bearing, not boilerplate.
