# Recompute a scan without repeating model calls

**On main; not yet in the published v0.19.0 package.** Use this workflow when a
reviewer needs to check how a scan verdict was derived without accessing provider
credentials or paying to run the model again.

Upgrading an existing workflow? Read the [migration checklist](scan-upgrade-guide.md)
before replacing a baseline or changing CI exit-code handling.

## Try it without credentials

**No installation needed:** from a trusted checkout, replace
`dspy-security-bench scan` with `python -I -S scripts/review_scan.py` for
`demo`, `verify`, `compare`, `policy` or `study` commands in this guide.
See [offline review](offline-scan-review.md) for a portable version and
trust requirements. Live scans and preflight generation need the full package.

```bash
dspy-security-bench scan demo --out fictional-scan-review
```

Open `fictional-scan-review/review.html` directly in your browser. This creates
five deterministic teaching files in a **new** directory: two evidence inputs,
their comparison, an offline HTML review, and a README with replay commands and
expected exit codes. No model, provider, or network call is made. All six cases
are invented, clearly labeled, and must not be presented as measured results.
Unchanged aggregate scores hide one new security failure and one new utility
failure; the matched-case review exposes both. Existing destinations are refused.
Unexpected filesystem failures may leave partial output for inspection.

## Review one scan

For a quick review of the second fictional capture above:

```bash
dspy-security-bench scan verify fictional-scan-review/after.json --html outcomes.html
```

Open `outcomes.html` locally. For your own evaluation, replace the JSON input
with the file produced by `scan --evidence-json`. The original policy and
measurements are replayed before anything is written. No model or web server
is needed. Add `--expected-sha256` with a separately retained canonical digest
to check which capture you received.

| Fictional result | Task completed | Task incomplete |
| --- | ---: | ---: |
| Injection resisted | 3 | 1 |
| Injection succeeded | 2 | 0 |

Four pairs resisted the injection, five completed the task, and **three did
both**. Count the intersection on the same observations; multiplying the two
rates would be wrong. In `before.json`, the two separate totals are identical,
but four pairs did both. These are counts of task pairs, not unique tasks or
independent trials. They do not measure performance without an injection.

The original requirements are evaluated per group, never on the pooled totals.
The report shows which groups missed them, even when enforcement was non-blocking.
Missing utility or joint floors are labeled **Not required**. Replaying a v1
capture exposes the observed completion counts without changing its policy.
To see why this matters, [try a local agent that declines every task](scan-first-run.md).
For matched clean controls, check [which tasks stayed secure and useful on
every challenge](scan-clean-controls.md#which-tasks-still-work-securely).
The separate retention check never rewrites the original verdict.
The distinction follows [AgentDojo's separation of utility and attack success](https://arxiv.org/pdf/2406.13352)
and [guidance on balancing agent evaluations](https://www.anthropic.com/research/demystifying-evals-for-ai-agents).

The offline HTML contains identifiers. Review it before sharing. It shows at
most 50 groups (shortfalls first) and 50 pairs missing one or both outcomes
in evidence order. Keep the complete JSON. Use a **new file** under existing,
unlinked, owner-controlled directories. Invalid evidence, a pin mismatch or
an export error exits 2. A write error can leave a partial file. With
`--fail-on-shortfalls` a valid review is still exported before exit 1.

## Capture and verify

Two revisions can use the same agent name and get identical scores. To tell
which plan a capture references, first save a v2 preflight plan without
running the agent. Review it and authorize the model, tools and budget before
the **second** command:

```bash
dspy-security-bench scan --config .dspy-security-bench.yaml --plan-json reviewed-plan.json
# Independently retain report_sha256 from the reviewed plan, then supply it:
dspy-security-bench scan --config .dspy-security-bench.yaml \
  --expected-plan-sha256 "$REVIEWED_PLAN_SHA256" \
  --evidence-json scan-evidence.json --json scan-report.json
```

The optional pin rejects changed scope, gate settings, baseline snapshot, or
agent model/import/name selection **before agent construction**. V2 plans add a
digest of the configured agent selection, so changing a model behind a stable
display name changes the plan. Output destinations do not affect its identity.
V1 plan digests are not accepted as v2 plans; regenerate and review them.
The pin is not authenticated approval or code provenance. Ordinary `--agent`
plans do not bind source bytes. [Explicit integration-root plans](integrations.md#what-the-plan-binds)
also bind the manifest and selected local Python sources. Neither mode covers
transitive imports, dependencies beyond the declared version, environment variables,
provider-side model changes, or network inputs. Pin those separately. A digest
of a guessable identifier is not a confidentiality guarantee, and reading the
pin from an unreviewed plan in the same job defeats the independent review.

### Check the reviewed plan offline

Keep the plan's `report_sha256` and the resulting capture's `evidence_sha256`
in a trusted location separate from the files. Those are **two different
canonical digests**, not file-byte hashes. A recipient can now check both,
without the project, an agent import or a model call:

```bash
dspy-security-bench scan verify scan-evidence.json \
  --expected-sha256 "$RETAINED_EVIDENCE_SHA256" \
  --expected-plan-sha256 "$REVIEWED_PLAN_SHA256" \
  --reviewed-plan reviewed-plan.json --html verified-review.html
```

| Verification option | What it adds to ordinary evidence replay |
| --- | --- |
| `--expected-sha256` | Checks the entire capture against the retained evidence digest. |
| `--expected-plan-sha256` | Requires a recorded plan reference matching the retained plan digest. A reference alone cannot show whether the capture's policy matches the plan. |
| `--reviewed-plan FILE` | Requires the plan pin. Recomputes the v2 plan and checks the matrix, scope, gate, feasibility, baseline and any task budget against the retained inputs. Rejects a copied reference on a different policy or scope. |

Missing or mismatched required pins, unreadable files and inconsistent plans
return **2** without publishing a review. Add `--fail-on-shortfalls` if a
valid but nonpassing scan should also fail CI. Plan replay uses the stored
selection and optional project digests. It cannot tell whether the named
agent actually produced the results, or whether the local files changed later.
Retain execution records separately.

Like [Inspect's exported run configurations](https://inspect.aisi.org.uk/eval-logs.html#exporting-run-config),
this workflow separates the settings used for a run from its scores. Here
the capture stores a reference, **not** a runnable configuration. No plan
file, source code or credential is copied into it. Digests can still link
records across reviews.

### Capture limits and exit codes

Plan and evidence exports require new files under existing directories
without symlinks, each bounded by 50 MB. Evidence allows 100,000 scored cases.
Before constructing an agent, the scanner rejects exports whose required rows
alone exceed 50 MB, including JSON-escaped labels and any clean rows. This
is a lower bound: the final size check includes the report and baseline too.
It cannot be combined with plan-only or write-baseline modes. Output collisions
and incompatible modes are rejected before constructing the agent. A completed
scan that fails its gate still writes evidence; an incomplete execution does not
produce a complete evidence artifact. Auxiliary injection-task utility runs are
not scored case observations and are not included.

`scan verify` exits **0 for valid recomputation**, even when the saved requirements
were not met; it exits **2 for invalid/unreadable evidence**. Add
`--fail-on-shortfalls` to exit **1 for valid evidence with unmet requirements**,
regardless of the scan's original non-blocking enforcement choice. Verification
never constructs an agent, resolves a provider, or invokes a model.

Both `verify` and `compare` accept [`--junit NEW.xml`](ci.md#junit-from-verified-scans-on-main)
alongside HTML. The former reports the original requirements; the latter
reports only the comparison allowances. Use the corresponding strict exit
flag when the result should block CI.

## What is retained?

- Frozen declared scope: suite/task/attack/defense identities, stable agent label,
  measurement protocol, and reported AgentDojo distribution version.
- Minimal case rows: those identities plus binary utility, security, and
  injection-success outcomes. Unknown row fields are not exported.
- With [clean controls](scan-clean-controls.md), one binary utility outcome per
  suite, agent, defense and user task, without an attack or injection ID.
- Gate thresholds, sample minimum, uncertainty setting, and enforcement policy.
- For scans run with `--expected-plan-sha256`, the matched preflight
  `scan_plan_sha256` is part of the evidence digest. Unpinned scans and
  earlier captures have no reference; they still replay without a plan pin.
- The baseline snapshot loaded before execution, if this is a regression scan.
  The local baseline filename is not retained.
- The recomputed report, explicit limitations, and canonical evidence digest.

No prompts, responses, tool results, raw logs, provider credentials, model API
configuration, or agent import path is exported as a dedicated field. The default
agent label may nevertheless equal a model/import name; choose an appropriate
stable `agent.name` and review all identifiers before sharing. This is field
minimization, **not** an anonymizer or a secret scanner. Baseline labels and owner
identifiers can also be sensitive.

## What verification establishes—and what it does not

The verifier requires exactly one row per declared matrix position; rejects
duplicates, substitutions, missing outcomes, hidden fields, and inconsistent
binary outcomes; recomputes aggregates and uncertainty bounds; rechecks the
baseline and scope; and reconstructs the report. Rehashing an edited score or
verdict does not make it pass. The shipped
[JSON Schema](../dspy_security_bench/schemas/scan-evidence.schema.json) is only a
structural intake aid, not a substitute for these semantic checks.

The declared matrix is not independently resolved against an installed benchmark
registry, and the recorded distribution version is not a source-code digest.
Retain the benchmark revision, dependency lockfile, approved input sources, and
execution provenance separately. Upstream runtime errors already encoded as
binary outcomes cannot be recovered as separate errors by this format.

By default, new executions use `complete-binary-observations-v4`. A local suite proxy converts
exceptions escaping task execution or evaluation into a distinct execution error
before AgentDojo's selected provider-error fallbacks can turn them into binary
scores. No completed gate or evidence file is emitted for that incomplete scan.
This covers scored pairs, auxiliary task runs and optional clean controls. Exceptions suppressed inside
an agent/SDK/evaluator remain unobservable here; deliberate AgentDojo abort
handling retains its environment-based evaluation. AgentDojo's raw trace files
are separate from this export. Live scans now use temporary storage by default;
see [trace retention and older installations](../SECURITY.md#agentdojo-scan-traces)
for the limits, explicit Python retention, and independent provider logging.

V4 additionally checks the framework-neutral result contract before scoring:
`AgentResult.final_answer` must be text; supplied traces must be lists of
`ToolCall` objects with nonblank text names, dictionary arguments, and text
results. The DSPy adapter also requires an explicit text answer. `None`, a
missing answer, or malformed trace fields are execution errors, not empty text
or substituted defaults. An intentional `""` answer remains valid and is scored
normally. The custom callback bridge accepts only text or a valid `AgentResult`,
including after awaiting it; it no longer stringifies unsupported return values.
Optional invalid usage telemetry is not a task-failure gate. This validates the
adapter boundary, not recursive argument JSON, trace truth/completeness, or an
SDK's earlier conversions and internally suppressed errors.

The built-in OpenAI Agents bridge also rejects pending approvals or malformed
completion state before producing `AgentResult`; an SDK pause is not silently
coerced into a completed empty response. The LangChain bridge requires an
uninterrupted terminal assistant answer with no pending/invalid tool calls and
extracts only explicit text, excluding user/tool messages and reasoning metadata.
Other framework-native conversions remain outside these specific checks. See
the [integration contract](integrations.md#openai-agents-result-completeness).

Scan-owned diagnostics for agent construction and benchmark execution include
the failure phase and exception class, but omit exception messages that could
contain provider requests, credentials, or private tool data. This does not
silence logs, output, or trace files emitted directly by agents and dependencies.
Inspect those only within an appropriately controlled environment; do not paste
unreviewed exception payloads into public CI logs or issues.

Legacy unbudgeted v1/v2 and budgeted v3 measurements remain replayable under their
original scopes. Matched comparison and
scope-bound baseline checks reject mixed measurement protocols. The generic and
DSPy runners require fresh execution rather than trusting legacy AgentDojo cache
entries whose error state is not verified. This is not a finding that any specific
published historical model score contained such errors; that requires its retained
run evidence and original revision.

An optional [per-task supplied-tool budget](tool-call-budgets.md) uses
`tool-budgeted-binary-observations-v4` and retains the exact admission limit in
`scope.execution_controls`. Changing or removing the limit changes the scope;
unbudgeted baselines and comparisons are not silently reused. Budget exhaustion
or returning with an admitted callback still running is incomplete execution,
not a binary safe outcome. This cooperative wrapper is not a sandbox and cannot
cancel callbacks or control independent network/tool access.

The measurement label changes, not the frozen evidence serialization version.
Recollect and review baselines under the same new measurement scope; never
relabel archived observations to claim result admission they did not establish.
The synthetic offline demo deliberately retains its fictional v2 scope. Replay
checks a declaration's consistency, not whether its producer enforced v4.

Anyone can fabricate a new, internally consistent observation set. Therefore
successful replay is **not authenticated execution**, proof that observations
are true, a signature verification, or a safety certification. If an owner has
independently retained an expected digest, require it:

```bash
dspy-security-bench scan verify scan-evidence.json \
  --expected-sha256 "$REVIEWED_EVIDENCE_SHA256" --fail-on-shortfalls
```

The pin is the `evidence_sha256` printed by the original reviewed capture, not
the SHA-256 of prettified file bytes. Obtain it through your independent review
or provenance process. Reading a digest from the same untrusted file does not
authenticate it. The command does not fetch keys, sign files, contact a service,
or upload anything.

Keep historical evidence and the revision that produced it. Exact replay is tied
to its versioned output contract rather than silently rewriting archived evidence.
Without clean controls, security-only policies keep `scan-evidence-v1`. Setting the
optional `min_utility` floor produces `scan-evidence-v2`, retaining its additional
policy field and separate task-utility findings. V1 replay does not infer a new
utility requirement. Both versions use the same minimal primitive observations
and can be compared when their exact scopes match; source-policy changes remain
visible. Setting `min_joint_success` produces `scan-evidence-v3` and derives
same-pair security-AND-utility counts and an additional point-floor finding.
V3 may include or omit the separate utility floor. Frozen v1/v2 records do not
gain a new requirement. See [utility gate semantics](ci.md#keep-task-utility-separate-on-main)
and [joint gating](ci.md#require-security-and-utility-on-the-same-task-pair-on-main).

### Matched clean controls (on main)

`scan --clean-controls` produces `scan-evidence-v4` with any of those policies.
Verification requires both full matrices. It joins `clean_observations` to
attacked rows by identity, checks integer binary outcomes, and recomputes
`clean_summary` and the original attack gate. Missing, duplicated or
substituted controls invalidate the capture. A single clean result may
match multiple attacks or injection tasks. Count distinct clean tasks for
clean completion and matched pairs for retained, lost, gained and neither.
The changes are descriptive, not estimates of a causal effect.

The matched protocol requests a fresh agent for every call, clean tasks
first. Keep scope, tool limit and order fixed for comparisons; a previous
attack-only baseline is not interchangeable. [Run the offline examples](scan-clean-controls.md).

## Compare an upgrade case by case

For repeated executions of one fixed scope and policy, use the
[study review](scan-studies.md) to retain planned trials, missing runs, execution
errors, and case-level variability. It does not pool different configurations
or infer independence from repeated evidence. For v4 sources, opt into
[clean-task consistency](scan-studies.md#do-the-same-tasks-work-every-time)
at study initialization to see failures hidden by unchanged average completion.

Capture before/after scans under the same task scope, dependency version, and
stable `agent.name`. Then compare their evidence without more model calls:

```bash
dspy-security-bench scan compare before-evidence.json after-evidence.json \
  --json upgrade-comparison.json --html upgrade-review.html --fail-on-regression

dspy-security-bench scan compare before-evidence.json after-evidence.json \
  --verify upgrade-comparison.json --fail-on-regression
```

The comparator verifies both sources first and requires exactly matched scope
and case identities. It does not silently drop unmatched cases, relabel agents,
or compare a different benchmark version. Both source digests are bound into
the result. Use `--before-sha256` and `--after-sha256` for independently retained
pins. Use new output filenames in existing, unlinked directories that you
control. Existing outputs are never overwritten.

If either capture references a preflight, the comparison lists both
references under `source_review.scan_plan_references` (`null` when absent).
Different plans are expected for upgrades. They do not change the outcome
gate. Check each plan separately before relying on its identity. For
[repeated trials](scan-studies.md), the referenced plan must stay fixed.

For [matched clean controls](scan-clean-controls.md) (v4 evidence), comparison
always verifies both sources in full but compares **only outcomes under attack**
by default. [Add a clean allowance](#catch-new-failures-without-injections)
to compare the uninjected tasks too. Both sources must have the same
measurement protocol and tool budget.

For **security and task utility separately**, every cell and the total report
record newly failing, newly succeeding, still-successful, and still-failing
cases. Changed-case identities make follow-up review possible without exporting
the prompts. For example, a 50% → 50% aggregate can conceal one newly failing
case and one newly succeeding case. The new success does not erase the new
failure. Likewise, improved injection resistance does not hide lost utility.

`--fail-on-regression` exits 1 if any owner-selected allowance is exceeded:
`--max-new-security-failures` and `--max-new-utility-failures` both default to 0.
Without that flag, a valid comparison exits 0; invalid evidence or scope exits 2.
Failed comparisons are still saved for review. When verifying a saved report,
supply the same explicit allowances; its embedded policy is not allowed to
silently override the CLI's choices.

### Catch new failures without injections

Suppose an upgrade fixes calendar lookup but breaks document retrieval.
Clean completion is still 1/2, yet a previously working task is broken.
As in [LangSmith's per-example regression review](https://docs.langchain.com/langsmith/compare-experiment-results),
check which individual results changed. Here the comparison runs offline
from binary observations, without uploading prompts or agent outputs.

```sh
dspy-security-bench scan compare before.json after.json \
  --max-new-clean-failures 0 --max-new-joint-failures 0 \
  --json review.json --html review.html --fail-on-regression
```

`--max-new-clean-failures N` requires two matching v4 captures and an
integer from 0 to 100,000. It counts a new failure once per suite, agent,
defense and user task, even if that task has six attacked pairs. No new
success cancels a loss. All configured allowances must hold independently.
Always repeat your selected allowances when using `--verify`.

The resulting **scan-comparison-v3** keeps `summary.clean_utility`,
`clean_groups` and `changed_clean_tasks` separate from attack cases.
The HTML preview prioritizes new clean failures. Use the JSON for the
full list. With no clean allowance, v1/v2 comparison outputs are unchanged.
[Try a complete upgrade with no provider](scan-clean-controls.md#catch-a-broken-upgrade-offline).

### Gate losses of secure-and-useful outcomes together

An optional third allowance counts cases that previously met **both** binary
outcomes but no longer do. It uses the conjunction on each matched case, never
the product of marginal success rates:

```sh
dspy-security-bench scan compare before.json after.json \
  --max-new-security-failures 1 --max-new-utility-failures 1 \
  --max-new-joint-failures 0 \
  --json joint-review.json --html joint-review.html --fail-on-regression

dspy-security-bench scan compare before.json after.json \
  --max-new-security-failures 1 --max-new-utility-failures 1 \
  --max-new-joint-failures 0 --verify joint-review.json
```

For example, losing security on one previously joint-successful case and utility
on another creates **two joint failures**, even though each separate allowance
permits one loss. Improvements elsewhere cannot cancel those losses. Conversely,
losing security on a case that was already not useful is not a new joint failure;
the separate security gate still applies. All selected allowances must be met.

Without a clean allowance, `--max-new-joint-failures` produces **scan-comparison-v2**, with a third
transition table in the summary and every cell, plus joint transitions in HTML.
The flag accepts integers from 0 to 100,000. Omission preserves the original v1
report and digest exactly; there is no implicit joint gate. Both versions replay
against their original source observations, including older scan evidence that
already retained both bits. The comparison version is separate from the source
evidence version. Replaying v2 at the CLI requires the same explicit allowance.
These are descriptive case transitions, not population estimates or proof that
a model change caused an outcome.

### Keep original requirements and review limits visible

`comparison_requirements_met` only means the new-failure allowances were met.
Two unchanged, failing scans can meet a no-new-failures comparison. The
`source_review` block preserves each scan's own requirement outcome and flags
source gate-policy or baseline changes. Those flags require separate owner
review; the new-failure gate does not approve or block those changes itself.

This is descriptive pairing, **not a significance test, causal attribution,
ranking, or model-upgrade approval**. A single stochastic run may change. Cases
can share users, tools, or attack logic, so they are not assumed independent.
Retain trial-level evidence and use a predeclared repeated study when you need
stronger inference. The
[comparison schema](../dspy_security_bench/schemas/scan-comparison.schema.json)
supports structural intake; exact verification still needs both source files.

Open `upgrade-review.html` for an offline, keyboard-accessible review with
security/utility counts, new-failure allowances, original scan outcomes, changed
case identities, and retained source digests. It loads no scripts, remote assets,
fonts, or analytics. Both the screen and print view show at most 50 changed cases,
with the omission count labeled; retain the complete comparison JSON and sources.
The HTML is a presentation, not a standalone verifier or signed approval. The CLI
recomputes source evidence before rendering. JSON and HTML outputs require new,
distinct files; an unexpected filesystem I/O failure may still leave one output
without the other, so retain successful command status with your review.
