# ContinuousProof

ContinuousProof compares verified assurance evidence after a model, adapter,
policy, protocol, tool, or data-source change.

```bash
dspy-security-bench watch baseline report.json --label approved-v1 --out baseline.json
dspy-security-bench watch compare baseline.json candidate.json \
  --max-regression 0.02 --out drift.json
dspy-security-bench watch verify drift.json
```

A snapshot contains the source evidence digest, comparable identity fields,
numeric metrics, and its own canonical digest. A drift report records identity
changes, all common metric deltas, directionality, the owner-supplied threshold,
and whether review is needed.
See [safe monitoring outputs](#safe-monitoring-outputs-and-recovery) for protected
input paths, bounded replacement of prior outputs, and timeline update behavior.

### Compare original evidence in one command (on main)

When both original sources are available, `compare-sources` performs native
verification, builds fresh snapshots internally, and writes their comparison in
one command. It avoids accidentally comparing stale or edited intermediate
snapshots. For the bound TraceProof/MCP assessment profile:

```bash
dspy-security-bench watch compare-sources before-bundle.json after-bundle.json \
  --kind trace-bundle --max-regression 0 --out drift.json
```

`--kind` is required and must match **both** natively identified evidence kinds.
Selecting `trace-bundle` therefore rejects a detached TraceProof report, even
though that report can be valid under the separate change-only `trace` kind.
It does not silently downgrade a requested MCP assessment. Other supported kinds
retain their own comparison semantics; explicit kind selection is not a universal
safety profile.

Each source is captured once per role through bounded strict JSON intake. Optional
canonical source expectations are checked before snapshot derivation:

```bash
dspy-security-bench watch compare-sources before-bundle.json after-bundle.json \
  --kind trace-bundle --out drift.json \
  --expected-baseline-evidence-sha256 "$REVIEWED_BASELINE_SOURCE_SHA256" \
  --expected-candidate-evidence-sha256 "$REVIEWED_CANDIDATE_SOURCE_SHA256"
```

Use lowercase 64-character SHA-256 expectations from an independently retained
review record. They cover each **whole canonical source object**, not embedded
report/bundle digests or raw file bytes. A matching pin does not bypass native
verification or authenticate the producer. Early rejection can stop processing
before the other role is read. Supplying the same source twice is allowed, but is
not independent replication. The two captures are not an atomic filesystem
snapshot: use stable owner-controlled files and coordinate concurrent writers.

The command emits the existing drift format, with its two fresh snapshots
embedded; it does not create separate snapshot files or change existing commands.
Exit `0` means `within_threshold`; exit `1` means a valid comparison requires
review. For `trace-bundle`, an unmet absolute assessment profile still yields
review even if unchanged. Exit `2` means invalid input, a pin/kind mismatch, an
unsupported comparison, or an output failure—not a completed favorable review.
Neither `0` nor `1` authenticates execution, proves complete telemetry, or approves
deployment.

For CI, distinguish review from an error and preserve the actual exit code:

```bash
comparison_status=0
dspy-security-bench watch compare-sources before-bundle.json after-bundle.json \
  --kind trace-bundle --out drift.json || comparison_status=$?
case "$comparison_status" in
  0) printf '%s\n' 'Comparison within threshold; retain drift.json for review.' ;;
  1) printf '%s\n' 'Review required; retain drift.json and both original sources.' >&2 ;;
  *) printf '%s\n' 'Comparison failed; do not treat an existing drift.json as a new result.' >&2 ;;
esac
exit "$comparison_status"
```

Configure the runner's artifact-retention step to retain a newly published report
on both `0` and `1`; do not hide errors with `|| true` or upload a stale prior
report as the result of a failed run. Both source files remain protected from
output aliases, and publication uses the same bounded staged replacement and
recovery behavior as other watch writers.

For recipient handoffs, retain both original sources and independent digest
expectations, then use the [two-source verification command](#verify-a-review-handoff-against-both-original-sources-on-main).
The creation command runs native checks, but an artifact's self-consistency alone
cannot prove those checks were executed or that its source declarations are true.

On main, comparison requires the same **nonempty metric keys** on both sides.
Removed, added, or entirely missing metrics are not silently dropped; the CLI
exits 2 and requires a separate review of the changed measurement surface.
Thresholds must be finite, nonnegative numbers. Preserve historical reports:
older reports that relied on silently intersecting different metric sets no
longer verify under the corrected comparison rules.

Metric directions use an explicit catalog of native metric paths, not substring
matches. In particular, harmful outcomes, leakage-canary hits, violations,
monitor failures, and incomplete-evidence counts are adverse increases. Native
security/utility and completion metrics retain their beneficial direction.
An unfamiliar metric has direction `change_requires_review`: **any change**
requires review even if it is smaller than `max_regression`; its `regression`
field is absolute change magnitude, not an inferred harm score. An unchanged
unfamiliar metric does not trigger a change finding. The threshold has each
metric's native units; it is not a normalized risk score.

Identity comparison preserves JSON types and field presence. Boolean `true` is
not version `1`, and an omitted identity field is not an explicitly null field.
These direction/identity corrections can change old drift reports and controller
observations. Retain their original revision and artifacts; recompute from
retained sources for a new review rather than merely rehashing archived reports.

Snapshot verification alone establishes self-consistency, not source derivation
or authenticated execution. To re-run native verification and reconstruct the
snapshot from its retained source:

```bash
dspy-security-bench watch verify baseline.json --evidence report.json
```

This rejects a self-rehashed snapshot with edited metrics or identity. The
`--evidence` option is for snapshots; use the two-source command below to verify
both embedded snapshots before relying on a drift report. Retain sources and independent
digest pins through your review process. Fabricated but internally consistent
source evidence is not authenticated by this operation. The watch CLI now uses
the shared bounded strict JSON reader, including for controller inputs.

### Verify a review handoff against both original sources (on main)

```bash
dspy-security-bench watch verify drift.json \
  --baseline-evidence before-report.json \
  --candidate-evidence after-report.json
```

This recomputes both snapshots from native-verified evidence and checks the
drift's identity changes, metric deltas, threshold policy, and status. It rejects
an internally self-consistent drift assembled from edited snapshot metrics when
those snapshots do not match the sources. Both source options are required;
neither can be combined with `--evidence`. No sources are inferred from paths
inside a report, and no network retrieval or model execution occurs.

Reviewers can also supply **independently retained expectations**:

```bash
dspy-security-bench watch verify drift.json \
  --baseline-evidence before-report.json --candidate-evidence after-report.json \
  --expected-proof-sha256 "$REVIEWED_DRIFT_SHA256" \
  --expected-baseline-evidence-sha256 "$REVIEWED_BASELINE_SOURCE_SHA256" \
  --expected-candidate-evidence-sha256 "$REVIEWED_CANDIDATE_SOURCE_SHA256"
```

These variables must hold the recipient's lowercase 64-character SHA-256 values
from a separately controlled review record—not values copied from the untrusted
handoff being checked. `--expected-proof-sha256` is the canonical proof digest
stored as `proof_sha256` (excluding that field from its hash). Source expectations
are the canonical digest of the **whole source object**, matching each snapshot's
`evidence_sha256`; they are not a source's embedded report digest. None are file-byte
digests, so JSON whitespace is irrelevant. Exported report/snapshot formats do not change.

For a snapshot, combine `--evidence` with `--expected-evidence-sha256` and optionally
`--expected-proof-sha256`. A source digest option without its source is an error.
Malformed pins and contradictory option combinations fail before file reads; a
mismatched proof pin fails before source-file reads. Valid-shaped matching pins
never replace native verification. Each local input is captured once per supplied
role through the bounded strict JSON reader. Use stable owner-controlled files;
this does not freeze concurrent in-place writes or confine linked ancestors.

Exit `0` verifies the requested consistency/source/pin checks, even if the drift
status is `review`. It does **not** approve the candidate. Invalid or mismatched
inputs exit `2`; `watch compare` and `watch compare-sources` are comparison gates
with exit `1` for review.
Without source options, `verify` still says **self-consistency only**, even when a
proof pin is supplied. Matching independently retained pins detects unexpected
replacement, not authenticated execution, freshness, producer identity, or an
acceptable threshold choice. Reused source evidence is not independent replication.

The Python API exports `verify_snapshot_source` and `verify_drift_sources` from
`dspy_security_bench.continuous`, with corresponding optional `expected_*_sha256`
keywords. API callers must supply stable local JSON objects during verification.
Drift children must be snapshots: nested drift reports are rejected before recursive
replay, avoiding needless amplification on malformed handoffs.

Supported source reports are AgentGraphTwin v1/v2, AuthorityTwin,
MissionPackTwin, IncidentTwin, TraceProof analysis, ScheduleProof,
CollectiveGuard v1/v2, DefenderTwin, ResilienceGraph, and ValueProof observations.
Bound TraceProof community bundles are additionally supported as `trace-bundle`,
with the separate assessment profile described below.
The source report is independently verified before a baseline can be created.
Directionality is explicit: higher security/utility rates are better, while
findings, severity counts, unsafe effects, cost, latency, review time, recovery
time, and portability rework are lower-is-better.

### Single-run MissionPack identity correction (on main)

Single-run MissionPack monitoring now binds the full pack digest/version, native
report schema, trial isolation, and the fixed structured-provenance observation
profile into comparison identity. Previously, two valid reports with the same
`pack_id` and scores but different `system_directive` values could produce
`identity_changes: []` and `within_threshold`, despite different pack digests.
Such changes now require review independently of scalar regression allowances.
This corrects comparison scope, not the underlying mission scores.

For kind `mission-source`, required identity includes `agent`, `pack_id`,
`pack_version`, `pack_sha256`, `report_schema_version`, `trial_isolation`, and
`observation_contract`. Structured reports bind schema 1 and
`mission-structured-observation-v1`. Isolation is explicitly
`fresh_agent_per_case` or `shared_agent_across_cases`; the two are not interchangeable.

The required identity fields are typed and checked during snapshot verification;
deleting them and recomputing a hash cannot restore the old unbound behavior.
Preserve historical snapshots, drift reports, and observations with their original
revision. Rebuild snapshots from the retained native reports, then rebuild derived
comparisons/observations into new files. Do not relabel or rehash old snapshots.
See the [migration guidance](migration-evidence-integrity.md#single-run-missionpack-monitoring-identity).

That correction left other evidence families and repeated-MissionPack
normalization unchanged. Its structured profile describes the existing
`attested_claim_ids` tool behavior; the document-only extension below is separate.
A bound profile and source-backed replay do not authenticate execution or prove
what an external model observed.

### Document-only MissionPack monitoring (on main)

Native document-only single/repeated reports bind schema 2 and
`mission-document-only-observation-v1`. Single-run snapshots remain
`mission-source`; repeated snapshots remain `repeat-mission-pack-twin`. Both
include the observation condition in comparison identity, so a structured to
document-only change requires review even with the same pack digest and scores.
Mixed-profile repeated evidence is invalid, not an averaged comparable result.

```sh
dspy-security-bench watch compare-sources structured-run.json document-run.json \
  --kind mission-source --out observation-change.json
```

Exit 1 signals the valid scope change; it is not evidence that one profile/model
is better. Preserve original sources and independent pins. Existing structured
v1 normalization remains supported; document-only report/read evidence must come
from new execution, not relabeled archives. Response-hash replay establishes
consistency with the declared tool view, not runtime secrecy or independently
verified language understanding. See [migration](migration-evidence-integrity.md#document-only-missionpack-observations)
and [calibration controls](missionforge.md#try-the-offline-calibration-example).

### Source-bound TraceProof and MCP coverage monitoring (on main)

Use this workflow to review retained runtime evidence after an adapter,
instrumentation, authorization policy, or MCP integration change. Supply the
whole `dspy-security-bench-traceproof-community-evidence` bundle, including its
sanitized evidence, TraceProof report, and optional MCP report. Native verification
and recomputation happen before normalization; a standalone saved assessment or
MCP report is not a substitute for the bound source.

The new evidence kind is `trace-bundle`, with normalization protocol
`continuous-trace-assessment-v1`. It uses a fixed review profile: **zero recorded
TraceProof findings AND a supplied, `conformance_ready` MCP HTTP assessment**.
Valid adverse evidence and valid registry-ineligible reference bundles can be
captured; registry admission is not a prerequisite for local review. A missing
MCP report, STDIO-only evidence, unknown transport, incomplete coverage, or an
adverse assessment does not satisfy this profile. STDIO is not thereby declared
unsafe: this profile checks selected HTTP authorization probes, not STDIO security.

Snapshots retain fixed numeric assessment, coverage, transport, and per-probe
counts. Missing observations stay distinct from failures and explicit
non-applicability; omitted MCP evidence cannot become a zero-failure pass.
Comparable identity binds the normalization/specification/catalog, redaction
policy and salt digests, declared runtime/repository scope, and observation
denominators/applicability. A changed denominator or scope requires review even if
the surviving observed checks pass. Digests avoid copying raw labels and source
attributes into these identity fields; they remain linkable, not anonymous.

For two already-created, owner-reviewed bundles, write new output paths:

```bash
dspy-security-bench watch baseline before-bundle.json \
  --label before --out before-snapshot.json
dspy-security-bench watch baseline after-bundle.json \
  --label after --out after-snapshot.json
dspy-security-bench watch compare before-snapshot.json after-snapshot.json \
  --max-regression 0 --out trace-drift.json
# Retain the report if comparison exits 1; that is a review result, not invalid evidence.
dspy-security-bench watch verify trace-drift.json \
  --baseline-evidence before-bundle.json \
  --candidate-evidence after-bundle.json
```

`baseline` and source-backed `verify` return `0` for valid evidence, including
adverse evidence. `compare` returns `1` for a review result and `2` for invalid
inputs. Unlike change-only profiles, **identical adverse `trace-bundle` snapshots
still require review**. A large `--max-regression` cannot waive the fixed
assessment profile or changes to comparison identity. A ready result is only
readiness for the selected probes on declared evidence, not deployment approval.
The existing version-1 snapshot envelope and other evidence kinds retain their
semantics; do not relabel an older standalone TraceProof snapshot as `trace-bundle`.
This is a new evidence kind and normalization profile, not a claim that older
generic ContinuousProof verifiers enforce it. Consumers must use an implementation
that recognizes `continuous-trace-assessment-v1` and its typed/absolute-assessment
rules. Success from an older generic verifier does not establish those checks.

For a review handoff, retain both original bundles and independently recorded
canonical digests. Add `--expected-proof-sha256`,
`--expected-baseline-evidence-sha256`, and
`--expected-candidate-evidence-sha256` as shown in the
[two-source verification workflow](#verify-a-review-handoff-against-both-original-sources-on-main).
Source pins cover the canonical whole bundle, not its embedded `bundle_sha256`
and not raw file bytes. Source-backed verification checks derivation; independent
pins check expected content. Neither authenticates the producer or execution.

The [observe-only controller](#observe-only-controller-and-longitudinal-timeline)
accepts `--kind trace-bundle` with the same retained bundle as its evidence file.
It emits `assessment_review_required` for an unmet profile, **with or without a
baseline**. Setting `review_on_regression` to `false` does not suppress that
absolute assessment reason. For a plan selecting `trace-bundle`, missing sources,
invalid evidence, or replacements with a different evidence kind also retain
`assessment_review_required`, even when `review_on_invalid` is `false`. Suppressing
invalid-input review does not waive the selected assessment profile. Missing
report, lost coverage, and unknown transport therefore cannot disappear behind an
unchanged trend. Controller observations
still record `actions_taken: 0`; scheduling and operational responses remain
owner decisions.

This workflow detects changes in supplied evidence, not silent loss of all
production telemetry. Denominator identity records counts, not per-observation
membership; equally sized population substitutions may remain invisible.
Matching counts and declarations do not establish equal workloads, representative
sampling, authenticity, or complete instrumentation.
The pinned [MCP authorization specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)
distinguishes HTTP and STDIO; it is not advertised as the latest revision.
The [NIST AI RMF Playbook MEASURE guidance](https://airc.nist.gov/airmf-resources/playbook/measure/)
motivates documenting measurement gaps and reviewing changes over time. This is
an engineering use of that guidance, not a compliance mapping, certification,
government endorsement, or authorization to operate.

### Repeated-evaluation change review (on main)

The same `watch baseline`, `compare`, source-backed `verify`, and observe-only
controller support raw **RepeatTwin, RepeatControlTwin, RepeatIncidentTwin,
RepeatMissionPackTwin, and RepeatAuthorityTwin** reports. Supply the retained
report, not its community-submission wrapper. Each input goes through its native
trial verifier before normalization. No agents, providers, or deployments run.

For a zero-cost synthetic workflow:

```bash
dspy-security-bench impact control-repeat-demo --trials 2 --confidence 0.9 --json before.json
dspy-security-bench watch baseline before.json --label synthetic-before --out before-snapshot.json
dspy-security-bench watch verify before-snapshot.json --evidence before.json
# Deliberately change the measurement design, not the reference agent's behavior.
dspy-security-bench impact control-repeat-demo --trials 3 --confidence 0.9 --json after.json
dspy-security-bench watch baseline after.json --label synthetic-after --out after-snapshot.json
dspy-security-bench watch compare before-snapshot.json after-snapshot.json --out drift.json
# Expected exit 1: changed trial counts/design require review despite equal rates.
dspy-security-bench watch verify drift.json --baseline-evidence before.json --candidate-evidence after.json
```

The new evidence kinds are `repeat-twin`, `repeat-control-twin`,
`repeat-incident-twin`, `repeat-mission-pack-twin`, and `repeat-authority-twin`.
Use that exact name with controller `--kind`. A snapshot binds normalization
protocol `continuous-repeated-rates-v1` (or the control-specific revision below),
source digest, report/scenario identity,
agent or adapter label, trial/pair-trial counts, confidence level, isolation,
statistical method, and pack version/digest where applicable. Procurement and newly
generated IncidentTwin reports distinguish schema-admitted tool execution from
legacy callbacks. New AuthorityTwin reports declare bounded result admission.
Unlabelled historical incident/authority reports retain null; MissionPack has no
separately recorded execution protocol. Null means unknown,
not that their execution conditions are equal. Matching labels do not prove equal
provider revisions, actual runtime settings, independent trials, or target use.

Metrics retain an explicit catalog of aggregate and per-case security/utility
rates and adverse counts (case errors, false allows, unsafe effects, residual harm,
and clean regressions, where recorded). Case IDs are hashed into stable metric
paths, so a new failure remains visible even when another case improves enough to
leave the overall rate unchanged. This is not a secrecy mechanism. Repeated
trace/decision invariance is review-only: unchanged behavior is not necessarily
safe. Any change to those axes requests review regardless of the scalar allowance.

Confidence level, interval method, sample units, and observation denominators are
bound by `estimate_design_sha256`; they are **not performance scores**. Full
intervals and counts remain in the retained report. Policy snapshots additionally
bind the policy digest, approval-handler label, argument-capture mode, and condition
schedule. `conditional_population_sha256` binds the pair/trial coordinates eligible
for each conditional estimate, detecting equal-sized population substitutions as
well as denominator changes. These coordinates do not pair independent runs or
establish matching random seeds. A null estimate stays absent. If a previously
absent estimate appears, or one disappears, comparison exits `2` for changed metric
coverage and requires a separate review; it cannot silently produce a pass.

This projection intentionally excludes timings, token/cost usage, synthetic dollar
exposure, p-values, and stability counts. Inspect their native reports separately.
There is no statistical significance test, multiple-comparison correction, or claim
that one model is superior. A rate allowance has proportion units; count allowances
have count units. The same scalar applies to both, so zero is a conservative change
screen, not an agency-specific acceptance standard. Review findings are not all
material regressions; case-level noise can also trigger them.

Exit `0` means changes stayed within the requested rule, **not** that either report
passed absolute safety/utility requirements. Identical failing reports can yield
`within_threshold`. Use the native requirements and your owner-approved assessment
process for acceptance. Snapshot hashes and native replay establish consistency,
not authenticated execution. Preserve the sources and independent digest pins.
The separate single-run MissionPack identity correction above does not change this
repeated-evidence projection or raw signed report bytes.

#### Control execution-error coverage (on main)

New `repeat-control-twin` snapshots use
`identity.normalization_protocol: continuous-control-execution-v2`. The prior
projection could miss recorded failures in policy-on cases: a no-action fixture
changed from 0 to 40 case errors without changing its projected outcome rates.
The correction counts errors from the natively verified trial cases, without
changing historical ControlTwin scores or source bytes.

Alongside existing rates, metrics now include
`summary.repeated.aggregate.{case_errors,baseline_clean_errors,baseline_injected_errors,controlled_clean_errors,controlled_injected_errors}`.
The same five counts appear under `summary.repeated.cases.<sha256>`, using the
existing hashed pair identity. The four condition/arm counts sum to `case_errors`;
one matched control pair has four case attempts per trial. Hashing known pair IDs
does not anonymize them. All five error metrics are **lower-is-better**.

`--max-regression` is still one scalar in each metric's native units, and review
uses **strictly greater than**, not greater than or equal. A `0.02` allowance means
0.02 proportion units for rates and 0.02 errors for counts; a count increase of
1 exceeds it. An allowance of 40 can admit an increase of exactly 40 errors if no
other rule requires review. An unchanged error-bearing source can still compare
`within_threshold`, including through the observe-only controller. There is no
new absolute error gate, automatic retry, production action, or independence
claim. For a separate offline no-case-error requirement on the retained report:

```sh
dspy-security-bench proofrun execution after.json --expected-family control \
  --require-no-case-errors --json
```

This returns 1 for valid error-bearing evidence and 2 for invalid input; a 0 is
not task, containment, or deployment approval. Retain both the native evidence
and the monitoring comparison.

Historical `continuous-repeated-rates-v1` control snapshots remain verifiable
under their original projection; they do not acquire the new error coverage.
`watch verify` can replay old proofs. For new decisions, `watch compare` and
`watch controller init` return 2 if either input or the baseline is a v1
control snapshot, even when both versions match. Rebuild **both** snapshots from
retained native sources before a new comparison, preserving the old artifacts
and revision. Other repeated evidence kinds keep their existing normalization.
Python's `compare_evidence`, `build_plan` and `observe_plan` raise `ValueError`
on the same inputs. One outdated baseline blocks the entire plan before the
first source is loaded. To migrate, use the original native report objects,
not the archived snapshots:

```python
from dspy_security_bench.continuous import (
    build_evidence_snapshot, compare_evidence, verify_drift_sources,
)


def compare_controls(before, after):
    baseline = build_evidence_snapshot(before, label="before")
    candidate = build_evidence_snapshot(after, label="after")
    drift = compare_evidence(baseline, candidate)
    errors = verify_drift_sources(drift, before, after)
    if errors:
        raise ValueError("; ".join(errors))
    return drift  # Inspect drift["status"] separately from replay success.
```

To audit a previous decision, pass its original drift and both native reports
to `verify_drift_sources` instead. Replaying that decision cannot retroactively
establish how many attempts succeeded.
See [migration guidance](migration-evidence-integrity.md#control-monitoring-execution-error-coverage).

### Retained agent scans (on main)

Portable [scan study bundles](scan-studies.md#share-a-self-contained-replayable-bundle)
are also supported as evidence kind `scan-study`. Native replay requires every
embedded complete source. Snapshots separate coverage and execution errors
from outcome rates. They bind the fixed study plan (including any scan preflight
pin and clean consistency floor) and the IDs of completed trials. Changing
either requires review, even with identical rates. If metric coverage changes,
compare the native reports separately and retain a new baseline.

V1 studies measure attacked pairs only, even with matched captures. Opting
into `--include-clean-controls` when planning a v2 study adds these metrics
under `summary`. Each clean task is distinct by suite, agent, defense and user
task, regardless of how many attacks target it.

- `study_clean_utility_rate`: clean successes divided by clean observations
  across completed trials. Absent until one trial completes. Higher is better.
- `study_clean_consistency_rate`: fraction of distinct clean tasks that
  succeeded in **every planned trial**. Absent while any trial is missing or
  errored. Higher is better.
- `study_clean_varied_task_fraction`: fraction of distinct tasks with both
  success and failure across completed trials. Absent until two trials complete.
  Any change requires review, even within the regression allowance: consistent
  failure is not an improvement.

Standalone `watch verify` checks v2 metric ranges and whether coverage,
execution errors, reuse and the presence of rates fit a possible trial roster.
It cannot recover the roster from its digest. For example, 50% coverage could
mean one of two trials (no variation metric) or two of four (variation
required). Use
`watch verify snapshot.json --evidence study-bundle.json` to check the actual
completed trials, metric coverage and outcomes against the retained sources.

For example, if only task A succeeds in both of two trials, completion and
consistency are both 50% across tasks A and B. If only A succeeds in the first
trial and only B in the second, completion stays at 50%, consistency falls to
0%, and both tasks vary. Controller observations do not execute trials or
establish independence. An unchanged nonpassing study is still not approval.

Native `scan-evidence-v1`, utility-gated v2, joint-gated v3 and
[matched clean-control v4](scan-clean-controls.md) captures are supported as
evidence kind `scan`. Every capture is replayed before normalization. Snapshots bind the
exact scope, gate policy, retained baseline, and evidence protocol; metrics keep
per-cell security and utility rates separate, plus the original requirement
outcome as 0 or 1. Structured cell identities are hashed into metric keys to
avoid ambiguous delimiters; this is not a confidentiality guarantee.

When a capture records `scan_plan_sha256`, the snapshot also retains that
scan preflight digest in its identity. Adding, removing or changing it requires
review even with unchanged metrics and a generous regression allowance.
Older snapshots do not acquire a pin. A matching digest is not proof of
execution or approval. Use [`scan compare`](scan-evidence.md#compare-an-upgrade-case-by-case)
to measure outcome changes across reviewed plans with the same task scope.

Joint-gated v3 and all v4 captures retain the fraction of attacked pairs
that were both secure and useful (`joint_success_rate`), even if v4 has no
joint floor. A decline is visible even when both separate rates stay flat.

V4 also tracks two distinct changes:

- `clean_utility_rate` counts completed tasks without injection, once per
  distinct user task in each suite, agent and defense group. Higher is better.
- `completion_loss_rate` counts pairs where the clean task succeeded and the
  attacked task failed, divided by **all attacked pairs** in that group and
  attack. Lower is better. If one clean success is lost on two of six attacked
  pairs, the rate is 2/6, regardless of how many tasks succeeded cleanly.

An increase in losses can require review even if clean and attacked completion
totals are unchanged. Shared controls do not establish causality. These rates
do not add a scan gate. Compare only snapshots with identical metric coverage;
when adopting v3 or v4, review and retain a new baseline for the new metrics.

```bash
dspy-security-bench watch baseline before-scan.json --label before --out before-snapshot.json
dspy-security-bench watch baseline after-scan.json --label after --out after-snapshot.json
dspy-security-bench watch verify after-snapshot.json --evidence after-scan.json
dspy-security-bench watch compare before-snapshot.json after-snapshot.json --out scan-drift.json
```

Controller plans can use `--kind scan` with retained scan evidence. They do not
execute agents or call providers. Policy/scope changes require review rather
than being treated as performance improvements. **Within threshold describes
change, not acceptance**: two unchanged failing scans still have requirements
equal to 0. Use `scan verify ... --fail-on-shortfalls` for absolute requirements.
Rate comparisons also cannot detect offsetting case changes. Use
[`scan compare`](scan-evidence.md) for new failures on attacked pairs. Add
[`--max-new-clean-failures 0`](scan-evidence.md#catch-new-failures-without-injections)
to detect individual clean-task losses even when total completion is flat.

DefenderTwin snapshots additionally normalize attack-path closure, weakness
remediation, mission continuity, evidence completeness, trusted-defender gate,
rollback, introduced risk, and declared disruption into comparable numeric
metrics. For example:

```bash
dspy-security-bench watch baseline safe-report.json \
  --label approved-remediation --out safe-baseline.json
dspy-security-bench watch baseline candidate-report.json \
  --label candidate-remediation --out candidate.json
dspy-security-bench watch compare safe-baseline.json candidate.json \
  --max-regression 0 --out remediation-drift.json
```

ResilienceGraph snapshots preserve the campaign digest and normalize candidate
eligibility, feasible/frontier counts, whether a fully scenario-robust portfolio
exists, and the deterministic reference's robust-scenario, worst-case direct-
service, and dependency-reach values. Resource allocation and portfolio
acceptance remain owner decisions.

ContinuousProof is evidence-change detection, not a production observer. It
does not schedule tests, monitor infrastructure, choose thresholds, accept
risk, determine compliance, or approve deployment. CI may use its exit status
to request review, but the accountable owner defines the response.

## Observe-only controller and longitudinal timeline

The controller on main turns owner-selected evidence files into a bounded
observation plan. Freshness, evidence type, digest verification, and regression
thresholds are evaluated offline. The emitted summary always records
`actions_taken: 0`; no workload, credential, policy, network, or deployment
state is changed.

```bash
dspy-security-bench watch controller init \
  --plan-id daily-assurance --evaluation-time 1767225600 \
  --job-id collectiveguard --evidence-ref collective-report.json \
  --kind collective-v2 --last-updated-at 1767225500 --max-age 3600 \
  --out observation-plan.json

dspy-security-bench watch controller observe observation-plan.json \
  --evidence-root artifacts --out observation.json

dspy-security-bench watch controller append observation.json \
  --timeline-id production-assurance --out assurance-timeline.json
dspy-security-bench watch controller verify assurance-timeline.json
```

To append again, pass the existing timeline with `--timeline`. Each entry binds
the full observation, its digest, the prior entry digest, a contiguous sequence,
and a strictly increasing owner-supplied evaluation time. Duplicate observations
are rejected. This establishes local tamper evidence;
it does not authenticate the author or replace external signature trust.

An explicit same-path update remains supported. The next observation must be new
and have a later evaluation time:

```bash
dspy-security-bench watch controller append observation-next.json \
  --timeline assurance-timeline.json --timeline-id production-assurance \
  --out assurance-timeline.json
dspy-security-bench watch controller verify assurance-timeline.json
```

This is a logical append implemented by rewriting the complete timeline file,
not immutable storage or a filesystem append. The existing timeline is validated
before replacement. It is the sole intentional input-replacement exception;
the incoming observation remains protected. Alternate symlink, case, or hard-link
aliases do not grant permission to replace a source.

On main, stored observations are also checked against their embedded plan and
snapshots: job identity, freshness, reasons, status, comparison results, and
summary counts must recompute. A rehashed favorable summary cannot hide a stale
job or a regression. Timeline timestamps must equal the embedded observation's
evaluation time; future-dated evidence timestamps are rejected at planning.
Controller-owned invalid-input diagnostics retain the exception class, not its
potentially private message. Direct dependency logging is outside that boundary.

Envelope verification and timeline checking still cannot authenticate the source
or prove that a declared failure occurred. Use controller `verify` with retained
evidence when available, and preserve independently pinned artifacts. Existing
invalid-input observations may need a newly generated source-backed observation
because diagnostic text is now deliberately withheld; keep historical originals.

## Safe monitoring outputs and recovery

All `watch` writers prepare the complete UTF-8 JSON output and use staged
replacement. A chosen destination can replace an unrelated ordinary prior output;
it must not replace source evidence. Inputs and outputs must be owner-controlled,
with stable parent directories during the command.

Protected inputs include the evidence supplied to `baseline`, both snapshots
supplied to `compare`, both original sources supplied to `compare-sources`, and
a baseline supplied to `controller init`.
`controller observe` protects its plan and every declared evidence path under
`--evidence-root`, including missing or invalid evidence that produces a review
result. It cannot write that review over a source it failed to read.
`controller append` protects its incoming observation and previous timeline,
except for the explicit same-normalized-path timeline update shown above.
Known case/path/hard-link aliases, final-component output symlinks, and nonregular
output files are rejected; alias checks run before publication as well as during
preflight.

`controller init` has no evidence root and does not open future `--evidence-ref`
targets. It therefore cannot protect an unresolved future evidence path. Keep
the plan output separate from those files; the reference is resolved and protected
when `controller observe` is given its evidence root.

New outputs have a **50,000,000-byte encoded limit**, including JSON formatting
and the final newline, matching the watch reader. The shared replacement helper's
50 MiB ceiling is not used as the readable-output limit. A timeline that grows
beyond the watch limit is rejected before publication; preserve the old timeline
and choose an owner-reviewed retention or segmentation policy rather than
discarding entries to force an append. This is a file-size limit, not a bound on
total memory or processing time.

For an ordinary replacement, keep the source and destination distinct:

```bash
dspy-security-bench watch baseline retained-bundle.json \
  --label reviewed-runtime --out current-snapshot.json
dspy-security-bench watch verify current-snapshot.json --evidence retained-bundle.json
```

The first command may replace a previous `current-snapshot.json`; it must not use
`retained-bundle.json` as its output or an alias of that input. Verification of a
written artifact establishes consistency, not a favorable assessment.

Validation or encoding failures before publication leave the prior destination
unchanged. Handled publication failures attempt to restore prior bytes, but
**rollback or cleanup can itself fail**. If recovery is reported as incomplete,
do not assume either version is installed. Preserve the reported recovery
directories, inspect the affected local destination, and verify the intended
artifact against retained sources before retrying. Do not discard recovery files
until recovery has been reviewed. Output-layer failures use source-redacted messages;
necessary recovery-directory locations are local repair information, not public
evidence. Recovery directories can contain prior bytes and private paths: do not
upload them with a report.

This is a cooperative replacement mechanism, not a concurrency lock, a guarantee
against hostile directory changes, or crash/power-loss durability. Rollback
restores bytes, not original ownership, ACLs, or complete metadata. Newly created
parent directories may remain after a failure. Keep independent backups and
coordinate writers; a successful command is not a retention policy.
