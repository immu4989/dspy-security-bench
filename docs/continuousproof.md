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
inputs exit `2`; `watch compare` remains the change gate with exit `1` for review.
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
The source report is independently verified before a baseline can be created.
Directionality is explicit: higher security/utility rates are better, while
findings, severity counts, unsafe effects, cost, latency, review time, recovery
time, and portability rework are lower-is-better.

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
protocol `continuous-repeated-rates-v1`, source digest, report/scenario identity,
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
Existing single-run snapshot normalization and raw signed report bytes are unchanged.

### Retained agent scans (on main)

Portable [scan study bundles](scan-studies.md#share-a-self-contained-replayable-bundle)
are also supported as evidence kind `scan-study`. Native replay requires every
embedded complete source. Snapshots separate coverage/error fractions from
conditional outcome rates and bind both the fixed plan and completed-trial
roster. A changed observed subset always requires identity review; absent rates
remain absent. Controller observations do not execute trials or establish
independence, and unchanged nonpassing studies are still not approval.

Native `scan-evidence-v1`, utility-gated v2, and joint-gated v3 captures are supported as evidence
kind `scan`. Every capture is replayed before normalization. Snapshots bind the
exact scope, gate policy, retained baseline, and evidence protocol; metrics keep
per-cell security and utility rates separate, plus the original requirement
outcome as 0 or 1. Structured cell identities are hashed into metric keys to
avoid ambiguous delimiters; this is not a confidentiality guarantee.

Joint-gated v3 captures additionally retain per-cell joint-success rates. A
same-marginal decline in secure-and-useful outcomes is therefore visible.
Moving from older captures to v3 changes the measured metric surface and needs
separate review, not an implicit comparison that drops the new joint metric.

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
[`scan compare`](scan-evidence.md) for matched-case new failures; it complements,
rather than being replaced by, a cross-evidence freshness/drift dashboard.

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
