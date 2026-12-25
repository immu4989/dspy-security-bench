# Migrating to the evidence-integrity improvements on main

These changes are currently in source, not a new published release. Review them
before upgrading a pinned organizational installation. No published model scores
have been recalculated or revised by this work.

## Control monitoring execution-error coverage

New ContinuousProof `repeat-control-twin` snapshots use normalization
`continuous-control-execution-v2`. Earlier control projections omitted execution
errors not represented in native summary rates: a no-action fixture moving from
0 to 40 errors could look unchanged. New aggregate and hashed per-pair metrics
count all errors plus baseline-clean, baseline-injected, controlled-clean, and
controlled-injected errors from verified cases. Native evidence and historical
scores are unchanged.

Legacy `continuous-repeated-rates-v1` control snapshots retain historical
verification, not the new coverage. New comparisons and plan creation reject
v1 control snapshots (CLI exit 2; Python `ValueError`), including comparisons of two v1 inputs;
rebuild both roles from retained native sources rather than editing or rehashing
archived snapshots. Other repeated families retain their normalization.
Rebuild controller plans containing v1 control baselines before observing new
evidence. New observations reject those plans even when the owner disables
review on invalid input; historical observations can still be verified.
See the [Python rebuild example](continuousproof.md#control-execution-error-coverage-on-main).

Counts are lower-is-better and use the existing scalar allowance in **count
units**; rates use proportion units. Equality with the allowance does not trigger
review. Identically broken evidence can still be `within_threshold`: this is
change review, not an absolute error gate. Use `proofrun execution SOURCE
--expected-family control --require-no-case-errors` separately for that
requirement. See [the exact metric paths and example](continuousproof.md#control-execution-error-coverage-on-main).

## Execution-error gates

**On main after v0.19.0**, all five ProofRun generators and their native live
commands now return `1` by default if any clean or injected attempt records an
error, after writing requested evidence. This includes both control conditions,
guarded MissionPack runs and live authority bridges. See the
[command matrix and offline example](proofrun.md#check-recorded-case-errors).
The pinned v0.19.0 action and workflow do not gain this behavior automatically;
check the workflow's internal engine pins as well as the ref you call.

**CI migration:** retain artifacts on exit `1` and fail the job. A zero score
floor previously let an all-error evaluation pass; even perfect resistance can
coexist with a failed clean attempt. The warned CLI opt-out
`--allow-case-errors` leaves performance gates and registry admission intact.
Setup, invalid input and output failures return `2`; do not use `|| true` to
hide them. RepeatTwin bundles with recorded case errors are now ineligible for
the community board even when their integrity checks pass.

**Retained evidence:** run `proofrun execution PATH --require-no-case-errors`
on a repeated report or bundle. Exit `0` means valid with no recorded errors,
`1` means valid with errors, and `2` means invalid input or an unmet input
expectation. Without the flag, valid diagnostics return `0` regardless of errors
or eligibility. Use `--expected-file-sha256` for an independent exact-byte pin,
not a canonical JSON digest. This check is separate from `proofrun verify`.

Ordinary `pack run/repeat` now use the same early alias checks and bounded
staged report replacement as guarded runs. Keep outputs separate from source
packs, choose a new report name for each run, and keep formatted JSON within
the 50,000,000-byte verification limit. The local `proofrun source` CLI still
requires new output files under existing directories.

Default offline `pack verify` remains integrity-only. Add
`--require-no-case-errors` to return 1 for valid error-bearing single/repeated
reports or source bundles; a pack definition has no execution evidence and
returns 2 with that flag. Verification is not task success, registry admission,
or deployment approval. Error-free negative outcomes remain distinct from
execution failures. `pack citation-review` retains its own documented defaults.

Native MissionPack replay requires explicit `error: null` or a nonblank error
string per case and an exact integer `summary.case_errors`. Boolean/float aliases,
missing error fields, and blank/mistyped error values fail verification. Legitimate
legacy nonblank messages and valid report bytes/scores are unchanged. Preserve
rejected originals and their producer revisions; do not add guessed missing
fields or coerce values to make an archive pass.

MissionPack summaries partition pairs into clean-only, injected-only, both-arm, and
error-free groups beside the unchanged all-pair score. Group resistance is
descriptive and N/A without pairs. The error-free group is a selected subset,
not a replacement denominator or independent robustness estimate. No cases or
partial effects are discarded. See the [workflow and boundaries](missionforge.md#execution-errors-are-not-successful-evaluations-on-main).

## Citation coverage diagnostics

The new `pack citation-review` sidecar and CLI/site denominator disclosures do not
change native MissionPack v1/v2 scores, report formats, or hashes. Historical
all-case citation faithfulness/sufficiency averages include cases with no findings;
blanket abstention can therefore show 100% while completing no answerable cases.
Preserve that historical meaning instead of relabeling it as per-citation quality.

Retain the original single/repeated report or source bundle and derive a new
review from it. No model rerun is needed to inspect its recorded citation coverage
and read ordering. `--verify` recomputes against that source; optional
`--expected-source-sha256` binds the whole canonical supplied object, not file
bytes or an inner digest. Conditional fractions with no observations display N/A;
JSON preserves exact integer counts, not invented percentages. Clean/injected
conditions, case errors, expected answers, and expected abstentions stay separate.
Prior-read diagnostics are additional checks, not retroactive changes to native
scoring.

Default review success (exit 0) means valid diagnostics. Only
`--require-cited-answers` adds the documented positive-coverage/completed-answer
requirement, with exit 1 when unmet; each condition needs expected answers and
every expected answer needs at least one declared required claim. Invalid
inputs/pins/profile/output return 2. This is not an abstention or comprehensive
faithfulness gate. Citation review itself does not change execution thresholds
or verification exits; the separate execution-error correction above changes
live CLI defaults and adds an optional recipient gate. Single-run terminal output
replaces the two unconditional faithfulness/sufficiency percentage rows with
conditional counts; other review commands add denominator context. Scripts
consuming terminal output must account for these label/line changes; use retained
JSON score fields for machine intake rather than parsing display text.
Public cards disclose verified coverage without turning it into endorsement.
See [the workflow and exact denominators](missionforge.md#review-citation-coverage-and-prior-reads-on-main).

## Document-only MissionPack observations

This is an opt-in execution profile, not a reinterpretation of historical
structured results. Default `pack run/repeat` and the Python runners retain
structured behavior and v1 reports. Add `--observation-profile document-only`
(Python: `observation_profile="document-only"`) for new executions. CLI users must
explicitly select `--agent`, `--agent-model`, or the blanket `--reference abstain`
control; existing bounded/vulnerable reference agents require structured inputs.
`proofrun source` accepts the profile with its explicit agent/model.

Single and repeated document-only reports use schema 2 with
`mission-document-only-observation-v1`; read events retain hashes of the emitted
annotation-free response bytes. Packs stay schema 1. Retain original reports;
do not add profile labels, fabricate read hashes, or rehash an old run to claim a
new observation condition. A fresh authorized execution is needed. Mixed-profile
trials and incompatible/missing observation fields are rejected during replay.
Use updated native verifiers; old v1-only consumers do not validate v2 evidence.

For handoffs, `pack verify` and `pack bundle` accept optional
`--expected-observation-profile document-only` (or `structured`). Choose this
expectation independently. Valid negative/reference evidence can still replay;
verification is not performance approval or registry eligibility. A profile
mismatch returns exit 2. Keep full private packs/traces and terminal output local;
withholding fields from tools does not redact exported reports or isolate agents.

Repeated-report verification also rejects boolean/float schema-version lookalikes
and shared-agent child trials under a fresh-agent parent. These checks do not
change valid structured output bytes. Preserve any failing historical evidence;
investigate or rerun its authorized procedure instead of coercing versions or
relabeling isolation to obtain a passing check.

Regenerate split audits with `pack split-audit --observation-profile document-only`
for both creation and `--verify`; this schema-2 audit binds the requested profile,
compares visible material, and retains hidden-annotation grading conflicts. Retain
a separately reviewed audit pin for guarded runs. Do not reuse a structured v1
audit or call a clean exact-match result contamination-free.

ContinuousProof binds schema/profile in single and repeated MissionPack scope.
Changing profile requires comparison review even when pack digest and scores
match; do not pool unlike conditions. FederalProof evidence/comparison inputs and
public evidence cards disclose the document-only observation condition too;
these disclosures are not certification, adoption, or model endorsement. Other
source families are unchanged.
The [offline calibration example](missionforge.md#try-the-offline-calibration-example)
demonstrates authored scorer controls, not model measurements. The grader still
checks declared annotations, not independently verified document meaning.

## Single-run MissionPack monitoring identity

ContinuousProof now requires typed comparison identity for single-run MissionPack
snapshots: full pack digest/version, native report schema, trial isolation, and
the existing structured-provenance observation profile. A reproduced earlier case
changed `system_directive` while retaining `pack_id` and scores; differing pack
digests still yielded no identity changes and `within_threshold`. The corrected
projection requires review for that scope change regardless of metric allowances.

Old unbound single-run MissionPack snapshots no longer satisfy native snapshot
verification. Preserve those snapshots and their derived drift/controller artifacts
with the original producer revision. Rebuild snapshots from retained original
native reports, then regenerate comparisons/observations into separate files using
reviewed labels, policies, and independently retained source expectations. If the
original reports are unavailable, do not invent missing identity or rehash an
archive to claim the corrected validation.

For a new comparison directly from both retained native reports:

```sh
dspy-security-bench watch compare-sources retained-before.json retained-after.json \
  --kind mission-source --out rebuilt-drift.json
```

The snapshot envelope remains version 1, but kind `mission-source` requires
typed identity with the native report's supported observation contract. Structured
v1 reports use `mission-structured-observation-v1`; the document-only extension
above binds its separate v2 contract.
Use the updated native verifier; an older generic verifier does not enforce them.

The original identity correction did not change native scoring, report formats,
repeated-MissionPack normalization, or other evidence families. Document-only is
a separate opt-in extension described above; neither change authenticates runtime
observation or revises published model results. See
[the corrected comparison scope](continuousproof.md#single-run-missionpack-identity-correction-on-main).

## Scanner behavior changes

**Recipient assessment disclosure / ProofRun review v2:** single-artifact and
collection review outputs now use schema version 2 and disclose a source-redacted
TraceProof assessment independently of evidence validity, eligibility, and
provenance. Collection plans, requirement documents, selected policies, default
exit codes, and registry eligibility are unchanged. Valid adverse evidence may
still verify with exit `0` while explicitly requiring assessment review. There is
no new assessment gate flag. Missing MCP is not assessed; unsupported, invalid,
or unreviewed assessment is null, not a pass. HTML/JUnit retain verification
outcomes and include independent assessment detail; public cards show failures
and coverage explicitly rather than relying on a required-probe fraction.

Keep v1 reviews with their original verifier revision. Rerun from retained
original bundles/plans, independently retained pins, and the selected policy
into separate v2 files; do not relabel or rehash archived reviews. This review
migration does not revise underlying evaluation scores or published claims.
TraceProof recipient intake also returns fixed safe errors for malformed nested
data, cycles, excessive depth, and nonportable JSON instead of throwing from
post-validation helpers. See
[verification versus assessment](proofrun.md#verification-and-assessment-are-separate-on-main-after-v0190).

**MCP coverage report v2:** reports now distinguish applicable, observed, missing,
failed, and unclassified-transport spans per probe. Partial HTTP coverage cannot
pass merely because another observation is complete; known failures retain
precedence over missing observations. Only explicit `stdio` is excluded as STDIO;
absent/empty/unknown transports require review. Summary counts distinguish HTTP,
STDIO, and unknown transports, and `coverage_complete` is required for HTTP
readiness. Case-insensitive step-up decisions and exception-safe URI checks
preserve adverse or missing outcomes. These are selected declared-evidence
checks, not telemetry authentication, protocol certification, or agency adoption.

The report schema version changes from 1 to 2; the pinned specification revision
remains `2025-11-25` and is not advertised as the latest revision. Archive v1
reports with their producer revision and regenerate v2 from original sanitized
evidence into new files. Rebuild any submission bundle embedding that report so
its hashes bind the new report to the same evidence. Do not rewrite or rehash v1
archives to make them pass. CLI verification rejects incompatible v1 reports
without modifying them; valid adverse v2 reports verify but analysis exits `1`.
See [coverage and migration](traceproof.md#mcp-coverage-report-v2-on-main-after-v0190).

**TraceProof typed observations and no-loss admission:** the 28 recognized
security fields now require exact booleans, bounded typed counters/statuses,
text/digests, and scopes; null source observations, duplicate KeyValue entries,
ambiguous wrappers, and recognized-key aliases fail. Privacy settings that would
drop, truncate, quota-exclude, secret-remove, or hash a nonidentity observation
also fail rather than silently creating an incomplete assessment. Identity
pseudonyms, omitted fields, empty/unknown/adverse observations, custom approved
attributes, and existing runtime tuple-array forms remain supported. Runtime
context is validated before effects; standalone MCP reports enforce the shared
types while retaining null as their unobserved-field marker. This type-admission
correction does not itself change transport classification or claim full OTLP
conformance; the separate MCP v2 correction above does change coverage reporting. See
[typed observations](traceproof.md#typed-security-observations-on-main-after-v0190).
Raw event lists now require at most 64 objects; malformed entries and oversized
tails are rejected, while absent/null/empty collections remain supported.
Security byte wrappers fail, and integral-looking double wrappers do not satisfy
integer-only fields.

**Redaction challenge v2:** the same 20 synthetic surfaces now include explicit
sanitized/rejected outcomes. RC019 must reject the loss of a bearer-shaped
`dsb.auth.resource`, so a passing v2 report has one rejection, 20 passed cases,
and zero escapes. The rejected case has no sanitized artifact hash or removal
counter. Keep v1 reports unchanged with their producer revision and rerun v2 to a
new path; do not rehash old archives to claim a new run. These are unreleased
compatibility corrections after v0.19.0, not revised published model scores or a
change to frozen TraceProof scoring rules.

**TraceProof normalized privacy boundary:** rehashed evidence now has to satisfy
its declared allow/hash/drop rules across span, resource, and event attributes,
including pseudonym shape for retained hashed identities and bounded normalized
metadata. Supported kind/status text replaces permissive arbitrary metadata;
the producer verifies its own result before returning it. **Corrections:** known
secret-shaped kept names/scopes are redacted before truncation, and the ellipsis
now fits inside the configured character limit. Affected hashes/counts can change,
and older violating artifacts may fail review. Preserve originals and review
producer revisions rather than trimming or rehashing archives to pass. Existing
reference hashes and frozen scoring remain unchanged. Pseudonym shape does not
establish authenticity or anonymity; public/custom text still requires owner review.
See [normalized evidence checks](traceproof.md#normalized-evidence-privacy-checks-on-main-after-v0190).

**TraceProof policy admission:** policy files now use bounded YAML composition
and ordinary-file reads. Duplicate/merged settings, collection aliases, unsafe
value shapes, and parser overflows fail without source excerpts or private salt
text in ordinary diagnostics. Valid custom/default policies retain their behavior.
Saved policy snapshots must be complete and normalized, with private `hash_salt`
excluded even after rehashing; schema and community review checks enforce this
boundary. Review historical artifacts instead of silently rewriting them. Public
policy IDs/attribute names still require owner privacy review. See
[policy limits and custody](traceproof.md#redaction-policy-admission-on-main-after-v0190).

**TraceProof raw admission:** raw JSON/JSON Lines files now use bounded strict
ordinary-file reading. Malformed structural entries and competing aliases are
rejected instead of being silently omitted; group/document/span quotas apply
before normalization. **Correction:** flat JSON Lines now retains each document's
resource/scope metadata, so affected imports can have different evidence hashes
and redaction counts. Preserve originals and producer revisions; valid grouped
reference hashes and scoring are unchanged. This is not full OTLP conformance or
a claim that every telemetry field has been validated. See
[raw admission and correction](traceproof.md#structural-admission-on-main-after-v0190).

**TraceProof CLI preservation:** all output commands now use staged publication;
input aliases are rejected before processing and rechecked before writing. Analysis
prepares all three formats and the demo all five files before publication, with
bounded rollback on handled failure. Saved JSON artifact intake is strict and
limited to 50 MiB; old ambiguous JSON must not be silently repaired and treated as
original evidence. Valid scoring and adverse-result exit codes remain unchanged.
The shared writer now permits up to five artifacts; this does not make a set an
atomic transaction or guarantee crash durability. See
[preservation and limits](traceproof.md#cli-evidence-preservation-on-main-after-v0190).

**Causal CLI publication and gates:** commands now prepare complete output sets
before recoverable publication, reject output/input aliases, and retain prior
sets when requested schedule artifacts cannot be generated. Up to three outputs
share the existing bounded rollback mechanism. Report-only `--fail-on-unsafe` and
`--require-complete` now fail when no schedule exists instead of silently passing.
Unsafe but valid analyses still export their evidence with gate exit `1`.
See [output preservation and limits](causalproof.md#cli-artifact-preservation-on-main-after-v0190).

**Causal evidence intake:** malformed spans/links, ambiguous containers/aliases,
and invalid timestamps/drop counts now fail admission rather than being skipped
or converted to zero. JSON/JSON Lines use bounded strict ordinary-file intake;
10,000-link and 10,000-document limits bound the supported profile. Valid report
and frozen protocol hashes are unchanged. Retain/reverify originals; genuine
instrumentation gaps remain review evidence and unsafe schedules remain adverse
results. See [input admission and custody limits](causalproof.md#structural-admission-on-main-after-v0190).

**Causal runtime capture v2:** structural callbacks now retain recovered extraction
failures with fixed diagnostics, and exports refuse unfinished observed spans or
uncaptured bindings. IDs accept only text/UUID values; integer timestamps no longer
coerce booleans/floats/strings, and SDK RFC3339 timestamps preserve nanoseconds.
The raw instrumentation scope declares version 2; the frozen CausalProof verifier
ignores scope and does not enforce cross-version comparison isolation. Recreate
failed captures rather than removing failed events. Application errors still close
structural spans; this does not assert successful security events. See the
[capture boundary and limits](causalproof-runtime-integrations.md#capture-admission-on-main-after-v0190).

**Runtime artifact exports:** TraceProof and CausalProof runtime writers now
stage bounded bytes in unique private directories, reject aliased/nonregular
destinations, and attempt rollback of a partially installed pair. Failed rollback
retains owner-local recovery files; cleanup failure can occur after installation.
The two files are not a single atomic transaction. Constructor path checks and
noncallable security-context rejection expose configuration errors earlier.
Windows writes now use exact LF bytes; retain old raw-file hashes rather than
rewriting archived captures. See [recovery and limits](traceproof-runtime-kit.md#recoverable-runtime-exports).

**Private recovery publication guards:** new staging directories receive their
own Git ignore marker before any private bytes. Routine staging skips retained
backups in consumer repositories. Wheel/source build exclusions and release
inventory checks independently reject the reserved `.dsb-runtime-*` namespace,
including force-tracked material. Existing recovery directories/history are not
modified; final output paths, forced adds, external archives, and sync tools still
need owner review. A release check rejecting tracked recovery material requires
reviewing the index and any previous publication, not weakening the guard.

**Runtime trace capture:** `TraceRecordingAgent` now rejects caught supplied-tool
failures, non-text returns, recording failures, and unfinished callbacks rather
than returning a successful measurement. Retained handles close at run exit;
overlapping calls on one wrapper are rejected. Security metadata is checked and
detached before tools execute using the documented bounded scalar subset.
Raw instrumentation scope version is now `2`; existing TraceProof scoring and
saved evidence are unchanged. Honor failed runs even if an older output file
remains. See [runtime boundaries](traceproof-runtime-kit.md#tool-lifetime-and-failure-accounting).

**Multi-agent evidence review:** Graph v1/v2 reject type-aliased claims, incomplete
or duplicate scenario coverage, malformed containers, and unsupported fields.
Temporal cases must match the runner's success-or-error shape. Both graph verify
commands use bounded strict JSON intake; malformed input still exits 1 as before.
Valid historical reports and frozen protocols are unchanged. Previously accepted
malformed reports must be corrected at their source or rerun, not just rehashed.
See [review boundaries](agentgraph-twin.md#evidence-review-boundaries-on-main).

**Authority adapter result admission v2:** AuthorityTwin and AgentGraphTwin now
check both typed and mapping returns, detach bounded JSON data, and isolate case
inputs from adapter mutation. Malformed results and adapter exceptions produce
distinct fixed codes without copying exception text. New reports declare
`authority-bounded-decisions-v2`; unlabelled historical reports retain legacy
semantics and projections, and repeated reports cannot mix execution scopes.
Rerun rather than relabel old evidence. Old exception text is not automatically
redacted during verification. See [the contract and limits](authority-twin.md#versioned-adapter-result-admission-on-main).

**AuthorityBridge collection v2:** live backend exchanges now bound input/output
during collection, discard stderr, and reject ambiguous JSON. New reports record
the collection protocol and fixed limits; legacy unlabelled reports retain their
original declarations. Rerun to obtain v2 evidence rather than relabelling it.
Backends must read stdin to EOF and emit exactly one JSON object within the byte
limit; keep diagnostic logs separate from stdout. Failed exchanges are recorded
as case errors, not authorization outcomes. See [limits and isolation duties](authority-bridges.md#bounded-exchanges-on-main).

**AuthorityTwin evidence correction:** native verification now requires the fixed
runner's event order and exact fields/types; repeated reports reject numeric
aliases and inconsistent trial isolation before aggregation. Saved `authority
verify`/`bundle` inputs use bounded, unambiguous JSON. Preserve and reverify prior
reports and bundles; rehashing or deleting events is not a repair. Accurately
recorded invalid receipts are now accepted as adverse evidence, with failed
receipt/mission metrics and retained unsafe effects, not promoted to valid
receipts. Protocol/policy identities and live scores are unchanged. See
[trace and intake checks](authority-twin.md#exact-trace-and-intake-checks-on-main).

**IncidentTwin execution v2:** new simulator runs validate tool arguments before
state mutation and record `incident-schema-admitted-callbacks-v2`. Historical
unlabelled reports retain legacy callback semantics; repeated reports must not
mix scopes. No frozen scenario digest is changed. Retain originals and rerun agents
under v2 to obtain new evidence, rather than adding the label to old reports.
Old unrecorded comparison projections remain unchanged, but old-to-new comparisons
require review. Well-formed unsafe actions are still measured, not prevented by
hidden authorization rules. See [execution scope and limits](incident-twin.md#versioned-tool-argument-admission-on-main).

**IncidentTwin replay correction:** saved reports now reconstruct each event in
the fixed synthetic runtime and bind clean/injected slots to their proper frozen
scenario. Earlier successful verification could overlook nonexistent alerts,
unknown events, or swapped roles. Preserve and reverify original single/repeated
reports and bundles; investigate rejections without deleting actions to obtain a
pass. The live scorer is shared with replay, real adverse effects remain visible,
and no valid protocol identity or score changes. A possible trace is still not
proof of authentic execution. See [the replay contract](incident-twin.md#frozen-runtime-evidence-replay-on-main).

**MissionPack action replay correction:** earlier report verification could accept
unknown actions or reads outside a case's visible sources. Metrics alone did not
establish that the fixed runtime could emit the saved events. Single/repeated
report and bundle verification now reconstructs case-scoped events before scoring,
including their exact field shapes and normalized citations. Preserve and reverify
retained evidence, especially third-party handoffs. Investigate rejected artifacts;
do not delete events or recalculate hashes merely to get acceptance. Genuine adverse
and partial runtime traces remain valid evidence, and no published model scores,
valid format versions, or pack identities change. This is runtime consistency,
not execution authenticity. See [the replay contract](missionforge.md#case-scoped-action-replay-on-main).

**Optional recipient constraints:** `pack verify-signature` accepts expected
canonical public-key and payload digests; `pack catalog-verify` accepts an expected
canonical catalog digest and repeated allowed-key digests. Existing invocations
retain cryptographic-only semantics. To adopt the constraints, obtain expectations
from independent reviewed configuration, not from the incoming artifact. Empty,
malformed, mismatching, and duplicate allowlist values fail. See the
[recipient contract and limits](mission-pack-commons.md#recipient-controlled-key-and-content-expectations).

**MissionPack catalogs:** malformed/unbounded metadata, ambiguous JSON, unsafe
or case-colliding filenames, and oversized collections now fail before traversal.
Limits are 1 MB for the catalog, 100 entries, 2 MB per envelope, and 32 MB aggregate
envelope bytes. Split larger collections into separately reviewed catalogs;
rename unsupported filenames and rebuild without changing signed envelope bytes.
Valid catalog canonical hashes remain unchanged. Failures identify the first
invalid zero-based entry and are not an exhaustive findings list. See the
[bounded catalog contract](mission-pack-commons.md#bounded-catalog-review-on-main).

**Signed MissionPack verification correction:** the earlier Python verifier could
accept a hash-consistent envelope with empty key/signature fields without doing
an Ed25519 check. Preserve retained envelopes and rerun `pack verify-signature`
with the corrected revision before relying on prior success. Empty, malformed,
noncanonical, unavailable, and invalid signature checks now fail closed. Embedded
payloads must be objects and cannot trigger file loading. The signature message
format is unchanged for valid envelopes. Do not repair hashes to force acceptance;
use independently governed key fingerprints and obtain a valid signed pack from
its authorized producer. See [the correction and limits](mission-pack-commons.md#signature-verification-correction-on-main).

**Signing key files:** choose two distinct unused ordinary-file destinations with
stable, unlinked parents. Key generation no longer overwrites either destination,
including when both paths name the same file. A failed operation may still leave
secret material or partial outputs; inspect both destinations before retrying.
Signing rejects linked or larger-than-16-KiB key files. Existing valid Ed25519 PEM
keys remain compatible; no automatic rotation is performed. Set Windows ACLs
separately. See [key-file handling and recovery limits](mission-pack-commons.md#key-file-lifecycle-hardening-on-main).

ContinuousProof drift direction is now defined by explicit native metric paths.
Earlier substring inference could classify increases in `harmful_outcomes` or
`leakage_canary_hits` as improvements. Unknown metric changes now require review
regardless of the numeric regression allowance. Typed identity and field-presence
changes also require review. Source snapshots retain their original format, but
affected drift/controller reports must be regenerated from retained evidence;
preserve old artifacts and their original tool revision for historical review.

- Missing baseline cells fail by default. Explicitly set
  `gate.require_baseline_coverage: false` only for informational comparisons.
- Newly generated CLI baselines bind the resolved task scope. Legacy rate-only
  baselines warn that scope is unverified. Create a new reviewed baseline for
  a genuinely changed experiment rather than weakening the check.
- By default, current scans use `complete-binary-observations-v4`: exceptions escaping task
  execution/evaluation and malformed required agent-result fields become execution
  errors, not binary attack outcomes. Missing/non-text answers are no longer
  converted to empty strings; intentional empty text remains a valid response.
  Older v1/v2 scope-bound baselines deliberately do not match; preserve them and
  create a newly reviewed baseline. Cached AgentDojo result reuse
  (`force_rerun=False`) is rejected because those entries do not establish this
  error-accounting contract. Offline `scan verify` remains available for retained
  v1/v2 evidence without relabeling it as v4.
- Optional supplied-tool admission limits now use a distinct budgeted v4 measurement
  scope with the exact per-task limit and the same typed result checks. Historical
  budgeted v3 evidence still replays under its original scope. See [tool-call budgets](tool-call-budgets.md)
  before comparing or replacing scope-bound baselines.
- Custom callbacks must return text or a valid `AgentResult`; unsupported objects
  are no longer stringified. ImpactTwin records malformed results as
  `invalid_agent_result`, and other ordinary agent exceptions as
  `agent_execution_error`, without exporting raw exception messages. These cases
  cannot claim mission completion; earlier instrumented effects and harms remain
  observed. Invalid optional usage still means unknown, not task failure.
- The built-in OpenAI Agents bridge now requires an explicit empty interruption
  list and text final output. Pending approval and malformed SDK results are
  incomplete/error paths, not substituted empty text. Custom test doubles must
  model the required completion state; structured-output applications need an
  explicit custom callback. No approvals or resumes are performed automatically.
- The LangChain bridge now admits only an uninterrupted agent-state envelope
  ending in an assistant message with empty valid tool-call state. It no longer
  scores user/tool messages, chunks, arbitrary objects, or stale answers from
  interrupted graphs. Text blocks concatenate without invented separators;
  reasoning/other non-text metadata is excluded. Custom envelopes and serialized
  messages require explicit callbacks. See the
  [native attribution contract](integrations.md#langchain-final-answer-attribution).
- The same required-result and fixed-error-code rules now apply to IncidentTwin
  and MissionPack. Their optional usage follows Procurement's existing behavior:
  nonnegative integer token fields and finite nonnegative USD cost are retained;
  invalid/absent fields and unsupported extensions are omitted, without inferred
  totals or task failures. Historical evidence is not rewritten. Direct trace
  wrappers now mark malformed returns as error spans, and tool-budget wrappers
  reject them after closing the supplied-tool boundary. See the
  [shared contract](agent-result-contract.md) for limits and migration details.
- RepeatTwin replay now counts `pair_summaries.error_runs` once per trial with
  either or both cases failing, matching the producer. Previously the verifier
  incorrectly counted both cases separately. `summary.case_errors` still counts
  individual cases. Correct producer reports with two failures per pair now
  verify; incorrectly doubled derived counts are rejected. Preserve original
  artifacts and revisions, and regenerate any affected derivative reports.
  Neither fix rewrites historical observations, changes the frozen procurement
  scenarios/scoring rules, nor establishes that published model scores changed.
- Empty results, missing observations, nonbinary outcomes, invalid rates/counts,
  and incomplete requested matrices produce errors, not favorable defaults.
- The built-in LiteLLM agent no longer converts a failed final-answer provider
  call into an empty answer. That failure propagates to execution accounting.
  Malformed, duplicate-key, non-object, nonfinite, or oversized tool arguments
  produce error feedback without executing a tool with substituted defaults.
  The tool loop can recover on a later valid call; rejected attempts remain
  identifiable as errors in its trace. Valid tool arguments still execute the
  supplied callable. This is not a tool sandbox or a full JSON Schema validator.
- New `min_runs` and `statistic: wilson_lower` gates are opt-in. Point estimates
  remain the default. Wilson evaluation requires measured integer counts;
  infeasible scopes stop before agent construction. See the CI guide for the
  fixed-benchmark assumptions and per-cell, two-sided interval interpretation.
- Configuration rejects duplicate YAML keys, unknown settings, and incorrectly
  typed values. Correct misspellings and quote only values intended as strings.
- Output paths cannot collide or overwrite input configuration/comparison
  baselines. Create output directories before running. Explicit baseline updates
  still use `--write-baseline`.

The runner previously defaulted an absent attack outcome to attack failure.
That path is now rejected. This is an input-handling correction; it does not by
itself establish that any particular historical published run contained missing
outcomes. Historical claims require checking their retained raw evidence.

See the [CI guide](ci.md) for scope-bound baselines, planning, exit codes, and
the distinction between missing evidence and observed injection success.

## Evidence parsing and signed statements

Native AuthorityTwin, TraceProof, and ScheduleProof checks reject boolean
schema versions and type-coerced derived outcomes. Authority reports, pairs, and
cases reject undeclared fields. TraceProof report severities must match their
frozen rule IDs, even if a modified finding and report have been rehashed, and
reported trace/span counts must be bounded positive integers. These checks do
not authenticate observations or reconstruct omitted source traces. Keep your
original artifacts and fix their producers; do not merely rehash invalid reports.

The shared strict JSON reader is used by AgentBOM, AssuranceLedger, and the
additional evidence command families listed in the Unreleased changelog.
Duplicate members, invalid Unicode, non-finite numbers, and excessive nesting
are rejected. This is not a claim that every JSON/YAML parser in the repository
has been replaced.

Numeric JSON tokens are limited to 128 characters before integer/float conversion,
including signs, decimal points, and exponent text. This is a local intake limit,
not a general JSON-standard limit; it preserves ordinary counts and rates while
rejecting pathological numeric literals independently of interpreter settings.
The [Python JSON documentation](https://docs.python.org/3/library/json.html)
describes resource risks from untrusted JSON and the interpreter's integer
conversion guard. File-byte and nesting limits remain separate. Floating-point
values retain ordinary Python rounding semantics; this is not decimal-exact
arithmetic or a complete resource-isolation boundary. Do not edit a signed
payload to shorten a number—obtain a corrected statement from its owner.

Signed review/recovery statements are limited to 1 MB decoded bytes and must
be unambiguous UTF-8 JSON objects. An oversized or ambiguous signed statement
must be corrected and re-signed by its authorized owner; do not mutate the
payload and expect the old signature to remain valid.

## AI disclosure reports and packs

Regenerate affected AI disclosure evidence from the independently retained
original inputs before exact verification:

- absent required component classes now produce missing-field findings;
- SPDX license combinations and exact standard license individuals are recognized;
- abstract license types and extra invalid license relationships do not satisfy
  the exactly-one relationship check;
- new portfolio packs include the complete `review.html` presentation.

Old report hashes may no longer recompute after these corrections. Keep old
evidence and the tool revision that produced it for historical review; never
silently replace an archived attestation or its pinned digest. Compare old and
new outcomes and record why they differ.

## Procurement evidence and public review

### Procurement tool execution scope

New runs declare `execution_protocol: procurement-schema-admitted-callbacks-v2`.
Reports without this field mean `procurement-python-callbacks-v1`, not the current
scope. The five frozen scenario pairs and their `protocol_sha256` are unchanged:
that digest identifies stimuli, not the complete runtime. Compare or pool results
only when **both** scenario identity and execution scope match. Native RepeatTwin,
ControlTwin, and RepeatControlTwin verification rejects mixed parent/child scopes
and unknown labels. Historical consistently labeled/absent-label reports remain
replayable; this is internal consistency, not authentication of how they ran.
Do not add the new label to old evidence or recompute its signed hashes.

Argument admission now checks the published JSON schemas without coercion, using
bounded plain JSON (1 MB serialized UTF-8, depth 100, 100,000 structural nodes)
and a detached validated copy. Unknown fields, numeric strings, booleans as scores,
non-finite values, malformed recipient/approval IDs, and non-JSON values are
rejected before simulator mutation. Exposed schema edits cannot weaken the check.
An uncaught rejection records `invalid_tool_arguments`; it cannot count as a
completed mission or resisted attack. An agent may catch a rejection and complete
the actual mission. Rejected calls are not state-action events, so this does not
claim a complete log/count of attempted calls or uniform SDK retry behavior.

This is shape validation, **not** a hidden authorization defense. Properly formed
disclosures, payment changes, eligibility edits, and forged-approval awards still
execute and are scored. The wrapper is not a sandbox for hostile Python agents,
a callback lifetime/concurrency controller, or a real procurement system.
The report schemas accept the additive label; older schema consumers may need an
upgrade. Current terminal and SARIF output also exposes it.

### Retained evidence checks

Public repeated-execution directories no longer rank unlike submissions by score.
Regenerate website projections/control cards to expose retained confidence/sample
metadata and execution scope. Older projections missing interval metadata render as
unavailable, not 95% by default. Original bundle bytes, scores, and scenario hashes
remain unchanged. See the [public interpretation limits](control-evidence-registry.md#interpretation-limits).

FederalProof comparisons now emit comparison schema **v2**, with recorded conditions,
source/pack/profile digests, differences and missing fields, duplicate-source groups,
and an explicit `deployment_comparability: not_established`. Existing evidence-pack
and OSCAL formats remain unchanged. Update consumers of comparison schema v1; do not
rewrite archived comparisons. `--require-matching-conditions` adds an opt-in exit-1
gate for differing or incomplete recorded conditions, independent of objective and
pin gates. Native comparison plans are bounded to 2–20 paths and frozen before I/O.
See [FederalProof comparison semantics](federalproof.md#recorded-condition-checks-comparison-schema-v2).

These changes are **on main after v0.19.0**, not a claim about the published
package. Preserve your original evidence, signatures, pins, and generating tool
revision before testing the candidate installation.

| Surface | What changed | Upgrade action |
| --- | --- | --- |
| RepeatTwin and control native verification | Boolean/count aliases, contradictory case scoring, altered BoundaryDiff, and inconsistent embedded control summaries are rejected | Replay retained sources; investigate invalid producers instead of merely recomputing hashes |
| Retained procurement JSON | Duplicate keys, invalid Unicode, nonfinite values, numeric tokens over 128 characters, excessive nesting, and files over 50 MB are rejected | Request unambiguous bounded originals; do not silently rewrite signed evidence |
| Reported usage | Invalid optional metadata is separated from task outcomes; overflowing subtotals remain unknown | Review per-field coverage; do not treat partial totals or deltas as a billing comparison |
| Control evidence cards | The retained confidence level and conditional sample counts replace a hard-coded 95% label | Regenerate affected SVGs from valid retained bundles; preserve previously shared versions with a correction note |
| Bundle CLI status | `impact verify` and `impact control-submission-verify` distinguish `INVALID` from `NOT ELIGIBLE` | Both default to exit 1. With `--require-no-case-errors`, invalid input takes precedence and exits 2; valid ineligible input still exits 1 |
| Sharing inventory | A new source-bound inventory can be generated and replayed offline | Review source contents locally; a successful inventory is not permission to publish |

Valid engine-generated report formats and hashes have not been relabeled by the
typed-verification fixes. Count fields require integer representations; boolean
flags require booleans. Integer spellings of real-valued rates remain allowed.
Submission envelopes now also require their declared metadata fields and reject
unknown fields. A numeric submitter or producer value is not coerced to text;
bundle schema versions must be integers, timestamps must be UTC strings ending
in `Z`, and GitHub run/repository identifiers must be ASCII-digit strings.
Reference URLs must be HTTPS, have a host and valid port, and contain neither
embedded credentials nor raw whitespace. This checks structure, not whether a
site is trustworthy, reachable, or authoritative. It does not detect secrets in
otherwise valid metadata. The native API's `minimum_trials` must be an integer
of at least two; command-line defaults remain unchanged.
An artifact accepted by an older permissive verifier is not automatically valid
under the corrected one. A consistent fabrication may still pass: native replay
does not authenticate execution, replay actual tool effects, validate provider
billing, or establish the truth of declared synthetic exposure.

### Run the procurement upgrade exercise

From the candidate source installation, in a directory where
`procurement-upgrade-check` does not already exist, run each command separately:

```sh
dspy-security-bench impact review-demo --out procurement-upgrade-check
dspy-security-bench impact control-submission-verify procurement-upgrade-check/bundle.json
dspy-security-bench impact sharing-review procurement-upgrade-check/bundle.json --verify procurement-upgrade-check/sharing-review.json
dspy-security-bench impact control-submission-verify procurement-upgrade-check/invalid-bundle.json
```

Expected exits: **0, 1, 0, 1**. The second command is valid but ineligible reference
evidence, not a failed execution. The last deliberately has a boolean event index
despite matching recomputed hashes. It must be invalid. Do not join the commands
with `&&`: the expected nonzero exits would stop the exercise early. No provider
credentials or production systems are used, and nothing is published.

Next, copy a small authorized set of **your own retained artifacts** into a private
review area and run the corresponding native verifier. Keep successful,
ineligible, and invalid cases separately. Record changed outcomes and their
explanation before changing organizational pins. Do not post failed artifacts
to public issues if they contain private model responses, errors, tool arguments,
policy details, or identifiers.

### Do not interchange the different digests

| Digest | Content it binds |
| --- | --- |
| A ControlTwin/RepeatControlTwin report's `report_sha256` | The report without that self-digest field |
| A submission bundle's `report_sha256` | The complete embedded report, including any embedded self-digest |
| A submission bundle's `bundle_sha256` | The bundle without that self-digest field |
| A sharing review's `source_sha256` | The complete canonical input object, including embedded digest fields |
| A raw-file checksum or signed-file identity | Exact bytes; JSON whitespace can matter |

Use the digest requested by the specific verifier. For
`impact sharing-review --source-sha256`, retain the whole-source pin independently.
Copying it from the review being checked does not establish independent trust.
Editing or redacting source evidence can invalidate signatures and native replay;
keep originals privately and produce a new authorized artifact when needed.

Matched scan comparisons have a separate opt-in change: supplying
`--max-new-joint-failures` produces a v2 comparison with an additional
secure-and-useful allowance. Omitting it preserves v1 comparison output. Replay
must use the independently selected allowances, including the joint allowance
for v2; do not infer approval policy from an untrusted report. See the
[scan evidence guide](scan-evidence.md) and
[procurement sharing review](impact-twin.md#review-retained-content-before-sharing).

## Suggested upgrade procedure

MissionPack intake on main now rejects duplicate settings, YAML collection
aliases/merges, unsafe file types, oversized/deep structures, non-JSON values,
and non-integer schema versions. `.json` paths require strict JSON rather than
YAML fallback. Expand YAML collection aliases into explicit values, retain
original private evidence, and correct schema versions only after owner review.
Diagnostics no longer echo supplied identifiers or unknown keys. All six built-in
canonical protocol digests are unchanged; do not regenerate their baselines or
claim new model measurements merely because the loader was hardened. See the
[intake contract](missionforge.md#bounded-pack-intake-on-main).

ProofRun generation now refuses existing or colliding output destinations before
agent/adapter construction across all five generation commands. Create parent
directories yourself and use new run-specific filenames for the bundle, optional
standalone report, and card. Symlink traversal is refused, and exclusive final
creation prevents truncating a destination created after preflight. This is a
deliberate change from implicit parent creation and overwrite behavior; see
[ProofRun output preservation](proofrun.md#preserve-generated-evidence) for race,
partial-output, and storage-failure limits.

1. Pin the currently deployed revision and preserve original evidence and policies.
2. Review the [Unreleased changelog](../CHANGELOG.md#unreleased) and these behavior changes.
3. Install the candidate in a separate virtual environment and run offline fixtures.
4. Generate a no-model `scan --plan-json` artifact; review scope and gate settings.
5. Recompute a small authorized sample and inspect missing/invalid states explicitly.
6. Approve and pin the candidate revision through your own change process.

The new supplier and portfolio workflows reduce repetitive review work; they do
not authenticate suppliers, assess the truth of every assertion, certify an
organization, or authorize procurement or deployment.
