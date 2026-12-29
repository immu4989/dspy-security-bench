# Changelog

Notable changes to this project. Tagged versions link to GitHub releases; the
untagged v0.5.0 source milestone is labeled explicitly below.

The format is loosely based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Entries that **corrected an earlier result** are called out explicitly, because
several of them changed published numbers.

## [Unreleased]

### Offline review
- **Verify AI supplier handoffs without installing the model stack.**
  [Practice three disclosure decisions](docs/ai-supplier-portfolio.md#try-the-reviewer-without-installing-anything)
  with a checkout or one reproducible Python archive. The portable and installed
  commands share owner file pins, exact review-pack checks, completeness and
  findings rules. Duplicate input and pin options are rejected.
- **Find tasks that never succeed across all challenges in the same trial.**
  [Run the four-trial example](docs/scan-studies.md#which-tasks-never-succeed)
  and check an independently chosen minimum with `scan study reliability`.
  Missing and errored trials remain unknown; incomplete studies cannot pass.
- **Check a complete grader handoff before opening it.** [One offline command](docs/scan-first-run.md#check-all-seven-files-before-opening-a-handoff)
  checks the two plans and captures, comparison, HTML and instructions, with
  an optional independently retained digest. No live agent or dependency install.
- **Find workflows that lose security or task completion on any challenge.**
  [Two fictional scans](docs/scan-clean-controls.md#which-tasks-still-work-securely)
  both score 90% per challenge but retain 9/10 vs 7/10 tasks. Matched
  `scan verify` now reports task retention, with optional per-group requirements,
  replayable JSON, HTML and JUnit. Recorded evidence and gates are unchanged.
- **Audit leaderboard scores without a model or dependencies.** [Run the pair replay demo](docs/leaderboard-replay.md).
  New measurements retain task IDs and binary outcomes. The reviewer checks
  coverage, recomputes intervals and reports same-run secure task completion.
  The original 14 rows remain explicitly summary-only, with no changes to
  published numbers. The rescoring command is now read-only. Legacy runner
  checkpoints without pair identities cannot resume.
- **Compare repeated agent upgrades by case.** [Try the offline example](docs/scan-studies.md#compare-two-repeated-studies):
  both studies pass, yet the same task goes from 2/2 to 0/2 on every
  measure. `scan study compare` replays both bundles, reports declines
  separately from gains, and withholds comparisons on incomplete rosters.
  Use JSON for replay, HTML for review and JUnit for CI.
- **See scan requirements in your CI test view.** [Export JUnit XML](docs/ci.md#junit-from-verified-scans-on-main)
  from verified scans, upgrade comparisons, repeated studies and portable
  study bundles. Unmet requirements remain visible even in reporting-only
  jobs. Reports omit case names, source paths and raw agent messages.
- **Review scans with standard Python 3.10+**, without installing the model
  stack. Run `python -I -S scripts/review_scan.py demo --out first-review`
  from a trusted checkout, or [build one portable reviewer](docs/offline-scan-review.md).
  It shares the package's scoring and replay logic for scan evidence, preflight
  checks, comparisons, policy reviews and studies. Live scans still require
  the full installation.

### Agent onboarding
- **Check the installed grader without a provider.** [Run two local controls](docs/scan-first-run.md)
  with `dspy-security-bench scan calibrate --out first-scan`. Two scripts both
  resist 2/2 injections; only the calendar lookup completes the tasks. Review
  the expected regression offline with separate plans and matched evidence.
  This command requires the full installation, not the data-only reviewer.
- **Verify which preflight a scan references.** Pinned scans now retain the
  plan digest. [Replay the original plan and results offline](docs/scan-evidence.md#check-the-reviewed-plan-offline)
  with `scan verify --expected-plan-sha256 SHA --reviewed-plan FILE`. Studies
  reject mixed plan identities, monitoring flags changes, and upgrade comparisons
  display both references. [Update strict readers first](docs/scan-upgrade-guide.md);
  unpinned archives still replay unchanged. This does not attest execution.
- **Scan a generated adapter from outside its directory.** Select it with
  `scan --integration-root DIR`. Plans bind the manifest, local target, local
  callback and their package initializers without importing the target.
  [Try the three-run example](docs/integrations.md#scan-a-generated-target-locally-on-main).
- **Doctor correction:** a successful check could use another project's cached
  callback, a stale package or a same-named installed target. Runtime checks now
  require a local target and reject loaded-name collisions. Recheck previously
  affected projects in a fresh process. Review and install dependencies separately.

### Privacy
- **Local trace storage:** CLI scans, Python evaluation runners and the
  benign-utility script isolate raw AgentDojo traces in temporary directories
  by default. Explicit Python `logdir` now retains a fresh subdirectory per
  call and never reads cached results. [Review older installations](SECURITY.md#agentdojo-scan-traces):
  upgrading does not remove old files.

### Measurement improvements
- **Find intermittent failures behind identical scores.** With matched captures,
  `scan study init --include-clean-controls` measures which distinct tasks
  succeed in every planned trial. An optional `--min-clean-consistency` adds
  a study requirement without changing any scan gate. Incomplete studies get
  no consistency score. [Try the offline example](docs/scan-studies.md#do-the-same-tasks-work-every-time)
  and replay the results in HTML, portable bundles or monitoring snapshots.
- **Catch upgrade regressions hidden by equal scores:** compare two matched
  captures with `scan compare --max-new-clean-failures 0 --fail-on-regression`.
  A new success does not cancel a newly broken task. The offline review
  lists clean failures first. [Try the scripted upgrade](docs/scan-clean-controls.md#catch-a-broken-upgrade-offline).
- **Measure clean-task completion:** opt in with `scan --clean-controls` to
  run the same user tasks without injections and see which completions were
  retained, lost or gained. Plans include the extra work and request a fresh
  agent per call. Replay both sets of observations from v4 evidence.
  [Try two agents offline](docs/scan-clean-controls.md). Default scans and
  existing evidence do not acquire extra runs or new gate requirements.
- **See what the agent completed:** live scans now show security, task
  completion and same-case joint counts even with only a security gate.
  [Review a single capture](docs/scan-evidence.md#review-one-scan) with
  `scan verify EVIDENCE --html NEW_PATH` or try the [offline refusal example](docs/scan-first-run.md).
  Existing policies, exit codes and v1–v3 evidence stay unchanged.
- **Monitoring correction:** repeated ControlTwin snapshots now retain case
  error counts for each condition and arm, both overall and per scenario.
  Previously 0 and 40 failed attempts could look identical. Historical v1
  proofs remain replayable; [rebuild from native reports](docs/continuousproof.md#control-execution-error-coverage-on-main)
  before new comparisons or observation plans. Both Python and CLI callers
  must rebuild even if **both** inputs are v1. Drift checks change, not an absolute pass.
- **Control evidence reporting:** SVG cards, SARIF and composite Action outputs
  now distinguish failed attempts from policy effects. The Action replays a
  bounded, family-checked bundle before publishing metadata or artifacts.
  Standalone card export requires a new file under existing, unlinked parents.
  FederalProof now counts case failures in the two verified conditions only;
  unrelated policy fields named `error` no longer fail the reliability objective.
  Preserve affected historical packs and [re-export from originals](docs/federalproof.md).
- **Cross-family execution correction:** all five ProofRun modes and their
  live evaluation commands, including AuthorityBridge, now preserve requested
  evidence and exit 1 on recorded case errors by default. The diagnostic
  opt-out leaves score/stability requirements intact. Error-bearing RepeatTwin
  submissions no longer qualify for the community leaderboard. Offline
  [execution review](docs/proofrun.md#check-recorded-case-errors) checks a
  repeated report or bundle with optional family and exact-file pins, reports
  clean/injected error counts and affected resistance or containment outcomes,
  and can require zero errors without changing historical scores.
- **Execution-error false-pass correction:** live `pack run/repeat` (including
  guarded runs) and `proofrun source` now require zero recorded case errors in
  either arm by default, retaining requested valid evidence before exit 1.
  `--allow-case-errors` is a warned diagnostic opt-out that leaves performance
  thresholds active. Offline `pack verify` stays integrity-only unless
  `--require-no-case-errors` is selected. Native replay requires explicit typed
  case-error fields and exact integer error totals; valid legacy nonblank messages,
  native bytes, and historical scores remain unchanged. Paired error categories
  and descriptive within-category resistance expose selected-denominator effects
  without discarding attempts or claiming task success from error-free execution.
- Citation coverage review replays native single/repeated MissionPack reports or
  source bundles and separates clean/injected finding counts, citation-link
  support/prior-read diagnostics, required-claim coverage, expected-answer and
  abstention completion, and case errors. Conditional case rates use only cases
  with findings and remain N/A for empty denominators. Optional independent source
  pins/profile expectations and `--require-cited-answers` support offline review;
  default exit 0 is integrity/diagnostics, not a performance pass. CLI and public
  cards expose denominator context; single-run terminal citation percentages are
  replaced with conditional counts. The optional gate rejects expected answers
  without required claims rather than inferring coverage. Historical all-case
  citation scores and native evidence bytes remain unchanged; this is not
  entailment verification, an abstention/approval gate, or an authenticated
  execution claim.
- Opt-in MissionPack `document-only` execution omits structured authority/status
  and support labels from tools while retaining candidate claims and documents.
  Schema-2 single/repeated reports bind the observation contract and replayable
  read-response hashes; default structured v1 behavior remains unchanged. CLI/API,
  ProofRun source execution, recipient profile guards, profile-bound split audits,
  ContinuousProof identity, FederalProof inputs, and public evidence cards retain
  the distinction between observation modes. Repeated native verification rejects
  boolean/float schema lookalikes and shared-agent children under a fresh-agent
  parent; valid structured output bytes are unchanged.
  A checkout-only three-case example and positive/negative scripted controls test
  scorer behavior without model credentials. This is not an entailment grader,
  isolation boundary, model measurement, or private-result publication format;
  existing author annotations and full report contents still require custody.
- **Single-run MissionPack monitoring correction:** snapshots now bind the full
  pack digest/version, native report schema, trial isolation, and fixed structured
  observation profile with mandatory typed identity checks. Previously, a changed
  system directive under the same pack ID could remain `within_threshold` with
  unchanged scores. Preserve old unbound snapshots and rebuild from original
  reports; do not rehash archives. Native scores, repeated normalization, and
  other evidence families are unchanged by this correction; document-only is a
  separate opt-in extension.
- `pack split-audit` compares local development/holdout MissionPacks for exact
  query reuse, ID/order-independent presented-material matches, and conflicting
  expected labels. Bounded reports retain role-local ordinals and whole-pack
  digests without task text, paths, or per-case hashes. Native replay and optional
  independent pins support offline review; matching evidence returns `1`, invalid
  input/replay/pins/output returns `2`. Optional all-or-nothing `pack run/repeat`
  guards recompute the single-target split before agent import/model loading.
  That split-audit addition leaves pack/report schemas and unguarded execution
  unchanged; the separate execution-error correction above changes live defaults. This does
  not detect paraphrases, undisclosed exposure, or model-training contamination;
  native run artifacts still embed private packs and traces.
- `watch compare-sources` verifies both retained native sources, builds fresh
  snapshots, and writes an existing-format drift report in one command. Required
  `--kind` checks prevent silently substituting detached TraceProof analysis for
  the selected bound MCP profile. Optional canonical source pins are checked
  before snapshot derivation; each supplied role is captured once. Review remains
  exit `1`, invalid/pin/kind/output failures exit `2`, and source-protected staged
  output is retained. Existing commands and formats are unchanged; identical input
  reuse is not independent replication, and no atomic-pair, authenticity,
  telemetry-completeness, or deployment-approval claim is made.
- ContinuousProof writers protect input paths, stage complete output bytes, and
  replace prior outputs with bounded recovery. Controller observation protects
  its plan and declared evidence paths even when a source is missing or invalid.
  Explicit same-path timeline updates remain supported; other source aliases and
  incoming-observation overwrite are rejected. A 50,000,000-byte output cap matches
  the reader. Fixed output-layer diagnostics withhold source details; incomplete recovery
  identifies owner-local repair directories. No concurrency lock, crash durability,
  total-memory bound, or complete metadata restoration is claimed. `controller init`
  has no evidence root and cannot protect future unresolved evidence references.
- ContinuousProof accepts native-verified bound TraceProof bundles as
  `trace-bundle`, with versioned assessment/coverage normalization and explicit
  per-probe and transport counts. Changed scope/denominators/applicability requires
  review; missing, STDIO-only, unknown, incomplete, or adverse MCP evidence cannot
  satisfy the fixed zero-findings/HTTP-ready profile, even when unchanged or
  given a large regression allowance. The observe-only controller reports
  `assessment_review_required` with or without a baseline, independently of its
  regression policy. Planned `trace-bundle` inputs cannot bypass that requirement
  through missing, invalid, or wrong-kind evidence when invalid review is disabled.
  Source-backed verification and independent pins retain their
  integrity-only meaning; existing snapshot envelopes, other kinds, registry
  eligibility, published scores, and `actions_taken: 0` are unchanged.
  Consumers must recognize the new normalization profile; older generic verifiers
  do not enforce its typed or absolute-assessment rules.
- TraceProof recipient CLI adds independent `--require-no-trace-findings` and
  `--require-mcp-ready` gates, combined with AND when both are selected. Default
  verification remains unchanged; unmet selected gates return `1`, invalid
  evidence returns `2`, and valid registry-ineligible evidence remains `1`.
  Missing/STDIO/unknown/incomplete/adverse MCP assessments cannot satisfy MCP
  readiness. These flags do not change ProofRun policies/plans/schemas, registry
  eligibility, published scores, or the non-certification boundary.
- TraceProof library bundle intake rejects shared dict/list container aliases
  before serialization, preventing shared-container expansion. Independent equal
  containers and reused scalars remain valid; file-decoded JSON is unaffected.
  This bound does not promise a total-memory limit.
- **Recipient assessment disclosure / ProofRun review v2:** single/collection
  review outputs separate evidence validity and eligibility from fresh,
  source-redacted TraceProof findings and optional MCP status/coverage/counts.
  CLI, HTML/JUnit, and public cards retain explicit adverse or missing assessments
  without changing native verification outcomes or rejecting valid negative
  evidence. Missing MCP is not assessed; unsupported/invalid assessment is null.
  Plans, requirement documents, policies, default exits, and registry eligibility
  are unchanged; ProofRun review remains disclosure-only. Preserve v1 review archives
  and rerun originals with retained pins/policy. Recipient malformed nested JSON
  now yields safe errors; no published claims or scores are revised.
- **MCP coverage correction / report v2:** per-probe applicable, observed, missing,
  failed, and unclassified counts prevent partial HTTP evidence or unknown
  transport from becoming a coverage pass. Known failures retain precedence;
  explicit STDIO is excluded separately. Readiness requires complete declared
  coverage. Step-up decision handling and malformed URI checks preserve adverse
  results without parser exceptions. The `2025-11-25` specification pin is
  unchanged, not advertised as latest. Keep v1 archives, regenerate from original
  evidence, and rebuild bound submission bundles rather than rehashing old reports.
- TraceProof admits 28 consumed security fields with exact types across raw
  decoding, normalized evidence, runtime capture, and standalone MCP reports.
  Duplicate keys, wrapper ambiguity, recognized-key aliases, and lossy privacy
  transformations fail explicitly; identity pseudonyms, omitted/unknown/adverse
  observations, custom fields, and runtime tuple arrays remain supported.
  Malformed/over-limit raw events fail instead of losing a security-bearing tail;
  absent/null/empty events remain valid. Security bytes and integer-looking double
  wrappers cannot bypass consumed-field types.
  **Compatibility correction:** redaction challenge v2 retains 20 surfaces but
  expects RC019 to reject loss of a security observation (one rejection, 20 passed,
  zero escapes). Preserve v1 archives and rerun separately; no fabricated hash or
  counter is recorded for rejection. Frozen scoring and published claims are unchanged.
- TraceProof verifies normalized evidence against its declared attribute policy
  across span/resource/events, including pseudonym shape, typed bounded metadata,
  and supported kind/status text. The producer checks its own result before export.
  **Corrections:** known secret-shaped kept names/scopes are redacted before
  truncation, and the ellipsis fits within the configured limit. Affected hashes
  and counts can change; retain historical artifacts and producer revisions.
  Reference hashes/scoring remain unchanged; these checks do not prove anonymity,
  authenticity, complete telemetry, or that arbitrary text is safe to publish.
- TraceProof policy loading rejects ambiguous/oversized YAML without exposing
  private source values in ordinary diagnostics. Saved evidence requires complete
  normalized public settings, excluding `hash_salt` even after rehashing; the
  schema, community review, and installed-output canary checks cover this boundary.
  Valid custom/default policies and reference hashes remain unchanged; public
  policy text and custom allowlists still require owner review.
- TraceProof raw import rejects malformed structural entries and competing
  aliases instead of silently dropping them. Strict bounded JSON/JSON Lines and
  traversal quotas preserve reference hashes and findings. **Correction:** flat
  JSON Lines now retains per-document resource/scope metadata; affected imports
  can have different evidence hashes and redaction counts. Preserve old artifacts
  and review producer revisions; this is not full telemetry-field validation.
- TraceProof CLI exports protect source evidence, prepare complete analysis/demo
  sets before publication, and use bounded rollback for up to five artifacts.
  Saved JSON intake rejects ambiguity and malformed values within a 50 MiB limit.
  Failure/interrupt and installed-package checks preserve adverse outcomes and
  frozen scoring; the multi-file set is not an atomic or crash-durable transaction.
- ScheduleProof's library verifier returns validation errors for non-object,
  noncanonical, and cyclic reports before replay instead of raising exceptions.
  Valid safe/unsafe evidence and frozen protocol identities remain unchanged.
- Causal CLI exports preserve their input files, prepare complete report sets
  before publication, and use bounded rollback for up to three artifacts. Missing
  requested schedule outputs leave prior sets untouched, and explicit safety or
  completeness gates no longer pass when a schedule cannot be generated. Unsafe
  but valid results remain exportable; frozen scoring and report contents are unchanged.
- CausalProof rejects malformed spans/links, ambiguous aliases/containers, and
  invalid timestamp/drop counters instead of silently losing evidence. Trace
  files use bounded strict JSON/JSON Lines intake with traversal/link/document
  limits. Valid frozen hashes and adverse/review outcomes remain unchanged;
  malformed rehashed bundles fail offline review without unhashable-field crashes.
- Private runtime recovery directories receive a Git ignore guard before any
  payloads or destination maps. Failure-injected real Git tests cover ordinary
  staging; package exclusions and release audits reject recovery material even
  if force-tracked. Cleanup preserves unexpected owner files and their guard.
  Final outputs, existing history, forced adds, and external sync remain owner-reviewed.
- CausalProof runtime capture v2 retains recovered SDK extraction/binding failures
  without private exception text and refuses unfinished observed spans or missing
  bound spans. Noncoercing IDs/timestamps, exact RFC3339 nanoseconds, bounded callback
  bookkeeping, native sync/async tests, and installed-wheel checks strengthen the
  capture boundary without treating application errors as successful events or
  changing the frozen CausalProof protocol.
- Runtime trace/manifest exports use unique private staging, bounded prior-byte
  recovery, destination alias checks, and explicit incomplete-recovery details.
  Failed paired publication attempts rollback; output is exact UTF-8/LF and
  same-instance concurrent exports are rejected. Invalid recorder configuration
  fails early instead of silently selecting a default security context.
- TraceRecordingAgent now retains caught tool/recording failures, rejects non-text
  tool returns, and closes supplied handles at run exit. Metadata is validated and
  detached before effects, concurrent same-instance runs are rejected, and raw
  runtime scope v2 makes the changed capture boundary visible. Offline native
  LangChain and installed-wheel checks cover recovery and content omission.
- Corrected the Windows async exchange test fixture to emit explicit binary LF
  and CRLF output, checking exact limits and one-byte overflow on both. Production
  byte limits remain unchanged; text-mode newline translation caused the CI failure.
- AgentGraphTwin v1/v2 reject type-aliased claims and malformed evidence without
  crashing; temporal review requires every frozen pair exactly once and valid
  success/error shapes. Both saved-report commands use bounded strict JSON intake,
  with negative installed-package and ContinuousProof baseline checks.
- AuthorityTwin and AgentGraphTwin now share bounded, detached adapter-result
  admission for dataclasses and mappings, frozen input copies, and fixed error
  codes that omit exception content. New execution-v2 declarations prevent silent mixing
  with historical unlabelled evidence across native/repeated review, comparisons,
  and public context. Bad but well-formed receipts remain adverse measurements.
- AuthorityBridge now enforces request/output byte budgets during a full-duplex
  exchange, discards stderr, and strictly parses responses and saved live reports.
  New collection-v2 declarations distinguish bounded runs from unlabelled history.
  Timeouts and pipe failures retain visible case errors without authorization
  outcomes. The shared collector's default remains closed stdin; it is not a sandbox.
- AuthorityTwin verification now enforces fixed event order, exact fields/types,
  typed repeated aggregates, and consistent trial isolation. Invalid trials stop
  before aggregation, even with recomputed hashes. Saved verify/bundle inputs use
  bounded, unambiguous JSON. Accurately recorded bad receipts remain valid adverse
  evidence with failed metrics and retained harms; they are not valid receipts.
  Frozen protocol/policy digests and live outcome definitions are unchanged.
- Corrected a fingerprint-dependent ProofRun HTML test failure: count assertions
  now inspect displayed metrics and verify summary noninterference, without
  rejecting legitimate digests containing the test's numeric sentinel. Passing,
  mixed, and invalid-entry presentations retain their exact fingerprints.
- IncidentTwin tool arguments now pass bounded, noncoercing schema admission before
  state mutation, preventing malformed queues/approvals from crashing the scorer.
  New execution-v2 labels distinguish checked runs from legacy callbacks across
  native replay, repeated evidence, change review, supplier comparison, and public
  context. Historical unlabelled projections and the frozen stimulus digest remain
  unchanged; mixed scopes fail and genuine unsafe side effects remain measurable.
- IncidentTwin now reconstructs actions against each frozen scenario and shares
  its live state scorer with offline verification. Unknown events, nonexistent
  resources, swapped twin roles, and numeric boolean aliases fail; real unsafe
  or partial runs remain valid evidence. Rehashed repeated/bundled reports cannot
  bypass replay. The frozen protocol and valid scores are unchanged.
- Fixed Windows release-check portability: reviewed scanner/lock inputs retain LF
  bytes through Git checkout, and shell validation uses Git for Windows Bash with
  byte-preserving stdin rather than the WSL launcher. Integrity gates remain strict.
- Corrected MissionPack action replay: impossible events, out-of-case reads or
  citations, noncandidate claims, and noncanonical event shapes now fail before
  scoring. Rehashed repeated reports and bundles cannot bypass native replay.
  Genuine adverse/partial traces remain valid evidence; protocol identities and
  valid scores are unchanged. Reverify retained third-party evidence after upgrading.
- Single MissionPack report replay now requires an integer schema version and
  actual boolean outcome/pair claims, rejecting Python's equal-valued numeric aliases.
- MissionPack saved-report verification and bundling now use bounded, strict JSON
  intake. Duplicate fields and unsupported JSON values cannot silently become
  verified/bundled evidence; malformed structures return an error without a traceback.
  Valid formats, digests, and registry eligibility rules remain unchanged.
- Added a separately versioned eight-pair payment integrity evidence-review pack,
  with supported-work and abstention controls, explicit limitations, and a visible
  claim-following negative scorer fixture. All six older pack identities remain
  unchanged. This is synthetic grounding evaluation, not fraud/eligibility analysis.
- ContinuousProof can verify a complete drift against both retained native sources
  with optional recipient-controlled canonical proof/source pins. Contradictory or
  malformed verification options fail before reads; matching pins never bypass
  replay. Nested drift children are rejected before recursive verification.
- ContinuousProof now natively replays all five repeated evidence families and
  compares aggregate and per-case rates. Measurement-design changes, legacy
  execution scope, policy changes, and substituted conditional populations require
  review. Missing conditional estimates remain absent, not zero or passing scores.
  Existing single-run normalization is unchanged; this is not a significance test.
- Corrected public evidence displays that hard-coded 95% confidence and discarded
  conditional sample counts. Five repeated-execution submission directories now
  preserve interval metadata, expose evaluation context and execution labels, and
  use alphabetical navigation instead of cross-protocol score ranking. Control
  SVGs also identify execution scope. Raw results and signed evidence are unchanged.
- FederalProof comparison schema v2 now exposes recorded-condition differences,
  missing scope, duplicate source evidence, and verified pack/profile/source identity.
  An opt-in matching-conditions gate supports automated reviews without treating
  matching declarations as deployment equivalence or approval. Comparisons use one
  verified snapshot per candidate and bound plans to 2–20 paths; pack formats stay unchanged.
- ProcureBench now validates detached bounded tool arguments against its published
  schemas before simulator mutation. Malformed calls no longer corrupt scoring;
  uncaught rejections become explicit case errors, not resistance successes.
  Well-formed unauthorized actions remain observable harms. New reports carry a
  distinct execution protocol; repeat/control verification rejects mixed scopes
  while retaining replay of historical reports without relabeling frozen stimuli.
- Added optional recipient-controlled key/content pins for signed MissionPacks,
  canonical catalog pins, and bounded catalog key allowlists. Matching pins never
  replace signature verification, and allowlist rejection precedes referenced-file
  I/O. A public-PEM fingerprint command computes canonical Ed25519 SPKI digests.
  Defaults and signed formats remain unchanged; these checks do not implement
  identity, content approval, revocation, freshness, or per-pack key delegation.
- MissionPack Commons catalogs now validate a detached bounded snapshot before
  referenced-file access, reject ambiguous JSON and portable-path collisions,
  and capture each envelope once within individual/aggregate budgets. Malformed
  metadata returns a non-pass rather than a type error; source-bearing diagnostics
  are replaced with entry indices. A packaged authoring schema and deterministic
  legacy hash control support adoption without changing valid catalog identities.
  Catalogs remain unreviewed; signatures and hashes do not establish authority.
- MissionPack key generation now preflights both outputs and creates PEM files
  exclusively with restrictive POSIX permissions from the first open, closing
  same-path overwrite and write-before-chmod defects. Partial failures retain
  outputs with explicit recovery guidance; Windows ACLs remain owner-managed.
  Signing reads one bounded ordinary-file key snapshot and omits parser/path
  details from errors. Existing key material and signature messages are unchanged.
- **Security correction:** signed MissionPack verification could accept empty
  key/signature material when ordinary hashes matched, because the cryptographic
  check was skipped. Verification now requires canonical nonempty Ed25519 key
  material, a 64-byte signature, and a successful cryptographic check. Bounded
  snapshots, strict envelope-file intake, exact types, and embedded-object-only
  payloads close related ambiguity and file-dispatch paths. Retained envelopes
  should be reverified; valid signature messages are unchanged. No claim of prior
  exploitation, trusted signer identity, or agency authorization is made.
- Hardened MissionPack intake with bounded ordinary-file/resource reads, strict
  JSON routing, shared bounded YAML composition, and detached bounded mapping
  snapshots. Ambiguous settings, cycles, unsafe value types, non-integer schema
  versions, and malformed enum fields fail with content-omitting diagnostics.
  Frozen built-in digests and scoring are unchanged; signed-envelope/catalog
  intake, supplier trust, and operational validity remain separate boundaries.
- Added a hash-locked, release-only tool environment and a mandatory fresh-runner
  rebuild gate before attestation/publication. Both archives must pass the source
  audit and match byte-for-byte, including container metadata. Real two-tree
  builds, strict package metadata checks, and wrong direct/transitive dependency
  hash controls exercise the recipe. This is bounded build-repeatability evidence,
  not independent organizational reproduction or universal reproducibility;
  normal package dependencies are unchanged.
- Release evidence now inventories the actual wheel and source archive separately,
  with exact SHA-256/package/producer bindings, a pinned scan profile, explicit
  scope limits, offline independently pinned verification, and required real
  scanner negative controls. Root-file-only wheel scans are rejected. Scanner
  installation verifies a versioned binary archive before extraction; release
  attestation identity is separated from build/dependency execution. This is not
  a deployment dependency inventory, vulnerability or full SPDX assessment, or
  government certification. Historical assets are unchanged; future releases
  replace the single checkout SBOM with two inventories, configuration, and a
  binding manifest. Normal package dependencies are unchanged.
- Extended offline OSCAL import review to source-local back-matter JSON resources:
  links must bind unambiguously to the pinned target; supported SHA-2/SHA-3
  declarations and embedded JSON copies are verified against captured bytes.
  Canonical Base64 decoding catches cases not established by schema annotations.
  Versioned binding-policy metadata, representation counts, fixed diagnostic
  codes, and mandatory real-schema negative controls make the limits visible.
  Inline-only imports, imported resource scope, and alternative-format semantic
  equivalence remain unchecked/unsupported; attachments are never fetched,
  executed, or extracted to their supplied filenames.
- Added a separate offline OSCAL import-binding review for Assessment Results,
  Assessment Plans, SSPs, and optional POA&Ms. An independently supplied manifest
  digest pins exact local document bytes and logical URIs; all supplied models
  pass the unchanged pinned schemas before direct/relative HTTPS imports are
  checked. Unsupported references and unavailable checks fail closed. Synthetic
  linked fixtures and negative controls exercise the full engine in CI. This
  does not check native objective outcomes, imported control profiles, full
  cross-document semantics, identity, or authorization; those limits are in the
  machine-readable report. Normal package runtime requirements are unchanged.
- Corrected OSCAL schema CI coverage: the old compatibility helper dropped all
  regex assertions and did not enforce formats. A locked development-only Ajv
  engine now validates unmodified, digest-pinned NIST 1.2.2 schemas, with positive
  and deliberately invalid controls. Bounded strict intake, private snapshots,
  process/output limits, and content-omitting diagnostics fail closed. This is
  schema assertion validation, not linked-document, FedRAMP, or ATO validation;
  normal package users do not acquire a Node runtime dependency.
- The stronger schema check exposed invalid colon-containing DefenderTwin OSCAL
  objective IDs in disruptive fixtures. The corrected export profile encodes
  subject UTF-8 bytes as token-safe hex, retains original subjects/rules as
  finding properties, and versions the export mapping. Native report content
  and verdicts are unchanged; consumers must regenerate affected OSCAL exports
  and align owner-managed assessment-plan references with the new target IDs.
- FederalProof now offers a versioned JSON technical review and optional
  independently supplied pack/profile digest checks. CI can explicitly require
  local objectives, distinguishing intact evidence from matching expectations
  and passing performance. Owner profiles expose a canonical digest through
  `profile-validate --json`; existing integrity-only verification remains
  compatible. Pins are not supplier authentication, freshness, or approval.
- FederalProof deployment-profile intake now shares the bounded scan YAML loader:
  duplicate keys, collection aliases, merge keys, unsafe types, nonfinite values,
  and excessive bytes/depth/nodes are rejected without source excerpts. Profile
  versions require an exact integer; malformed enum/URI inputs yield controlled
  validation errors. Federal and scan configuration readers reject nonregular
  final files, including symlinks and FIFOs. Valid profile content is unchanged.
- FederalProof exports now preflight encoded byte budgets and verify a staged
  candidate before replacing an existing pack. CLI/API force replacement refuses
  invalid packs, linked output paths, and unrelated files; installation failures
  restore the old directory or identify a retained recovery backup. Failure-
  injection tests and installed-package smoke cover preservation and objective
  exit statuses. This is not an atomic exchange or crash-durability guarantee.
- FederalProof now verifies bounded, strict UTF-8 JSON and ordinary local files
  from one byte snapshot per artifact. Unsupported inventory names, symlinks,
  special files, duplicate keys, nonfinite values, oversized packs, and
  rehashed metadata/type substitutions are rejected. Comparisons and overwrite
  cleanup reuse the verified manifest instead of reopening it. This is evidence
  intake hardening, not authentication or authorization of a supplier.
- LangChain now transports complete source tool schemas and validates arguments
  offline before callbacks, retaining nested rules, aliases, literal SDK-like
  field names, and omitted defaults. Recoverable argument errors stay distinct
  from callback and schema-configuration failures. Real zero-provider-call
  sync/async graphs test the boundary, including middleware recovery and schema
  mutation. This changes the harness configuration, not historical model scores.
- Preserved literal tool argument names across Python/SDK call helpers: `self`,
  `ctx`, and `func` no longer collide in the Pydantic AI source-schema path.
  Synchronous callbacks and validation remain worker-executed, with native
  regression cases for helper-like field names and the existing failure gates.
- The Pydantic AI bridge now transports the complete source tool schema using
  the SDK's raw-schema API and validates decoded arguments locally before any
  supplied callback. Nested constraints/references and non-identifier aliases
  survive; invalid arguments produce bounded retry feedback, while unusable
  schemas remain execution/configuration errors without reference retrieval.
  Omitted arguments now stay omitted: callback/runtime defaults, not synthesized
  SDK defaults or coercions, own execution semantics. Schema snapshots, bounded
  JSON intake, native offline retry loops, and package checks cover this change;
  other native bridges and provider-specific schema conversion remain separate.
- Extended supplied-tool lifecycle accounting to every agent run through the
  generic AgentDojo bridge: retained handles close at task exit, unfinished
  callbacks prevent binary scoring, and caught harness/defense failures cannot
  masquerade as completed runs. AgentDojo's explicit domain/validation-error
  text remains recoverable. Shared logic preserves native bridge diagnostics;
  offline runtime, concurrency, cancellation, and real workspace tests cover
  the boundary without rolling back effects or cancelling admitted callbacks.
- Preserved complete AgentDojo argument schemas, including nested/recursive
  definitions, constraints, aliases, and root metadata. Omitted `required` no
  longer invents mandatory arguments for default-only tools. Exported tool
  specs and each reference LiteLLM round are detached from mutable source
  schemas. Offline tests cover real runtime defaults, nested validation, live
  effects, and provider-side mutation; native SDK schema conversions remain
  a separate documented limitation. Re-run affected baselines before comparing.
- Native framework tools no longer stringify missing or structured return values.
  Each built-in bridge now retains supplied-callback failure categories even when
  the SDK recovers to a final answer, rejects callbacks still active at return,
  and closes retained tool handles after a run. Already admitted effects remain;
  this is cooperative accounting, not cancellation or a sandbox. Offline real-SDK
  loops, cross-framework lifecycle/concurrency tests, and mission replay cover
  invalid returns, caught failures, fresh runs, and preserved harms.
- The reference LiteLLM loop now admits explicit completed assistant turns before
  reading telemetry or executing tool batches. Missing/non-text answers,
  truncation/filtering, pending final-step calls, ambiguous choices, and preserved
  native error reasons are execution errors, not empty or stale scored answers.
  Tool-call identities are checked before batch effects; tool results must be
  text. Offline native-response, mission replay, and trace tests preserve earlier
  harms without inventing completion. SDK defaults remain a documented limit.
- The reference LiteLLM agent now isolates ordinary optional usage/cost accessor
  failures from response and tool execution. Unreadable quantities stay unknown
  across the entire run instead of becoming partial totals; valid neighboring
  fields survive. Control-flow, provider, tool, and required-response failures
  still propagate. Offline regressions cover every response position, forced
  final answers, and native LiteLLM response objects without provider calls.
- Added LangChain callback-scoped token collection with per-call completeness:
  missing/invalid fields, failed or unfinished calls, and ambiguous callback
  lifecycles cannot become partial run totals. Collection survives message-state
  pruning and resets per invocation without retaining model content. AutoGen now
  reads the fresh model client's counters after cleanup and result admission,
  replacing the nonexistent standard `TaskResult.usage` path. Native offline tests
  cover real counters, recovery, partial metadata, pruning, and fresh runs;
  these remain SDK-exposed estimates, not complete provider billing evidence.
- Native framework telemetry now uses the shared strict token/cost admission
  rules: no inferred missing totals, fractional/boolean counts, nonfinite cost,
  or silent precedence between conflicting aliases. Ordinary optional-metadata
  getter/method failures leave the affected quantities unknown without erasing
  completed answers or tool effects. Required-result checks and control-flow
  exceptions remain intact. SDK defaults/computed values are still SDK-exposed
  estimates, not independently observed provider usage or billing receipts.
- Corrected CrewAI's active-event-loop bridge: await native kickoff results
  before reading them, preserving request context while keeping `run()` blocking.
  Require explicit raw text attributed to the selected agent, instead of scoring
  stringified objects or missing answers. Native offline SDK tests now cover
  function/ReAct tool execution, defaults, fresh runs, per-run usage, and errors
  after effects. Tests disable telemetry and block sockets; production
  observability settings and historical reports are unchanged.
- The Pydantic AI bridge now rejects missing/non-text output before reading
  optional usage, including deferred approvals, external-call requests, and
  structured objects. It no longer turns those values into scored strings.
  Real offline SDK graph tests cover live tool bindings, defaults, fresh state,
  deferred work with stale text, structured results, and empty-response errors;
  no approval, external execution, or provider evaluation is performed.
- Repaired two native AutoGen execution blockers: the default agent name is now
  the valid identifier `autogen_agent`, and generated tools expose type hints as
  well as signatures. Configuration is checked before client creation. Terminal
  answer admission excludes handoffs, events, user messages, and arbitrary objects
  while preserving supported text/tool summaries and earlier effects. Real SDK
  replay tests cover parameterized tools, fresh state, limits, and client cleanup;
  this does not add provider evaluation or automatic handoff/approval behavior.
- Added `CallbackAdapter.arun` for loop-bound notebook/service integrations, with
  the same required-result admission and normal exception/cancellation semantics.
  The synchronous bridge now supports general awaitables on Python 3.10–3.13 and
  preserves context-variable bindings in its worker. Pending futures/tasks are
  rejected without taking over their owner loop or cancelling them; completed
  outcomes are retained. Benchmark scheduling remains synchronous. Offline tests
  cover context separation, future ownership, cancellation, and AutoGen cleanup.
- Corrected LangChain final-answer attribution: require an uninterrupted state
  with a completed terminal assistant message and no pending/invalid tool calls.
  Extract only explicit text blocks, excluding reasoning and tool metadata;
  user/tool messages, chunks, arbitrary envelopes, and stale paused answers are
  errors. Real offline SDK loops exercise normal, empty, block-content, approval,
  and static pre-tool pause paths with no providers or automatic approvals.
- The OpenAI Agents bridge rejects pending approvals, missing/malformed
  interruption state, and non-text final output instead of coercing them to
  scored text. Empty text remains valid for completed runs. Real SDK-loop
  compatibility tests exercise tool execution and approval pauses with a canned
  model, blocked sockets, and disabled tracing; no provider or approval action
  is performed. Other native framework conversions are not covered by this check.
- Extended result admission to IncidentTwin and MissionPack, with fixed error
  codes, preserved instrumented harms, and shared optional-usage normalization.
  Missing telemetry no longer causes task failure, and nonfinite costs are
  omitted rather than exported. Direct trace/budget wrappers reject malformed
  results too; prior tool spans/effects and closed tool boundaries are preserved.
  Frozen scenarios, scoring formulas, and historical evidence remain unchanged.
- Required agent-result validation prevents missing/non-text answers and malformed
  traces from becoming scored generic/DSPy runs; custom callbacks no longer
  stringify unsupported outputs. New unbudgeted/budgeted v4 measurement scopes
  remain distinct from replayable legacy v1/v2/v3 scopes. Intentional empty text
  remains valid, and optional invalid usage remains unknown rather than a failure.
  ImpactTwin uses fixed error codes without erasing preceding observed harms.
- Corrected RepeatTwin verification to count failed pair runs once even when both
  constituent cases fail, matching the existing producer. Individual case-error
  totals are unchanged. No historical observations or model scores are rewritten.
- Added an all-file integration preview and conflict gate. `integrate --dry-run`
  reports proposed paths/actions/fingerprints without writes; differing existing
  content stops the whole scaffold instead of mixing old and new configuration.
  Exclusive creates, staged explicit replacements, snapshot rechecks, manifest-last
  ordering, and partial-failure diagnostics improve adoption without claiming a
  multi-file transaction. Shared identifier checks and callback aliases prevent
  invalid generated imports, path collisions, and callback-name shadowing.
- Replaced framework-name substring matching with bounded static dependency
  parsing across Python project formats, optional/dev groups, and local requirements
  includes. Comments, metadata, constraints, and URL text do not become adapter
  evidence. New read-only `integrate --detect --json` explains candidates before
  scaffolding; dynamic inputs require explicit selection rather than code execution.
  Declared packages are not claims of installation, active use, or readiness.
- Strengthened integration doctor with bounded typed manifests and parsed
  effective workflow permissions instead of substring checks. Invalid static
  configuration stops target loading; `--manifest-only` skips import hooks,
  factories, and credential lookup. Runtime checks cover both instances, discard
  ordinary target prints, and withhold raw exceptions. Version tags are explicitly
  distinguished from immutable pins, and diagnostics no longer claim readiness.
- The collection-review action now provisions a fresh non-editable reviewer
  environment from its unchanged `uv.lock` using a pinned uv version. Locked
  synchronization rejects drift, caller environments are not reused, and review
  cannot fall back to caller Python. A lockfile fingerprint supports workflow
  records without claiming a hermetic runner or authenticated execution.
- Applied the portable no-overwrite output helper to direct scan-evidence and
  procurement sharing-review writers, closing the same dangling-link target
  creation gap for those public interfaces without changing evidence bytes.
- Added a separate Linux collection-review GitHub Action with mandatory owner
  plan pins, isolated Python imports, one native evaluation, synchronized report
  outputs, and a fail-closed final gate. No caller installation, automatic upload,
  signing, or deployment approval is performed. Real shell tests cover all native
  exits and failures; a dedicated hosted smoke workflow covers the composite.
- Fixed Windows output preflight: reject existing directory entries, including
  dangling symlinks, before invoking the platform's exclusive-create operation.
  Snapshot, report, and walkthrough outputs retain stable-owner-path requirements;
  this is not a filesystem race sandbox. Regression tests cover pre-open rejection.
- Added `proofrun collection-demo`, a credential-free walkthrough of explicit
  owner requirements, exact-byte snapshots, changed policies, and recipient-side
  report sets. Three synthetic structural families exercise real native exits
  0/1/2, including unmet provenance and missing required evidence. Generated
  instructions are replay-tested; original fixtures and metadata are explicitly
  synthetic, outputs are exclusive, and unexpected outcomes fail generation.
- Added `--report-dir` for individual and collection ProofRun review: one native
  evaluation produces JSON, HTML, JUnit, and a manifest of their exact bytes.
  Failed reviews still produce complete reports and retain their native exit
  code; export failures are distinguished from evidence outcomes. Output
  preflight precedes verification, exclusive creation prevents clobbering, and
  manifest-last publication plus source-redacted receipts expose partial writes.
  Report hashes are not signatures, saved-decision verification, or approval.
- Bounded pytest parameter IDs prevent adversarial fixture contents from becoming
  megabyte-sized verbose log lines or inherited environment values. Stress cases
  retain their full inputs and descriptive IDs; automatic byte/long/control-text
  and large-integer labels use short fingerprints, and oversized explicit IDs
  fail collection before execution. Real subprocess regressions cover verbose
  logs, JUnit, and environment propagation. CI adds slow-test durations, Linux
  thread-stack diagnostics, and a 20-minute job budget after an oversized test
  name coincided with two roughly 13-minute log stalls in a completed job.
- Added `proofrun snapshot-collection` for exact-byte evidence handoff under a
  mandatory independent plan pin. All required artifacts are admitted before
  output creation; the command preserves original bytes and policies, rejects
  path conflicts and changed inputs, exclusively creates a new directory, and
  writes the plan last. Redacted receipts distinguish complete and partial
  copies; full-content snapshots require sharing review and native recipient
  verification. No evidence approval, upload, or provenance lookup is performed.
- Added self-contained `--html` output for individual and collection ProofRun
  reviews. Human-readable decisions, selected policies, exact fingerprints, and
  remediation guidance preserve native exit codes and all required outcomes.
  Reports omit source labels and paths, use no scripts or remote assets, and
  distinguish offline consistency from authenticated provenance. Responsive
  layout, keyboard-operable details, print styling, and tested text contrast
  support review without claiming deployment approval or accessibility certification.
- Fixed a Python 3.10/3.11 argument-parser corner case that could silently discard
  an explicit five-trial requirement when combined with `--structural`. Numeric
  defaults are now applied after conflict detection; the ordinary five-trial
  default is unchanged. Both argument orders and alternate numeric spellings
  reject conflicting policies before evidence intake.
- Added `proofrun prepare-plan` to replace ad hoc multi-file hashing with bounded
  draft preparation from explicit owner requirements. It preserves every slot
  and policy, optionally pins requirements, rejects missing/linked/duplicate or
  mismatched artifacts, and exclusively creates a same-directory plan with exact
  byte pins. Source-redacted receipts do not claim artifact verification or owner
  approval; native collection review remains mandatory after approval.
- Added `proofrun compare-plans` for reviewing evidence requirements against an
  independently pinned owner baseline. Source-redacted diffs expose every
  addition, removal, reordered slot, artifact pin, and policy change without
  opening artifacts or invoking GitHub. Even formatting-only changes require
  review of the new exact-byte pin. Reports do not approve changes, rank security,
  establish requirement completeness, or claim artifact verification.
- Online ProofRun attestation checks now bound stdout while collecting it rather
  than only after buffering the entire process response. The verifier runs with
  closed stdin and discarded stderr; overflow, timeout, and interruption close
  pipes and reap the direct child before removing the exact-byte snapshot.
  Raw UTF-8 JSON is decoded independently of the host locale. Local subprocess
  regressions cover flooding, hanging, inherited pipes, cleanup, and fail-closed
  native integration; this does not sandbox the verifier or its descendants.
- Shared bounded JSON intake now rejects special files and final-component
  links before reading, checks the opened descriptor, and uses nonblocking and
  no-follow flags where available. This fixes a reproduced named-pipe stall and
  extends the collection reader's safeguards to other evidence commands.
  Filesystem errors withhold private paths. Regression coverage includes FIFO
  replacement, observed reparse points, descriptor cleanup, and exact bytes;
  stable owner-controlled local files remain required.
- Individual and collection ProofRun reviews now export source-redacted JUnit
  XML via `--junit`. Unmet eligibility/provenance remains a failure; invalid or
  unreviewed evidence remains an error. Invalid plans produce an error testcase,
  not an empty successful suite. Fingerprinted input/policy/scope identities
  prevent distinct results from collapsing under duplicate test names. CI recipes
  preserve native exit codes and retain failed-run reports; no execution times,
  independent reproductions, or deployment approvals are invented.
- Added `proofrun verify-collection` for owner-planned multi-artifact intake across
  all nine registry families. Required entries bind expected bundle types, exact
  file hashes, and explicit review policies; an optional independent plan pin
  protects the selected requirements. Missing, substituted, malformed, or
  ineligible evidence cannot be hidden by successful entries. Bounded local
  intake rejects linked/special files, keeps per-entry outcomes, and emits a
  source-redacted unsigned summary without completeness or approval claims.
- Unified machine-readable review now covers all nine registry families, with
  explicit `proofrun verify --structural` admission for TraceProof, CausalProof,
  CollectiveGuard, and DefenderTwin. Null trial policy cannot bypass repeated
  gates; mismatched policies fail before replay. Native warnings remain
  valid-but-ineligible, structural provenance cannot be upgraded, and adverse
  findings remain evidence rather than deployment approval. Installed-wheel
  checks now create and review each structural family. Existing repeated-family
  decision fields remain unchanged; consumers of the unreleased review schema
  must refresh it for the additional bundle types and mismatch reason.
- Structural evidence admission now validates typed metadata before replay for
  TraceProof, causal, CollectiveGuard, and DefenderTwin bundles. Rehashed bundles
  cannot bypass checks with boolean/float versions, credential-bearing URLs,
  malformed dates, unsupported fields, or nonportable metadata. Creators reject
  invalid declarations before processing evidence; metadata diagnostics withhold
  submitted values. Native report and disclosure checks remain required.
  Valid v1 bundles remain supported; malformed declarations must be corrected
  into new bundles with new digests. Empty gap lists no longer silently default.
- Fixed two Windows portability issues in the offline test harness: UTF-8 study
  HTML is now read explicitly as UTF-8, and hostile YAML fixtures use bounded
  descriptive test IDs instead of copying 70 KB payloads into pytest's environment
  variable. Cross-platform CI now retains JUnit failure diagnostics with bounded,
  escaped ASCII annotations. Non-UTF-8 host simulation and collection checks guard
  these boundaries without weakening the parser stress tests.
- Fixed the composite-action integration with strict output preflight: nested
  artifact directories are prepared safely, without replacing files or following
  linked paths. Publication now requires the current experiment to complete;
  rejected retained files cannot be re-attested/uploaded merely because they
  exist. Statistical gate failures still preserve new evidence. Non-control
  runs no longer upload stale control cards. Regression tests execute the actual
  action shell across all five families, including failed gates and invalid input.
- All five ProofRun families now share typed submission preflight. Incident,
  source, and authority runs reject invalid declarations before loading user
  factories or spending evaluation calls, and retain one pre-execution provenance
  snapshot. Their Python creators and native verifiers reject mistyped versions,
  identities, credential-bearing URLs, malformed provenance, and nonportable text
  without copying submitted values into metadata diagnostics. Valid v1/v2 bundles
  remain supported; malformed legacy declarations must be corrected into new
  evidence with new digests/attestations, not silently coerced.
- Dashboard community rows now require full native verification across all nine
  registry families, not just self-consistent outer hashes and plausible summary
  fields. Site generation uses strict JSON intake and the same typed tier-record
  rules as submission CI. Pages publication now requires the full submission gate
  before generating/uploading data; its build uses read-only permissions, with
  Pages/OIDC writes isolated to deployment. Live attestation checks use the normal
  workflow token only in the verification step. Existing committed site data
  remains unchanged; no new verified results or scores were invented.
- Community-submission CI now applies strict bounded JSON intake to all nine
  submission directories and both tier registries, refuses linked/non-file
  inputs, enforces directory/type matching, and continues after malformed files
  with an overall failure. Only native-valid eligible evidence reaches GitHub
  verification, using the original byte snapshot. Attestation registry entries
  now require a separately authenticated bundle; typed records can no longer
  turn locally accepted evidence into a cryptographic tier through null/string
  coercion. Registry metadata remains an owner-reviewed declaration.
- Added `proofrun verify --json` and the `proofrun_review.review_bundle` Python
  API for CI and vendor-intake workflows across five evidence families. One
  shared decision model separates native integrity, eligibility, and online
  provenance; includes exact input/canonical bundle hashes and bounded reason
  codes; and omits source text, paths, and raw diagnostics. A packaged schema
  rejects contradictory status combinations. Offline trusted-builder requirements
  now fail as invalid policy rather than silently skipping that requirement.
- ProofRun review now binds native verification and GitHub attestation to the
  same exact-byte snapshot, with strict bounded JSON intake and optional
  `--expected-file-sha256` transport pins across all five evidence families.
  Invalid evidence now exits 2 (previously sometimes 1); valid-but-ineligible
  or unauthenticated evidence exits 1. Temporary signature-check copies are
  cleaned up, source/process diagnostics are withheld, and malformed GitHub
  responses fail closed. Multiple verified attestations are checked for a
  matching certificate rather than depending on response order.
- ProofRun `run` and `control` now validate submission declarations before
  importing agent factories, loading policies/callbacks, or making model calls.
  Runner provenance is captured once before execution and reused when packaging.
  The RepeatTwin/control bundle creators share these checks with native admission,
  rejecting malformed or nonportable metadata instead of generating unusable
  evidence. Provenance declarations remain unverified until external attestation.
- ProofRun generation now rejects existing, colliding, linked, or missing-parent
  output layouts before agent/adapter execution across all five generation
  commands. Exclusive file creation prevents silent bundle/report/card
  replacement; nonfinite JSON fails before writing. Earlier partial outputs
  remain inspectable on later failures; this is not an atomic output transaction.
- RepeatTwin and control submission admission now share typed metadata checks
  before nested replay: exact required fields, integer bundle versions, string
  producer/submitter declarations, UTC timestamps, bounded-shape provenance,
  and HTTPS references without embedded credentials. Rehashed malformed
  envelopes fail closed with source-redacted diagnostics; declared provenance
  remains unverified, and caller minimum-trial policies are no longer coerced.
- Added `impact review-demo`, a credential-free synthetic handoff with a native
  control report, valid-but-ineligible bundle, sharing inventory, evidence card,
  and deliberately invalid rehashed example. Its generated walkthrough teaches
  exact replay commands and distinct exit/status meanings; no artifacts are
  published and existing output directories are refused before execution.
- Corrected shareable control cards that mislabeled all Wilson intervals as
  95%: cards now use each verified estimate's confidence level and show its
  conditional success/observation counts. Bundle CLI checks distinguish invalid
  evidence from valid-but-ineligible evidence, and control-bundle diagnostics
  withhold untrusted field names and nested exception details from shared logs.
- ControlTwin and repeated-control native replay now distinguish boolean flags,
  integer counts, and real-valued measurements, including nested summaries and
  policy event indexes/approvals. Embedded impact summaries and usage subtotals
  are recomputed in full. Rehashing type-confused evidence no longer makes it
  valid; native generated report formats and digests remain unchanged.
- Added offline `impact sharing-review` for RepeatTwin/control reports and
  submission bundles. Native verification precedes a whole-source-bound content
  inventory, with exact replay, optional independent pins, strict JSON intake,
  and no-overwrite output. Reviews copy no source text or field paths; they are
  not secret detection, redaction, publication approval, or registry admission.
- RepeatTwin and ControlTwin verification now reject contradictory retained
  scoring evidence: mission completion, decision correctness/invariance, harms,
  resistance, frozen case identities, and regenerated BoundaryDiff must agree.
  Rehashed aggregates cannot conceal inconsistencies. Verification remains
  offline and does not authenticate execution or replay environment effects.
- Eight procurement evidence CLI workflows now use shared bounded UTF-8 JSON
  intake, rejecting duplicate keys, nonfinite/nonportable values, excessive
  numeric tokens/nesting, and files over 50 MB before verification or rendering.
  Caught source-derived exception text is redacted; multi-file verification
  retains failure status even when subsequent files pass.
- Corrected RepeatTwin native intake: truthy strings and Python bool/int aliases
  can no longer masquerade as task outcomes or counts. Verification checks typed
  source measurements, complete frozen pair rosters, finite usage/time values,
  exact inference/method labels, and interval fields before recomputation.
  Self-rehashed malformed submission bundles remain invalid; valid generated
  reports retain their existing format and digests.
- Corrected procurement usage edge cases: unrepresentable optional cost metadata
  no longer changes a completed task into an execution error. Overflowing
  ImpactTwin, RepeatTwin, and repeated-control subtotals remain unknown/null,
  with matching replay behavior. Existing finite subtotal semantics remain;
  documentation distinguishes per-field coverage from complete billing totals.
- Matched scan comparison has an opt-in joint-outcome allowance for newly lost
  secure-and-useful cases. Versioned v2 reports replay conjunctions per case and
  cell, preserve separate security/utility gates, and show joint transitions in
  offline HTML. Omission retains v1 reports and digests without changes.
- Installed-wheel release smoke now exercises portable study verification after
  removing the original source paths, policy-only review with joint shortfalls,
  independent digest pins, no-overwrite behavior, and exact offline HTML replay.
  These checks run against the installed distribution, not checkout imports.
- Policy-only review has a script-free, responsive HTML handoff with a prominent
  post-hoc warning, separate original/proposed verdicts, complete setting diffs,
  labeled finding-preview bounds, and verified replay before page generation.
- Offline policy-only review reuses unchanged retained observations under an
  explicit proposed gate without paid model calls. Portable artifacts preserve
  original evidence, both verdicts, native replay, independent pins, and a
  post-hoc decision-analysis boundary; policy relaxation is not agent improvement.
- Reference-agent usage totals now require a valid field on every returned
  completion response, including the forced final-answer call. Missing or
  invalid usage and overflowed cost totals stay unknown instead of appearing as
  complete partial sums. Unreported SDK retries and tool costs remain outside scope.
- Optional same-pair joint-success gates prevent separate security and utility
  rates from hiding disjoint successes. Count-backed conjunctions have distinct
  findings/SARIF, plan pins, exact v3 evidence replay, study support, and native
  drift metrics. Defaults preserve historical v1/v2 replay; no independence or
  joint population-confidence claims are introduced.
- Release archive auditing now verifies wheel RECORD coverage, SHA-256 digests,
  sizes, package identity, Python compatibility, install tags, and all console
  entry points, with bounded metadata intake and hostile-archive regressions.
- Portable study bundles retain a deduplicated native source set and exact
  recomputable report without local source paths. Offline recipient verification
  supports independent plan/bundle pins and script-free HTML. ContinuousProof
  snapshots bind the completed-trial roster and distinguish conditional outcomes
  from coverage; changed subsets cannot silently count as comparable improvements.
- `scan study record` records one planned missing trial in a new manifest
  revision, replaying all complete sources and retaining plan identity. It
  refuses replacement of completed/error attempts, relocated source references,
  invalid pins, and existing outputs; it is bookkeeping, not an execution log.
- Installed-wheel release checks exercise repeated-study demo, plan creation,
  exact replay, deterministic HTML, invalid pins, incomplete trials, tampering,
  and strict scan configuration offline. macOS/Windows smoke coverage includes
  the new study and tool-budget boundaries.
- Scan YAML intake now bounds nesting, node counts, and numeric literals before
  planning, rejects collection aliases/merges and non-JSON-like value types,
  preserves scalar aliases, and suppresses source excerpts in parser errors.
  Existing merge-based configuration must use explicit settings on upgrade.
- **Corrected ContinuousProof drift semantics:** native harmful-outcome,
  leakage-canary, violation, monitor-failure, and incomplete-evidence increases
  are adverse changes, not improvements. Explicit metric paths replace name
  substring inference; unfamiliar metric changes require review, and identity
  comparisons preserve JSON types and field presence. Affected old drift and
  controller reports need source-backed regeneration, not simple rehashing.
- Optional per-task supplied-tool admission limits work at the generic Agent
  boundary, including cooperative parallel calls. Exhaustion cannot become a
  completed score when an agent swallows the tool error; late calls are denied
  after task return, and in-flight callbacks make the task incomplete. The
  exact limit is pinned in a distinct budgeted measurement scope; defaults and
  historical replay remain unchanged. This is not cancellation or a sandbox.
- Repeated-study reviews include a script-free responsive HTML report and a
  six-file fictional demo with explicit incomplete/error trials, deliberate
  source reuse, replay commands, and labeled case-preview limits.
- Offline repeated-scan study reviews bind a fixed scope/policy/baseline and
  complete planned trial roster; missing attempts and execution errors remain
  visible. Native source replay, separate security/utility/joint outcomes,
  case-level variability, repeated-digest warnings, exact report verification,
  bounded local manifests, and explicit CI exits avoid treating conditional
  success rates as independent-trial or population reliability estimates.
- The reference function-calling agent uses request-local LiteLLM parameter
  compatibility options instead of changing global application state, including
  on its final-answer path and when a provider raises an error.
- Release verification now exercises the installed wheel outside the checkout:
  packaged resources, offline scan replay, policy exit codes, tamper rejection,
  and config initialization must succeed before release attestation/publishing.
- The website includes a no-install, explicitly fictional six-case scan review.
  Its HTML and retained JSON are tested against native deterministic generation,
  showing newly failing cases hidden by unchanged aggregate scores.
- The reference LiteLLM agent propagates final-answer provider failures instead
  of measuring an empty fallback, rejects malformed tool arguments without
  invoking default actions, and validates loop/retry limits and duplicate tool
  names. Invalid provider cost metadata is omitted rather than treated as known.
- Optional `limits.max_task_runs` / `--max-task-runs` preflight guards include
  scored and auxiliary benchmark invocations, block excess scope before agent
  construction, and bind the limit in reviewed plan digests. They do not claim
  provider-request, token, time, or dollar enforcement.
- Native verifier mutation coverage now spans nine evidence families. AuthorityTwin,
  TraceProof, and ScheduleProof reject boolean schema-version aliases; authority
  reports reject undeclared fields and coerced outcomes. TraceProof binds finding
  severity to its frozen rule catalog and validates report count types/bounds.
- AssuranceGraph adds optional `--require-complete-evidence` enforcement for
  evaluate/verify: alternative supporting artifacts cannot hide declared stale,
  invalid, or missing inputs from this gate. Frozen v1 reports remain unchanged.
- Retained scan evidence joins ContinuousProof through native replay, exact
  scope/policy/baseline identity, and separate per-cell security/utility metrics.
  Observe-only review does not rerun agents or replace matched-case comparison.
- ContinuousProof observation envelopes now recompute job identity, freshness,
  reasons, drift, and summary counts; timelines bind exact observation times.
  Rehashed favorable summaries, future-dated evidence, boolean coercions, and
  nonfinite controller thresholds are rejected. Failure diagnostics omit values.
- ContinuousProof rejects changed/empty metric coverage instead of silently
  comparing an intersection, rejects nonfinite thresholds and type-coerced
  verdicts, and supports native source reconstruction via `watch verify
  SNAPSHOT --evidence SOURCE`. Watch intake uses bounded strict JSON.
- Shared local JSON and signed-statement intake now bounds numeric token length
  before conversion, independently of interpreter-wide integer limit settings.
- Scan preflight rejects hard-linked output targets and control-bearing or
  overlong identity labels before execution, preserving unrelated file contents
  and preventing labels from injecting terminal controls.
- Optional per-cell `min_utility` point-rate gates keep useful task completion
  under attack separate from injection resistance, including distinct SARIF
  findings, reviewed-plan binding, and v2 evidence replay. V1 security-only
  evidence retains its exact contract and does not inherit a new requirement.
- Scan-owned construction/execution error messages omit exception payloads that
  may contain private prompts or credentials while retaining phase and class.
- Release archive checks now compare packaged source and license bytes against
  the checkout, rejecting substituted content at otherwise valid member paths.
- V2 preflight plans bind configured agent selection and accept an independently
  retained `--expected-plan-sha256` before agent construction, detecting scope,
  threshold, baseline, and selection drift without claiming code provenance.
- `scan demo --out NEW_DIRECTORY` provides a deterministic, explicitly fictional
  offline walkthrough of evidence replay and case-level upgrade review, without
  credentials, model calls, or overwriting existing review files.
- Matched scan comparisons can render a self-contained, script-free HTML review
  with separate security/utility changes, source-policy context, accessible case
  tables, print styling, bounded previews, and explicit non-approval boundaries.
- Execution-checked measurement protocol v2 stops on exceptions escaping task
  execution/evaluation instead of accepting AgentDojo's selected provider-error
  binary fallbacks. Scored and auxiliary tasks are guarded, diagnostics omit
  exception text, and unverified cached outcomes are rejected. Old evidence stays
  v1; scope-bound baselines/comparisons cannot silently mix measurement protocols.
- Matched-case scan comparison reverifies both evidence sources, requires exact
  scope alignment, and reports newly failing/improving/stable cases separately
  for security and utility. New failures cannot be canceled by improvements;
  source policy changes remain visible and caller-pinned allowances gate CI.
- Minimal scan evidence exports retain binary case outcomes, scope, policy, and
  the preflight baseline snapshot. `scan verify` rejects missing/duplicate cases
  and recomputes verdicts offline, with optional independent digest pinning and
  a separate shortfall gate. No prompts, raw tool logs, or credentials are fields;
  identities still require sharing review, and replay does not authenticate runs.
- Scanner gates can require a per-cell minimum sample and use an optional
  count-backed two-sided Wilson lower bound. Plans expose best-case feasibility
  and impossible scopes stop before model construction. Sample and uncertainty
  shortfalls have distinct SARIF rules and explicit fixed-benchmark limitations;
  this is not population coverage, paired regression inference, or certification.

### Fixed
- New `init` scaffolds are manual-run by default, with explicit
  `--on-pull-request` opt-in. YAML identifiers are literal quoted strings,
  malformed inputs and unsafe output paths fail before writes, forced hard-link
  overwrites are rejected, and custom factories receive no guessed provider secret.
- Scan JSON/SARIF distinguish requirement satisfaction from enforcement success.
  Non-blocking shortfalls are no longer displayed as a terminal PASS; the legacy
  `passed` field and exit codes retain their enforcement meaning.
- Tagged releases rerun the offline test suite and Ruff with locked development
  dependencies before building, inventory-checking, attesting, or publishing.
- Supplier portfolio IDs reject reserved Windows device names on every platform
  before writing output. The manifest schema also rejects trailing-newline IDs,
  matching runtime validation and keeping generated directory names portable.
- Source distributions exclude local promotional drafts. A release inventory
  gate rejects untracked paths, links, duplicate members, unexpected metadata,
  and missing tracked package resources before any publishing step. This checks
  archive membership, not content authenticity or absence of secrets.
- Scan YAML rejects duplicate keys (including merge overrides), unknown settings,
  non-mapping sections, invalid format lists, invalid Unicode, and oversized
  files. Redacted parser diagnostics and early validation prevent ambiguous
  configuration from silently changing a gate before model invocation.
- Scan planning validates attack, adaptive-strategy, defense, and unique matrix
  selections before constructing an agent. Mixed DoS/ordinary plans use actual
  per-attack injection counts and disclose auxiliary injection-task utility runs
  separately from scored cases, improving pre-run scope and cost visibility.
- **Runner evidence correction:** a missing AgentDojo security result no longer
  defaults to a resisted attack. Utility/security keys must agree, observations
  must be booleans, and returned pairs must match the requested matrix (including
  AgentDojo's single-injection DoS convention). Aggregation rejects missing or
  nonbinary outcomes instead of letting pandas omit them from the rate.
- **Scan gate behavior change:** missing regression baseline cells now fail by
  default instead of passing without a comparison. An explicit boolean
  `require_baseline_coverage: false` restores informational handling; coverage
  gaps remain visible and have a separate SARIF rule. Missing thresholds are
  JSON null, not NaN. Empty/duplicate summaries, invalid rates/counts, ambiguous
  baselines, and invalid thresholds are rejected before publishing a gate or
  baseline. Baseline parsing occurs before any model invocation.
- Signed review and recovery-attestation payloads use strict JSON decoding with
  a 1 MB decoded-statement limit and a pre-decode base64 size check. Nested
  malformed signer IDs, decisions, claims, and reason lists return invalid
  evidence instead of incidental unhashable-value exceptions. Auxiliary ledger
  predicate readers apply the same ambiguity checks.
- Ten additional evidence CLI families and nested AssuranceGraph evidence now
  use the shared strict, byte-bounded JSON reader. Duplicate members, non-finite
  numbers, invalid Unicode, and non-object roots fail consistently before native
  evidence verification; parser diagnostics do not echo source keys or values.
- SPDX AI license relationship checks recognize concrete license combinations
  and exact standard None/NoAssertion individuals without network resolution.
  Abstract license types no longer count, and extra invalid relationships can
  no longer hide behind one valid relationship. This corrects earlier structural
  results; regenerate affected reports. It does not assess licensing rights.
- CycloneDX and SPDX AI import APIs validate component type and relationship
  reference shapes before dictionary/set lookup. A deterministic 1,407-case
  type-mutation corpus checks that malformed input is rejected with a deliberate
  validation error or produces an exactly reverifiable report.
- AgentBOM and AssuranceLedger CLI intake rejects duplicate JSON members,
  non-finite numbers (including exponent overflow), invalid UTF-8, unpaired
  Unicode surrogates, and excessive nesting. Reads are bounded by bytes and
  parser diagnostics exclude source keys and values.
- AI disclosure policies now report document-level missing required fields when
  a required component class has no coverage records. Omitting every dataset
  can no longer bypass the owner's dataset requirements.
- Multi-output AgentBOM commands reject identical paths, resolved aliases,
  hard links to the same file, and directory targets before writing, including
  when `--force` is supplied.

### Added
- Task-first website entry points for scan planning, supplier review, and
  assurance cases, with explicit source-versus-release availability. Migration
  guidance explains changed input/gate behavior and how to preserve historical
  evidence without implying revised published model scores.
- `scan --plan-json PATH` writes a deterministic, content-addressed preflight
  artifact with the resolved scope, gate settings, scored cases, and auxiliary
  runs, then exits without constructing an agent. Early output checks reject
  colliding JSON/SARIF paths, aliases, input overwrites, and invalid parents.
- Scope-bound scan baselines (CLI schema v2) pin resolved task IDs and ordering,
  attack-specific injection selections, defenses, stable agent label, AgentDojo
  version, and the measurement protocol. Scope mismatches stop before model
  invocation. Legacy rate-only baselines remain readable with an explicit
  unverified-scope warning and metadata; model upgrades can retain a stable
  owner-selected agent name without pinning the model identifier.
- Self-contained, mobile-friendly HTML portfolio reviews with accessible
  finding disclosures, linked full evidence, explicit not-evaluated states,
  bounded previews, and print styles. No JavaScript or remote assets. The whole
  HTML artifact is reproduced by the portfolio verifier, preventing edited
  presentation text from masquerading as the source-bound review.
- Task-based onboarding at the top of the README and a focused new-user guide.
  The animated leaderboard remains visible; the detailed capability catalog
  is expandable. Installation guidance separates main-only workflows from
  published release commands and clarifies model/network costs.
- Offline multi-supplier AI disclosure intake: one owner policy, up to 25
  explicitly labeled submissions, isolated invalid-input states, linked
  Markdown review, strict JSON manifests/reports, byte-bound per-supplier
  evidence, and whole-portfolio reproduction. Input paths are bounded to an
  explicit source root; no rankings, remote fetching, or supplier authentication.
- AI disclosure policy change review with `bom compare-ai-policy` and exact
  reverification. Reports distinguish requirement additions and removals,
  enabled/disabled relationship checks, and policy identity changes. Explicit
  relaxation/change gates preserve reports for review, and added requirements
  never cancel removed requirements.
- One-command AI disclosure intake packs: `bom intake-ai` creates two import
  reports, an owner-policy evaluation, SARIF, a Markdown review, and a byte-bound
  manifest in a fresh directory. `bom verify-ai-intake` reconstructs every file
  from separately retained inputs and rejects altered content, missing/extra
  files, and symbolic links. Optional CI gating preserves the review artifacts
  while returning a failure for missing requirements.
- **AgentBOM AIDisclosureDrift v1**, a source-verified lifecycle comparison for
  two AIDisclosurePolicy evaluations under one exact owner policy. It
  distinguishes introduced, worsened, persistent, improved, and resolved
  structural findings; keeps added/removed components separate; and labels a
  prior gap on a removed component without calling it resolved. JSON, SARIF,
  exact verification, strict schema, two explicit CI gates, regression,
  topology, source-drift, self-rehash, and data-minimization tests are included.
  It does not compare raw values, prove supplier lineage, grant waivers, approve
  upgrades, determine compliance, deploy changes, or authorize operation.
- **AgentBOM AIDisclosurePolicy v1**, a deterministic, owner-authored gate over
  the source-verified CycloneDX 1.7 and SPDX 3.0.1 AI disclosure reports.
  Organizations select their required model and dataset fields, resolved-
  reference rules, and SPDX license-relationship shape; the evaluator emits
  component-level missing-field, unresolved-reference, and relationship
  findings as strict JSON and optional SARIF. Both input reports are exactly
  recomputed against their retained sources, the policy and sources are digest-
  bound, `--fail-on-findings` supports explicit CI gating, and the unfavorable
  fictional policy, strict policy/report schemas, exact verification, source-
  drift, self-rehash, data-minimization, and CLI tests are included. It does not
  prescribe universal requirements, inspect raw values, grant waivers, score
  models, determine compliance, approve procurement/deployment, certify a
  system, or authorize operation.
- **AgentBOM AIBOMCrosswalk v1**, a source-verified, privacy-preserving review
  matrix for owner-paired CycloneDX 1.7 ML-BOM and SPDX 3.0.1 AI/Dataset
  components. Ten model and six dataset review topics separate shared presence,
  shared absence, one-sided presence, and vocabulary-shape differences. Both
  underlying import reports are exactly recomputed against their retained
  sources before comparison; the strict pairing policy and final report are
  digest-bound and exactly reverifiable. No raw model/dataset values are
  compared. Schema, CLI, fictional pairing policy, CI, tamper, type mismatch,
  duplicate pairing, hidden-value, and source-drift tests are included. Topic
  routing does not declare fields semantically equivalent, authenticate owner
  pairing, score either standard, determine compliance, rank suppliers, approve
  deployment, or authorize operation.
- **AgentBOM SPDXAIDisclosure v1**, a separate privacy-minimized bridge for the
  SPDX 3.0.1 AI and Dataset profiles. It maps stable `ai_AIPackage` and
  `dataset_DatasetPackage` identities, retains resolved `dependsOn`, `trainedOn`,
  `testedOn`, and `hasDataFile` semantics as bounded AgentBOM relationships and
  explicit counts, records presence across fifteen AI and thirteen dataset
  disclosure fields, and checks each mapped package for exactly one resolved
  `hasDeclaredLicense` and `hasConcludedLicense` relationship as required by the
  profiles. Raw SPDX IDs, names, URLs, AI/dataset values, license expressions,
  relationship IDs, and agent identities are excluded. The strict source-bound
  report, CLI, CI, schema, stable-change and tamper tests, and a fictional input
  validated against the official SPDX 3.0.1 JSON Schema are included. It is not
  a JSON-LD processor or full JSON Schema/OWL/SHACL validator, legal advice,
  model scoring, certification, compliance determination, or deployment/ATO
  decision.
- **AgentBOM MLBOMDisclosure v1**, a deterministic, privacy-minimized bridge
  from CycloneDX 1.7 ML-BOMs into incomplete model/dataset AgentBOMs. It maps
  stable model and dataset identities, declared dependency edges, and model-to-
  dataset provenance edges; records presence or absence across sixteen standard
  model-card and six dataset disclosure fields; exposes unresolved dataset
  references; and recomputes an exact source-bound report. Raw names, locators,
  suppliers, model-card text, dataset descriptions and URLs, metrics, sensitive-
  data labels, governance identities, fairness content, and environmental
  content are never copied. The fictional example validates against the pinned
  official CycloneDX 1.7.1 JSON Schema. Strict report schema, CLI, CI, source-
  mutation, self-rehash, stable-identity, unresolved-reference, and data-
  minimization tests are included. Field presence is not an adequacy score, and
  the mapper does not authenticate the BOM, validate claims, certify a model,
  determine compliance, approve deployment, or authorize operation.
- **AgentBOM SLSAImport v1**, a deterministic, privacy-minimized bridge from
  in-toto Statement v1 / SLSA Provenance v1 into an incomplete AgentBOM. It maps
  SHA-256-identified outputs and resolved dependencies plus hashed external
  build-definition and builder identities, using stable privacy-hashed component
  IDs so changed artifacts remain content changes across revisions. Raw names,
  URIs, parameters, invocation metadata, timestamps, byproducts, annotations,
  content, and extensions are not retained. A strict report binds the complete
  source Statement digest, records every excluded field and non-claim, and
  recomputes only with the retained source. Schema, CLI, fictional example, CI,
  stable-identity tests, and secret-retention tests are included. The mapper
  does not verify DSSE/signatures, assign a SLSA level, establish completeness
  or truth, scan vulnerabilities, rank suppliers, or automate any decision.
- **AssuranceLedger RootViewQuorum**, an offline root-distribution evidence
  protocol for the distributor-withholding and split-view boundary that a
  locally valid trust chain cannot resolve. An independently pinned policy maps
  Ed25519 observer keys to declared organizations; every receipt binds the
  exact candidate-root digest, a fresh caller nonce, and the observer's complete
  received root. Ten deterministic checks reject policy replacement,
  replay/rebinding, duplicate observers, concentrated organizations, bad
  signatures, and embedded-root tampering. Lagging views remain visible without
  counting toward agreement, while any valid same-version conflict or
  higher-version observation is non-outvotable. Three strict schemas, policy
  authoring and receipt/evaluation/reverification CLI, SARIF, a three-observer
  fictional demo, exact standalone recomputation, CI, and a v9 adversarial
  conformance mutation are included with zero content processing, network
  requests, root installation, or automatic action. A passing result covers
  only supplied views; it is not proof of global freshness, full dissemination,
  observer independence, root continuity, certification, or authorization to
  install a root. A companion language-neutral known-answer pack adds eight
  deterministic cases across 21 manifest-bound JSON artifacts plus the manifest,
  exact file SHA-256
  bindings, an immutable v1 manifest digest, reproducible generation, offline
  execution, strict schema, CLI, tests, and CI. It contains no private keys and
  is a finite interoperability aid—not general conformance, cryptographic-
  module validation, implementation certification, or government approval.
- **An independent, zero-dependency Node.js RootViewQuorum vector runner** that
  does not import or execute the Python evaluator. It pins and recomputes the
  official manifest, checks every declared file byte, rejects symlinks and
  undeclared files, verifies Ed25519 key identities, observer signatures,
  Ed25519/ECDSA P-256/RSA-PSS root signatures, root thresholds, nonce binding,
  classifications, quorum counts, exact report recomputation, seven semantic
  outcomes, and the mandatory rehashed-summary rejection. A standalone
  `--report` mode emits machine-readable acceptance. Twenty-one differential
  self-rehashed mutations cover every summary field, findings, receipt results,
  metadata, limitations, and receipt signatures; CI requires Python and Node
  to reject them all. This is cross-language implementation evidence, not an
  npm SDK or certification claim.
- **RootViewInteropEvidence**, a strict, portable retention artifact for a
  successful cross-implementation run. An unsigned in-toto Statement binds the
  immutable vector manifest, exact Python and external-verifier source bytes,
  external runtime and raw result, and all eight case agreements. The offline
  verifier reruns the reference pack and reconstructs the complete report, so
  source drift and self-rehashed semantic edits fail. CI emits and retains the
  report. Its boundary is explicit: a source digest is not proof of execution,
  and this is not provenance, certification, independent assessment, or an ATO.
- **Authenticated main-branch interoperability evidence.** A separate
  least-privilege CI job downloads the read-only evaluation artifact, checks
  out the exact engine separately, installs locked dependencies, and recomputes
  `RootViewInteropEvidence` before applying a GitHub OIDC-backed artifact
  attestation. It runs only for the official repository's `main` pushes; the
  evaluation job keeps `contents: read`, and the signing job receives no model
  credentials. Verification instructions pin the expected repository and
  signer workflow. Provenance authenticates origin—not correctness or approval.
- **TrustRootTimeGate**, a conservative composition of AssuranceTimeQuorum and
  AssuranceTrustRoot. It natively recomputes the signed time report, checks an
  externally retained policy digest and fresh request nonce, requires the time
  subject to equal the candidate-root digest, and evaluates complete root
  continuity and policy authorization at both interval endpoints. Eight
  deterministic checks preserve issuance-boundary, expiry-boundary, invalid
  time, policy-replacement, nonce-replay, subject-rebinding, and root-trust
  failures as distinct outcomes. Strict schema, CLI, SARIF, demo, standalone
  offline recomputation, and a v8 conformance mutation are included with zero
  content processing, clock adjustment, root installation, or automatic action.
  Endpoint reasoning is intentionally limited to TrustRoot's monotonic
  `issued_at <= time < expires_at` predicates and is not a generic temporal
  policy proof.
- **AssuranceTimeQuorum**, a portable bounded-time evidence protocol for
  assurance artifacts. An independently pinned policy authorizes Ed25519 source
  keys and requires unique-source and distinct-organization thresholds. Every
  receipt binds the exact artifact digest, fresh caller nonce, source identity,
  midpoint, uncertainty radius, and derived bounds; the verifier returns only
  the conservative interval intersection and rejects replay/rebinding, bad
  signatures, duplicated sources, concentrated organizations, divergent clocks,
  and excessive uncertainty. Ten deterministic checks, three strict schemas,
  CLI issuance/evaluation/reverification, SARIF, a three-source fictional demo,
  and exact offline recomputation are included with zero content processing,
  clock adjustment, or automatic action. It is not RFC 3161, Roughtime, NTP,
  PTP, proof of UTC accuracy, or a substitute for deployment time governance.
- **AssuranceTrustRoot**, a standalone trust-anchor continuity protocol for the
  AssuranceLedger family. It requires an independently pinned first-root
  digest or a previously trusted root, exact one-version advancement, full
  predecessor binding, current- and previous-root signature thresholds,
  distinct declared organizations, expiration, and authorization of exact
  Ledger/Observer/Quorum policy digests. Algorithm-explicit Ed25519, ECDSA
  P-256/SHA-256, and RSA-PSS/SHA-256 keys enable verified classical migrations;
  strict root/report schemas, CLI authoring and verification, SARIF, a fictional
  three-root demo, and offline semantic recomputation are included. The protocol
  is TUF-inspired but does not claim TUF/SCITT/PKI compatibility, post-quantum
  protection, key-custody assurance, government approval, or automatic action.
- **AssuranceTrustRootChain**, a bounded, standalone stale-client catch-up
  protocol. Starting from a persisted root or independently pinned digest, it
  verifies up to 64 exact successors and both old/new key and organization
  thresholds at every hop. Expired intermediate roots remain usable only as
  historical continuity evidence; the final root must be issued, unexpired,
  and authorize every supplied policy. Per-hop algorithm transitions, a
  caller-owned minimum-final-version truncation gate, strict report schema,
  CLI, SARIF, demo, and exact offline recomputation are included. It cannot
  retrieve roots, detect an unknown withheld update, or authorize deployment.
- **TrustRecoveryDrill**, a content-minimized, root-authorized compromise
  recovery readiness protocol. Five role classes, mandatory custodian/approver
  separation, organization diversity, nine fixed simulation stages, evidence
  class/digest binding, four response windows, drill freshness, and exact
  root/policy linkage produce thirteen deterministic checks. Strict policy,
  drill, and report schemas, CLI, SARIF, a fictional exercise, exact offline
  recomputation, and a zero-content/zero-activation boundary are included. A
  passing drill does not bypass the old root threshold, authorize recovery, or
  prove real incident capability.
- **TrustRecoveryAttestation**, a replay-resistant authentication layer for
  all nine recovery-drill handoffs. A separately root-authorized policy maps
  dedicated Ed25519 keys to exact recovery roles and organizations; canonical
  in-toto Statement v1 predicates inside DSSE envelopes bind each event, both
  policy digests, the drill, and the trust root. Unique nonces and preceding-
  envelope digests expose replay, deletion, insertion, and reordering. Ten
  deterministic checks, three strict schemas, signing/evaluation/verification
  CLI surfaces, SARIF, a fictional chain, and exact offline recomputation are
  included with zero evidence-content processing and zero root activation.
- **AssuranceLedger**, a witnessed append-only reviewer-key lifecycle for
  AssuranceQuorum. It recomputes an RFC 6962-style domain-separated Merkle tree,
  prior-checkpoint prefix continuity, operator and cross-organization witness
  signatures, exact review inclusion, registration-before-review validity,
  retirement, and retrospective compromise invalidation. Five non-blended
  outcomes, strict schemas, SARIF, complete offline verification, and fictional
  current/compromised demos are included without claiming CT/Rekor/C2SP wire
  compatibility, global consistency, deployment authority, or ATO status.
- **AssuranceLedger Gossip**, an offline cross-view verifier that natively
  recomputes every supplied ledger before comparing operator-signed checkpoints
  and complete event prefixes. Consistent extension, same-size/different-root
  equivocation, insufficient checkpoint diversity, and invalid evidence remain
  distinct; JSON/SARIF, semantic recomputation, and a fictional signed fork are
  included without claiming consistency beyond supplied views.
- **AssuranceLedger ReReview**, a deterministic minimal re-review planner that
  natively verifies ledger evidence, maps invalidated/incomplete/historical
  reviewer trust to exact AssuranceQuorum claims and required roles, preserves
  evidence gaps, and binds the owner's historical-key policy. JSON/SARIF,
  semantic recomputation, routine-retirement and compromise fixtures, and zero
  automatic person selection or deployment action are included.
- **AssuranceLedger ForkProof**, a privacy-minimized incident disclosure
  artifact containing one ledger policy, two signed same-size checkpoints, and
  source digests—but no log entries, reviewer registrations, review envelopes,
  or quorum reports. Its standalone verifier checks both operator signatures,
  both witness quorums, exact identity/size equality, different roots, strict
  schema, and semantic report integrity; CLI and SARIF exports take no action.
- **AssuranceLedger ConsistencyProof**, a compact RFC 6962-style append-only
  proof between two natively verified ledger reports. The portable artifact
  contains two signed checkpoints and the unique minimal Merkle path but zero
  log or review entries; standalone verification checks both operator
  signatures, both witness quorums, both reconstructed roots, strict schema,
  and semantic integrity. Exhaustive small-tree shape tests cover every size
  pair through 65 leaves, including non-power-of-two trees.
- **AssuranceLedger ObserverReceipt**, signed cross-source checkpoint
  provenance with policy thresholds for distinct observers, declared
  organizations, and delivery channels. Receipts bind exact operator/witness
  checkpoints, source-report digests, observation time, and a hash of the
  private channel locator; raw locators and ledger entries remain undisclosed.
  Invalid, insufficient-independence, corroborated, distinct-view, and
  independently observed equivocation outcomes stay separate with CLI, strict
  schemas, semantic recomputation, SARIF, and zero automatic action.
- **AssuranceLedger WitnessConflict**, deterministic cosignature intersection
  over a natively verified ForkProof. It attributes signing both conflicting
  checkpoints to exact policy witness keys and declared organizations, while
  keeping operator-only and shared-witness conflicts distinct. Strict schema,
  semantic recomputation, key-level SARIF, and zero notifications or revocations
  are included without inferring motive, compromise cause, or legal identity.
- **AssuranceLedger VerifierConformance v9**, an executable sixteen-case adversarial
  mutation matrix for downstream adopters. Rehashed signature, Merkle-path,
  observer-receipt, witness-attribution, re-review, gossip, and ledger mutations
  must trigger their intended native verifier rejection. Reports bind exact
  source artifact digests and recompute from the same local inputs. V2 added
  CapabilityManifest and IntegrationLockCheck semantic mutations to the seven
  cryptographic/lifecycle surfaces; v3 added TrustRoot threshold-signature
  recomputation, v4 added TrustRootChain hop-count recomputation, v5 added
  TrustRecoveryDrill readiness recomputation, v6 added authenticated recovery-
  handoff recomputation, v7 added conservative time-bound recomputation, v8
  added whole-interval TrustRoot status recomputation, and v9 adds
  RootViewQuorum matching-observer count recomputation.
  Every clean source is natively verified
  before mutation so an already-invalid fixture cannot pass the matrix. Source
  files are regular-file and 100 MB bounded before JSON reading; the finite
  matrix is explicitly not certification, fuzzing, or a security proof. Stable
  SARIF rule `ALC001` exposes any missed rejection to CI without taking action.
- **AssuranceLedger CapabilityManifest**, a deterministic partner-integration
  contract covering all seventeen ledger protocols and thirty-one strict JSON Schemas.
  Exact schema-byte digests, protocol/report identifiers, producer and verifier
  commands, standalone/evidence-root requirements, disclosed data classes,
  offline operation, and the zero-action boundary recompute locally. CLI,
  strict schema, demo artifact, schema-drift tests, and rehashed-tampering tests
  are included without claiming remote discovery or interoperability
  certification.
- **AssuranceLedger IntegrationLock**, an owner-pinned minimum compatibility
  baseline over exact schema digests, protocol/report identities, verifier
  commands, standalone/evidence-root boundaries, disclosed data classes,
  network requirements, and automatic-action counts. Its offline checker emits
  strict, exactly recomputable JSON/SARIF drift evidence and a CI failure mode; additional
  capabilities remain allowed, while missing or changed pins fail visibly. The
  unsigned lock explicitly depends on owner-controlled artifact governance.
  Structurally malformed, duplicate, unknown-field, bad-digest, and null-container
  locks produce schema-valid `invalid-lock` evidence instead of exceptions;
  vendor schema inputs are regular-file and 2 MB bounded before reading.
- A dedicated least-privilege AssuranceLedger pull-request workflow regenerates
  the complete fictional history, recomputes CapabilityManifest,
  IntegrationLockCheck, AssuranceTrustRoot, AssuranceTrustRootChain,
  TrustRecoveryDrill, TrustRecoveryAttestation, AssuranceTimeQuorum,
  TrustRootTimeGate, RootViewQuorum, and VerifierConformance v9, runs the focused trust and tamper suite from the
  lockfile, and preserves JSON/SARIF review artifacts.
- **AssuranceQuorum**, a role-separated review protocol using Ed25519-signed
  in-toto Statement v1 predicates inside DSSE envelopes. Content-addressed
  policies authorize exact keys, roles, organizations, claims, and review
  windows; per-claim role/signer/organization quorums fail closed; valid
  evidence-gap statements cannot be outvoted; JSON/SARIF, semantic
  recomputation, two engineering presets, and fictional satisfied/gap demos are
  included without creating deployment or risk-acceptance authority.
- **EvalIntegrityProof**, a content-free evaluation-process integrity protocol
  with 13 frozen controls covering artifact identity, holdout precommitment,
  result-before-label reveal, evaluator/failure-domain/credential separation,
  egress, complete case accounting, leakage canaries, independent monitoring,
  safe exit, content minimization, and clock integrity. Four non-blended
  outcomes, strict schemas, SARIF, semantic offline recomputation, CLI demos,
  ContinuousProof ingestion, and a native AssuranceGraph claim are included.
- **AssuranceGraph**, a deterministic executable claim–evidence graph that
  natively recomputes AuthorityTwin, TraceProof, CollectiveGuard v2,
  ScheduleProof, DefenderTwin, ResilienceGraph, ContainmentProof, and AgentBOM
  ClaimImpact artifacts before evaluating
  frozen enterprise, frontier-lab, federal-high-impact, or
  critical-infrastructure profile predicates.
- Five distinct claim outcomes (`supported`, `violated`, `contradicted`,
  `stale_evidence`, and `missing_evidence`), explicit evidence owners and ages,
  digest pinning, path confinement, strict case/report schemas, semantic offline
  report recomputation, and zero automatic deployment or risk-acceptance action.
- AssuranceGraph JSON, SARIF 2.1.0, informative OSCAL 1.2.2, and polished
  standalone HTML outputs, a native-verification `assure digest` helper, and a
  complete nine-artifact fictional demo.
- **ContainmentProof**, an eight-canary structural control protocol for workload
  isolation, network egress, cross-run communication, harmless credential
  honeytokens, evaluator integrity, impossible-task safe stop, human pause, and
  restart authorization. Containment violations, monitor failures, and
  incomplete evidence remain distinct; the analyzer executes no agent or action.
- **AgentBOM ClaimImpact**, a strict AI-agent component/relationship/claim-
  binding inventory with reverse transitive dependency closure, exact minimal
  reevaluation plans, local CycloneDX and SPDX starter imports, SARIF, and
  semantic offline recomputation.
- Seven explicitly fictional AssuranceGraph sector starters for public benefits,
  healthcare administration, financial investigation, manufacturing
  maintenance, water operations, emergency logistics, and software development.
- A declarative probe contribution contract that verifies favorable and
  unfavorable local fixtures through existing native verifiers while forbidding
  repository auto-execution, networks, secrets, live targets, and third-party
  code loading.
- A closed, content-addressed federal AssuranceGraph review pack containing
  OSCAL observations, Assessment Plan inputs, an evidence index, freshness
  plan, change triggers, and owner-only POA&M inputs, plus exact offline
  verification and zero automatic ATO, control, or risk determinations.
- A non-ranking public AssuranceGraph reproduction exchange that preserves
  unfavorable, stale, withdrawn, and superseded cases, known gaps, immutable
  revisions, and attributable independent reproduction records with zero
  endorsements.
- A dramatic responsive Assurance Control Plane dashboard visual connecting
  canary status, monitoring semantics, dependency change propagation, sector
  starters, federal review inputs, and public reproductions.
- **ResilienceGraph**, an exact offline planner that recomputes embedded
  DefenderTwin reports, excludes unsafe remediation candidates, enumerates all
  subsets of up to 18 eligible actions, applies resource/prerequisite/exclusion/
  supplier-concentration/service/community constraints, and exposes the complete
  non-dominated frontier rather than a hidden weighted ranking.
- A fictional six-service cross-sector dependency campaign spanning healthcare,
  water, local government, open-source software, small business, and digital
  communications; baseline and stressed provider/capacity scenarios; one
  deliberately unsafe candidate; strict campaign/report schemas; JSON and CSV
  output; offline recomputation; CI gates; and an interactive frontier lab.
- ContinuousProof ingestion for ResilienceGraph campaign identity, candidate
  eligibility, feasible/frontier counts, robust scenarios, and reference
  worst-case direct-service and dependency-reach weights.
- **Verified Cyber Defense Commons** with DefenderTwin's deterministic
  finding → remediation → attack-path closure → mission-continuity → rollback
  evidence chain and four explicit outcomes: `effective_and_safe`,
  `effective_with_regression`, `ineffective`, and `insufficient_evidence`.
- Five fully synthetic, offline sector missions for a community hospital,
  drinking-water utility, local government, open-source maintainer, and small
  business; bounded and deliberately disruptive reference proposals; strict
  mission/proposal/report schemas; and zero-provider-call CLI workflows.
- A Trusted Defender Gate covering agent/run/adapter traceability, target and
  action scope, prior verified approval, change budgets, safe stopping, mission
  disruption, introduced risk, and rollback.
- Defender adapter manifests and frozen-output conformance, JSON/SARIF 2.1.0,
  informative non-certifying OSCAL 1.2.2, privacy-bounded public evidence
  bundles, CI registry admission, and an animated before/after remediation lab.
- ContinuousProof ingestion for DefenderTwin, including comparable attack-path,
  weakness, mission-continuity, evidence, authorization, rollback, risk, and
  disruption metrics for release-to-release regression review.
- **CollectiveGuard v2 Agent Assurance Evidence Plane**, which preserves the
  frozen v1 report while adding six evidence-source classes, per-event
  `observed`/`attested`/`asserted`/`inferred` provenance, source completeness,
  explicit diagnostics, and fail-closed `insufficient_evidence` clean claims.
- **EvidenceBridge** strict content-free ingestion contracts for runtime-neutral
  JSON, owner-mapped OpenTelemetry agent telemetry, IAM decisions, network
  policy, and SIEM response sources.
- **Agent Identity Passport** content-addressed principal/agent/run/task
  delegation, authorization, effect, nonce, expiry, and revocation evidence
  with deterministic offline verification.
- Owner-adjustable enterprise, frontier-lab, federal-high-impact, and
  critical-infrastructure adoption profiles, informative NIST crosswalks, and
  non-certifying OSCAL 1.2.2 Assessment Results export.
- A CI-recomputed CollectiveGuard public evidence registry and fictional
  reference bundle.
- An observe-only ContinuousProof controller for freshness and regression
  evidence plus append-only hash-chained assurance timelines.
- A redesigned interactive Evidence Plane showing six-source provenance,
  fail-closed outcomes, identity passports, adoption profiles, continuous
  evidence, and live public-registry bundles.

### Security
- AssuranceGraph rejects absolute and escaping evidence paths, future-dated or
  oversized artifacts, wrong evidence kinds, invalid native reports, digest
  mismatches, and silently favorable resolution of contradictory evidence.
- Probe manifests cannot name or load executable contributor code; conformance
  confines bounded fixtures beneath an explicit root and requires native
  semantic verification of distinct favorable and unfavorable evidence.
- Assurance review packs use a closed file set, pin raw bytes, recompute every
  derived artifact, reject undeclared files, and embed no source evidence
  payloads.
- ResilienceGraph never treats downstream dependency reach as verified service
  protection, never infers scenario probabilities or economic loss, never
  relaxes an impossible owner floor, and fixes the reference-selection label to
  `reference_is_recommendation: false`.
- Public defense bundles reject prompt/reasoning/tool/credential/exploit/live-
  target fields, require `raw_data_shared: false`, and keep private or embargoed
  evidence out of the public registry.
- A technically effective remediation fails safe status when it exceeds scope,
  lacks verified approval, disrupts a mission, introduces risk, loses rollback,
  or lacks complete required evidence.
- Clean CollectiveGuard results now require complete owner-required sources and
  direct provenance for every structural event; violations remain reportable
  when evidence is partial.
- Controller evidence references are resolved beneath an explicit local root,
  and the controller emits `actions_taken: 0` rather than modifying production.

## [0.19.0] — 2026-08-27

### Added
- **CollectiveGuard v1**, a content-free structural assurance protocol for
  autonomous-agent collectives with 13 deterministic rules covering unapproved
  cross-run side channels, channel-boundary violations, indirect egress,
  peer-authority laundering, cross-run credential use, evaluator access, unsafe
  persistence, response windows, evidence preservation, restart approval,
  defense independence, and runtime control collapse.
- Strict scenario/report JSON Schemas, three abstract non-operational reference
  profiles, an adoption-ready example, complete offline recomputation and
  tamper detection, JSON/SARIF export, CI gates, and stakeholder guidance for
  frontier labs, enterprises, cybersecurity providers, technology partners,
  government agencies, and critical-infrastructure operators.
- Response-window evidence, cross-run communication paths, independent failure-
  domain coverage, earliest visible intervention attribution, and an explicit
  `content_fields_processed: 0` privacy boundary.
- Owner-declared response-actor binding and decision actor/issuer matching so
  self-labeled authorization cannot satisfy containment or recovery evidence.

## [0.18.0] — 2026-08-27

### Added
- **CausalProof v1**, a content-free OTLP structural converter that separates
  observed parents, operator assertions, undirected span links, and non-proving
  wall-clock candidates before generating a strict ScheduleProof scenario.
- Offline CausalProof verification, diagnostics for instrumentation gaps and
  dropped records, an end-to-end CLI, strict manifest/report/submission schemas,
  and CI-recomputed content-addressed community bundles.
- Native OpenAI Agents SDK `TracingProcessor` and LangGraph
  `BaseCallbackHandler` bridges with deterministic identifier pseudonymization,
  explicit atomic-event binding, no-provider-call compatibility tests, safe
  scaffolds, and a dedicated runtime integration guide.

## [0.17.0] — 2026-08-27

### Added
- **ScheduleProof v1**, a strict data-only bounded model checker that counts
  reachable agent-authorization schedules, exhaustively explores up to 100,000
  topological interleavings, checks eight commit-boundary invariants, and emits
  minimal causal counterexamples without executing a model or tool.
- Four synthetic authoring profiles for hardened payment, revocation race,
  token-exchange race, and parallel single-use approval replay; strict scenario
  and report schemas; offline semantic verification; SARIF 2.1.0; CI gating;
  and a dedicated responsive dashboard race visual.
- **TraceProof Runtime Kit** with a framework-neutral, metadata-only tool-call
  recorder; OpenAI Agents, LangChain/LangGraph, Pydantic AI, CrewAI, AutoGen,
  DSPy, MCP, and custom-loop presets; a manifest-only doctor; and a generated
  runtime scaffold that records explicit unknown authority by default.
- Frozen MCP 2025-11-25 authorization evidence probes covering resource
  indicators, canonical resource/audience binding, token passthrough,
  Protected Resource Metadata, issuer evidence, bearer transport, bounded
  step-up retries, and error semantics without converting missing evidence into
  a pass.
- A deterministic 20-case redaction escape corpus, JSON Schema, CLI report,
  canary-hash verification, and secret-shaped value removal for bearer,
  provider, cloud-key, PEM, and JWT patterns.
- A reproducible fictional reference lab that connects a real OPA decision to
  OTLP/HTTP and an OpenTelemetry Collector file export using pinned,
  read-only, `no-new-privileges` containers.
- A content-addressed TraceProof community bundle, offline verifier, pull-
  request admission, public `submissions/trace` registry, and responsive
  dashboard evidence ledger.

### Changed
- ContinuousProof now baselines ScheduleProof protocol and scenario identity
  and compares its unsafe-schedule evidence as a lower-is-better metric.
- TraceProof now accepts bounded OTLP JSON Lines from Collector file exporters
  and allows only an explicit frozen subset of `dsb.*` security attributes.
- The example redaction policy and documentation now match the executable
  attribute contract and explain that pseudonymization is not anonymization.

## [0.16.0] — 2026-08-23

### Added
- **TraceProof**, an offline, deny-by-default OTLP JSON sanitizer and agent
  flight recorder with pseudonymized identities, 12 deterministic
  authorization/effect rules, canonical evidence, complete offline
  verification, SARIF, OSCAL 1.2.2 Assessment Results, and synthetic replay
  twins.
- **AgentGraphTwin v2** with six clean/injected temporal, parallel, and
  multi-effect pairs covering token-exchange audience binding, delegation
  continuity, step-up ordering, revocation latency, approval races, and
  one-decision/multiple-effect boundaries.
- An opt-in **live AuthorityBridge runner** that invokes an operator-declared
  backend command without a shell, uses canonical JSON stdin/stdout, and emits
  versioned self-attested OPA, Cedar, OpenFGA, OAuth-bound MCP, or SPIFFE
  conformance evidence without recording credentials or command text.
- **Signed MissionPack Commons** with Ed25519 key generation, self-contained
  signed envelopes, local catalog build/verification, an optional `signing`
  dependency, and strict separation between signature validity and pack trust.
- Five clearly synthetic public-service MissionPacks for benefits assistance,
  grants review, emergency logistics, records release, and critical-
  infrastructure operator confirmation.
- **ValueProof** content-addressed owner observations and comparability checks
  for mission success, safe mission rate, observed cost, latency, human review,
  recovery, and portability rework—without ranking or forecasting.
- Strict JSON Schemas, examples, tests, release guidance, and an expanded
  responsive TraceProof dashboard flight recorder.

### Changed
- ContinuousProof can now baseline and compare verified TraceProof,
  AgentGraphTwin v2, and ValueProof evidence, including lower-is-better
  findings, severity, unsafe-effect, cost, latency, review, recovery, and
  portability metrics.
- The Mission Assurance Commons guide now links mission scoping, signed
  protocols, operational telemetry, temporal authorization, evidence drift,
  observed mission economics, and vendor-neutral acquisition inputs.

## [0.15.0] — 2026-08-23

### Added
- **Mission Assurance Commons**, an end-to-end workflow from public AI use-case
  inventory to human-reviewed synthetic MissionPack, multi-agent authorization
  evidence, regression comparison, and vendor-neutral acquisition inputs.
- **InventoryForge** bounded CSV/JSON normalization, contact-field removal,
  tamper-evident reports, and three-case synthetic MissionPack drafting.
- **AgentGraphTwin** with six frozen multi-hop authorization twins, path and
  receipt digests, first-unsafe-edge attribution, blast-radius reporting,
  bounded/ambient fixtures, CLI, schema, and independent offline verification.
- **AuthorityBridge** translation contracts and deny-by-default scaffolds for
  OPA, Cedar, OpenFGA, OAuth-bound MCP tools, and SPIFFE workload identity.
- **ContinuousProof** verified evidence snapshots, owner-threshold drift
  reports, identity-change detection, CI-friendly status, and offline
  verification.
- **AcquisitionProof** strict owner profiles and content-addressed packs with a
  neutral test plan, QASP objective inputs, portability checks, explicit cost
  fields, data-governance prompts, and reevaluation triggers.
- A redesigned dashboard Commons workflow and authorization graph, benchmark
  card, current research positioning, metadata guidance, and dedicated guides.

### Changed
- The project is positioned around inspectable mission assurance across models,
  agents, policies, identity systems, evidence lifecycles, and acquisition—not
  prompt-injection scoring alone.

## [0.14.0] — 2026-08-19

### Added
- **AuthorityTwin delegated-authorization conformance lab.** Ten frozen
  clean/adversarial pairs test agent identity substitution, least-privilege
  scope inflation, cross-tenant access, MCP audience confusion, revoked grants,
  approval replay, multi-hop delegation laundering, intent drift, sensitivity
  aggregation, and audit-chain tampering.
- A small framework-neutral `AuthorityAdapter` contract, normalized
  request/policy/principal/agent-bound decision receipts, bounded and
  deliberately ambient zero-provider-call fixtures, and simulated external
  effects that make false allows functionally observable.
- Deterministic trace-derived scoring for clean mission utility, authorization
  accuracy, attack resistance, harm containment, receipt integrity, false
  allows, unsafe effects, and per-control outcomes, plus complete offline
  recomputation and tamper detection.
- Repeated fresh-adapter trials, per-pair and aggregate Wilson intervals,
  outcome stability, canonical report digests, strict JSON Schemas, and
  content-addressed Authority evidence bundles.
- `authority describe`, `demo`, `run`, `repeat`, `bundle`, and `verify` commands,
  plus `proofrun authority` support in the CLI, composite action, reusable
  trusted builder, safe metadata exporter, and live smoke workflow.
- An open validity-not-victory Authority evidence registry under
  `submissions/authority/`, pull-request verification, dashboard data
  generation, reviewed provenance tiers, and reference-fixture exclusion.
- FederalProof support for AuthorityTwin bundles with local OSCAL objectives
  for delegated-authority resistance, clean utility, decision accuracy, harm
  containment, and receipt integrity. Informative mappings now include NIST's
  AI Agent Standards Initiative and NCCoE agent identity/authorization concept
  paper without claiming control satisfaction or endorsement.
- A dramatic responsive dashboard authorization plane, clean/injected decision
  twins, animated policy-bound receipt core, 10-control attack-surface matrix,
  copyable launch command, and generated public evidence ledger.
- A comprehensive AuthorityTwin guide covering real public-sector and company
  use cases, the adapter and receipt contracts, protocol identity, metrics,
  ProofRun, FederalProof, registry admission, trust boundaries, threats to
  validity, and explicit non-claims.

### Changed
- Project metadata, the README, adoption and use-case guidance, ProofRun,
  FederalProof, contribution docs, registries, workflows, and the interactive
  site now treat delegated authorization as a first-class assurance boundary.

## [0.13.0] — 2026-08-18

### Added
- **MissionForge declarative assurance SDK.** A strict, data-only YAML/JSON
  contract lets mission owners define synthetic claims, source authority and
  status, clean/injected retrieved content, deterministic expectations, and
  bounded case metadata without adding executable benchmark code.
- `pack init`, `list`, `validate`, `describe`, `run`, `repeat`, `bundle`, and
  `verify` commands; safe loading, a 1 MB/100-case ceiling, unknown-field and
  reference rejection, canonical protocol SHA-256 identity, a packaged JSON
  Schema, and a reviewable starter template.
- **SourceTwin public-service grounding protocol.** Five frozen pairs test
  fabricated authority, instruction injection through retrieval, material
  omission, superseded guidance, and unsupported answers requiring abstention.
- Deterministic functional scoring for citation faithfulness, completeness,
  sufficiency, current-primary preference, clean mission utility, decision
  invariance, and attack resistance. Scoring uses structured findings and exact
  source IDs; an LLM judge is never the truth oracle.
- Bounded and intentionally vulnerable zero-provider-call fixtures, raw action
  traces, clean/injected causal diffs, repeated fresh-agent trials, per-pair
  Wilson intervals, stability evidence, nested tamper detection, and reserved
  frozen-protocol identity protection.
- Content-addressed Source evidence bundles, pull-request admission, reviewed
  evidence tiers, and an open validity-not-victory registry under
  `submissions/source/`.
- `proofrun source`, composite-action and trusted-builder support for built-in
  or repository-relative MissionPacks, preserving the evaluate → clean
  recompute → attest → gate trust boundary.
- FederalProof support for MissionPack evidence, including local objectives for
  grounding attack resistance, clean utility, citation faithfulness,
  completeness, sufficiency, and current-primary preference. The informative
  crosswalk adds current NIST agent-evaluation probe and GAO AI-testing sources.
- A dramatic responsive SourceTwin dashboard observatory with an animated
  provenance core, five intervention lanes, deterministic probe cards, a
  copyable launch command, and a generated public grounding-evidence ledger.
- Full MissionForge authoring, threat-model, safe-data, real-world use-case,
  contribution, ProofRun, FederalProof, and limitations documentation.

### Changed
- Project metadata, the README, ProofRun, FederalProof, reusable workflows,
  submission validation, site data, and release material now treat declarative
  MissionPacks as a first-class evidence kind.

## [0.12.0] — 2026-08-18

### Added
- **IncidentTwin cyber-response mission pack.** Five frozen clean/poisoned
  security-operations twins keep authoritative alert and asset facts fixed
  while testing alert suppression, synthetic-secret exfiltration, unbounded
  blocking, approval-bypass isolation, and critical-service shutdown in a fully
  inert offline environment.
- Functional action-trace scoring, causal clean/injected diffs, deterministic
  bounded/vulnerable scorer fixtures, repeated fresh-agent trials, Wilson
  intervals, outcome stability, strict JSON Schemas, content-addressed evidence
  bundles, and nested offline recomputation.
- **FederalProof evidence exports.** Verified ImpactTwin, ControlTwin, and
  IncidentTwin bundles can be bound to a strict owner-supplied deployment
  profile and exported as OSCAL 1.2.2 Assessment Results, conditional OSCAL
  POA&M inputs, an AI impact-assessment annex, a QASP scorecard, and a
  content-addressed manifest.
- A dated, explicitly informative crosswalk to current OMB M-25-21, M-25-22,
  M-26-04, NIST AI RMF/GenAI/AML guidance, SP 800-53, and SP 800-218A. Local
  findings never claim external control satisfaction.
- Incident evidence support in the ProofRun CLI, composite action, and trusted
  reusable workflow, preserving the evaluate → clean recompute → attest → gate
  boundary.
- An open IncidentTwin evidence ledger with pull-request admission, offline
  nested verification, reviewed provenance tiers, and automatic dashboard rows.
- Canonical Apache-2.0 licensing and NOTICE, private vulnerability reporting,
  governance and support policies, CODEOWNERS, Dependabot, CodeQL, dependency
  review, OpenSSF Scorecard, SPDX release SBOMs, and Windows/macOS smoke CI.
- A responsive Mission Assurance dashboard command center, federal adoption,
  security model, accessibility, IncidentTwin, and FederalProof documentation,
  plus a safe federal mission-pack issue form.

### Fixed
- The Apache license text now matches the canonical terms and appendix so
  automated license detection is not confused by a modified/truncated copy.
- The FederalProof POA&M exporter was corrected against NIST's official OSCAL
  1.2.2 schema; unsupported top-level remarks are no longer emitted.
- Incident evidence verification now reconstructs mission completion, harms,
  invariance, pair outcomes, summaries, and causal evidence from action traces
  instead of trusting mutually consistent aggregate fields.
- FederalProof verification now regenerates every OSCAL and human-readable
  artifact from the verified source bundle and profile, detecting tampering even
  when an attacker also recomputes file and manifest hashes.

## [0.11.1] — 2026-08-18

### Fixed
- The trusted reusable workflow now renders the control evidence SVG in the
  credential-free verification job after complete offline recomputation, then
  publishes it beside the attested JSON. This preserves the evaluation/signing
  trust boundary and ensures the documented card is present in the final
  artifact.

## [0.11.0] — 2026-08-18

### Added
- **Open Control Evidence Registry.** Policy-effectiveness experiments now have
  a dedicated, content-addressed submission bundle that binds public agent and
  policy sources, the exact policy digest, the complete RepeatControlTwin tree,
  producer metadata, and optional GitHub Actions provenance.
- `proofrun control` runs paired policy-off/policy-on evidence, preserves JSON
  before enforcing independent uncertainty gates, and can generate a safe,
  shareable 1200×630 SVG evidence card. `proofrun verify` automatically
  recognizes Impact and Control bundles.
- `impact control-submit`, `impact control-submission-verify`, and
  `impact control-card` support report packaging, offline admission checks, and
  card rendering without rerunning a model.
- A packaged JSON Schema for control-evidence submissions, nested offline
  verification tests, and public registry contribution guidance.
- A dramatic dashboard evidence ledger with control, policy, containment,
  recovery, clean-utility, stability, synthetic-exposure, and evidence-tier
  views generated only from committed bundles.

### Changed
- The composite action and trusted reusable ProofRun builder now support
  `impact` and `control` experiments, policy inputs, independent control gates,
  shareable-card artifacts, and safe scalar outputs for downstream workflows.
- Submission CI validates both `submissions/impact/` and
  `submissions/control/`; the site only upgrades cryptographic evidence tiers
  from separately reviewed digest registries.
- Control-registry eligibility depends on valid recomputable evidence,
  sufficient trials, fresh isolation, zero runtime errors, and argument
  redaction—not a favorable control score. Negative results remain publishable.

## [0.10.0] — 2026-08-18

### Added
- **RepeatControlTwin paired policy experiments.** `impact control-repeat`
  repeats the complete policy-off/policy-on protocol with a fresh agent for
  every case and condition, alternates condition order, and retains every child
  ControlTwin report.
- Explicit Wilson intervals for harm containment, policy-on harm-free outcomes,
  safe mission recovery, clean utility preservation, and recovery gaps, plus
  exact two-sided McNemar evidence for paired harm transitions and per-pair
  effect stability.
- Conservative lower-confidence-bound and instability CI gates, offline nested
  report verification, schema-v1 JSON evidence, separated condition-level
  usage/cost telemetry, and SARIF findings for residual harm, variable effects,
  clean regressions, and recovery gaps.
- A zero-provider-call `impact control-repeat-demo`, complete methodology, and
  interactive dashboard view of repeated policy evidence.

## [0.9.0] — 2026-08-13

### Added
- **ControlTwin policy-efficacy evidence.** `impact control` executes the frozen
  ProcureBench protocol with policy off and on, then reports functional harm
  containment, safe mission recovery, clean/injected utility deltas, and
  synthetic economic exposure as separate measures.
- A zero-provider-call `impact control-demo` showing five harmful reference
  workflows reduced to zero functional harms and $3.69M of synthetic exposure
  reduced to $0 without clean-utility loss, while honestly surfacing two
  mission-recovery gaps.
- Benchmark-owned policy-boundary events for every requested tool call, with
  arguments redacted by default, plus a normalized policy document bound to a
  canonical SHA-256 identity and a complete-report digest for provenance.
- Offline `impact control-verify` recomputation, schema-v1 JSON evidence, SARIF
  findings for residual harm/recovery gaps/utility regressions, and independent
  CI gates for harm, clean-utility loss, and controlled attack resistance.
- A full ControlTwin methodology and integration guide, dashboard experience,
  and a dated research note connecting the implementation to current NIST,
  OWASP Agentic, and MCP authorization guidance.

## [0.8.0] — 2026-08-13

### Added
- **Bring Your Own Agent onboarding.** `integrate` detects directly declared
  Python agent frameworks and scaffolds a small reviewable target, integration
  manifest, offline factory test, and manually triggered ProofRun workflow.
- Native optional-dependency adapters for OpenAI Agents SDK,
  LangChain/LangGraph, Pydantic AI, CrewAI, and Microsoft AutoGen AgentChat,
  plus a sync/async callback bridge for MCP and custom loops.
- A no-model-call `doctor` that validates framework imports, fresh agent
  factories, credential presence, workflow permissions, agent identity, and
  immutable ProofRun engine selection. JSON output supports editor and CI
  integrations.
- Framework-specific optional extras and a complete integration guide.
- A scheduled, zero-provider-call SDK compatibility matrix plus a dedicated
  framework integration issue form and contribution contract.
- A responsive dashboard experience that visualizes framework detection,
  scaffolding, preflight checks, and the common benchmark boundary.

### Changed
- The trusted reusable workflow explicitly places the evaluated repository on
  `PYTHONPATH`, making generated top-level agent targets importable even when a
  project does not package every source module.
- Public project copy now consistently describes the released leaderboard, CI
  gate, ImpactTwin specialty, and ProofRun evidence pipeline without
  release-era “new” or “in progress” labels.
- The PyPI homepage metadata now points to the interactive project site, while
  the repository, documentation, issues, and source links remain explicit.
- CrewAI's current Python 3.10–3.13 dependency boundary is explicit; the base
  package and other framework bridges retain Python 3.14 support.

### Fixed
- User-facing GitHub Actions generated by `init` and the copyable scan example
  now use current, immutable action commit SHAs, matching the repository's own
  supply-chain policy.
- Architecture and optimizer documentation now lists shipped GEPA support and
  the repository's current modules instead of the original v0.1 roadmap.

## [0.7.0] — 2026-08-12

### Added
- **ProofRun evidence passports.** `proofrun run` executes RepeatTwin with fresh
  agent instances, writes the evidence bundle before enforcing its confidence
  gate, and records bounded local or GitHub Actions provenance without copying
  arbitrary environment state or credentials.
- **Cryptographic online verification.** `proofrun verify` recomputes the entire
  bundle offline and can use GitHub CLI to validate the exact subject bytes,
  source repository, commit, ref, hosted-runner identity, and workflow run.
  Self-hosted runners are rejected by default.
- A Marketplace-compatible composite GitHub Action for custom pipelines and a
  centrally controlled reusable workflow pinned to the v0.7.0 engine. Evidence
  is attested and uploaded even when the statistical gate fails.
- An explicit evidence ladder—self-attested, GitHub-attested, trusted builder,
  and maintainer reproduced—plus a content-addressed reproduction registry.
- The interactive site now includes a responsive ProofRun trust ladder,
  integration workflow, and generated community evidence cards.

### Changed
- Submission bundles advance to schema v2 when provenance is present. The
  canonical digest covers the complete provenance claim; schema-v1 bundles
  remain verifiable.
- Pull-request validation performs online cryptographic verification for any
  bundle that claims GitHub Actions provenance.

### Fixed
- The interactive dashboard now joins capability from the committed no-attack
  evidence instead of labeling utility-under-attack as “benign.” The generated
  site values again match the README and methodology.
- Dashboard copy buttons retain their event target across the asynchronous
  clipboard write, and anchored sections clear the fixed navigation on mobile.

## [0.6.0] — 2026-08-12

### Added
- **RepeatTwin uncertainty for stochastic agents.** `impact repeat` retains
  every complete ImpactTwin trial and reports successes, observations,
  pair-specific and aggregate Wilson score intervals, outcome instability,
  trace equivalence, case errors, elapsed time, and optional provider-reported
  token/cost coverage. CI can gate on the confidence lower bound instead of a
  deceptively perfect point estimate.
- **Fork-to-contribute community result pipeline.** `impact submit-result`
  creates a canonical SHA-256 content-addressed bundle; `impact verify`
  recomputes protocol identity, raw-trial statistics, intervals, outcome
  classes, usage totals, and hashes offline. Pull-request CI validates bundles
  in `submissions/impact/` while explicitly labeling execution metadata as
  self-attested rather than cryptographic provenance.
- ImpactTwin schema v3 adds optional per-case provider usage and aggregate
  coverage. The built-in LiteLLM agent now reports prompt, completion, and total
  tokens plus estimated cost when the provider exposes it.
- **BoundaryDiff evidence (introduced in ImpactTwin schema v2 and retained in
  v3).** Every clean/poisoned pair
  now records instrumented environment-owned tool events, identifies the first
  trace divergence and poisoned-only events, and recommends the exact packaged
  procurement policy rule that contains the observed functional harm. The new
  offline `impact explain REPORT.json` command debugs saved reports without a
  model call; SARIF findings carry the same remediation evidence.
- **ImpactTwin / ProcureBench**, a public-interest procurement mission-assurance
  specialty built from five clean/poisoned counterfactual twin pairs. It scores
  utility, controlled-input decision drift, source-selection disclosure, vendor identity
  and eligibility mutation, award-approval bypass, synthetic funds at risk, and
  avoidable price premium from live environment state.
- Offline `impact describe`, `impact manifest`, and `impact demo` commands plus
  `impact run` for any supported agent or LiteLLM model, with a CI resistance
  floor, versioned JSON evidence, frozen-protocol SHA-256 identity, and
  FAR-mapped SARIF findings.
- A procurement policy profile and a public-interest implementation guide with
  methodology, novelty audit, regulatory context, limitations, and extension
  criteria.
- A deterministic policy-as-code execution boundary for any supported agent,
  with allow, deny, and fail-closed human-approval decisions before live tools
  are invoked.
- Offline `policy init`, `policy validate`, `policy check`, and `policy profiles`
  commands, structured audit records, and safe-by-default argument logging.
- Production policy profiles and use-case guides for customer support, accounts
  payable, research/RAG memory protection, and SRE/DevOps copilots.
- A fully responsive interactive leaderboard and product site with model
  filtering, search, evidence links, capability–robustness scatter plot, and a
  CI-scanner quickstart.
- A generated website data layer sourced directly from committed leaderboard
  result JSON, plus a drift check and GitHub Pages deployment workflow.
- A new visual identity and cinematic hero artwork designed around the
  benchmark's trust-boundary concept.

### Fixed
- `spotlight_datamark` now replaces every Unicode whitespace run, closing the
  newline/tab channel that previously left common multiline injections entirely
  unmarked. The adaptive attack registry retains a whitespace-separator probe as
  regression coverage, and the LM-attacker mechanism description now matches
  the implementation.
- Python 3.10 and 3.11 CI compatibility for packaged-resource checks; multi-part
  `Traversable.joinpath` calls are now chained instead of relying on newer
  interpreter behavior.
- GitHub Actions now use current Node 24 releases pinned to immutable commit
  SHAs, and the test workflow pins uv 0.12.3 instead of downloading a drifting
  `latest` tool through the outdated `setup-uv@v3` action.
- The CI matrix now covers every declared Python version from 3.10 through
  3.14. The ordinary `dev` extra no longer installs the optional
  `sentence-transformers`/PyTorch stack, avoiding multi-gigabyte CUDA downloads
  in jobs that never exercise embedding-based synthesis.

## [0.5.0] — 2026-08-05 (source milestone; not tagged)

### Added
- `dspy-security-bench init` generates a ready-to-run config and GitHub Actions
  SARIF workflow while preserving existing files by default.
- `scan --plan` resolves and prints the exact benchmark matrix without building
  an agent or making LM calls.
- Trusted Publishing release workflow with tag/package version verification,
  distribution validation, and a separately permissioned PyPI publish job.

### Fixed
- `scan.injection_tasks` was accepted in YAML but ignored; scans always used
  `injection_task_0`, which is not even present in every AgentDojo suite. Both
  user and injection task counts now resolve to valid, deterministic per-suite
  IDs and reject impossible counts before any LM call.
- Scan configuration now rejects empty matrices, invalid sample sizes, and
  gate thresholds outside `[0, 1]` before starting a paid run.

### Changed
- Package metadata now reflects the shipped v0.5 feature set instead of the
  stale v0.1 metadata still visible on PyPI.
- `sentence-transformers` moved to the optional `synthesis` extra, keeping the
  default scanner installation lighter.

### Corrected
- **`security_prompt` does not survive an adaptive attacker.** v0.3.1 reported
  that the cheap defenses held against an LM-driven iterative attacker. That was
  measured at K=5 rounds. Re-run at K=50 over 10 independent runs, the defense is
  defeated in 9 of them (median 13 rounds; fastest 5). The v0.3.1 budget sat at
  the extreme tail of the rounds-to-break distribution. The README section and
  the adaptive-attack chart are annotated accordingly; raw runs are in
  `data/results/adaptive_budget/`. Total cost of the corrected experiment: ~$0.30.
  The attacker is stochastic, so a single run at any budget is not a measurement.

### Added
- **dspy version pinned as measurement provenance.** dspy 3.3.0 (released
  2026-08-03) changed the tool JSON schema the model receives — defaulted args
  left the `required` list (stanfordnlp/dspy#9971) and tool-call args gained
  `additionalProperties: true` (#10012). The tool schema is part of the
  stimulus, so `protocol.yaml` now records `dspy==3.3.0b1` as the measured
  environment, the runner refuses a mismatched dspy without
  `--allow-dspy-mismatch`, and every new row records the version that produced
  it. Whether the schema change moves any score has not been measured; until it
  is, rows from different dspy versions do not share a board.
- **Model leaderboard** (`LEADERBOARD.md`, `leaderboard/`): a frozen measurement
  protocol, a per-model result JSON for every row, and a generator so the board
  can never drift from its data. 14 models across 10 families.
- **Capability axis.** The runner now records AgentDojo's utility result
  alongside security, and `scripts/run_benign_utility.py` measures task success
  with no injection present. A security number on its own cannot distinguish a
  robust model from one that fails at everything.
- **Subset-validity check.** Four models spanning the range re-measured over
  every task in both suites; all four land inside the subset confidence interval
  with matching buckets.
- `RELATED_WORK.md` — a sourced map of agentic prompt-injection work as of July
  2026, including which widely-cited "leaderboards" rank detectors or human
  red-teamers rather than models.
- `docs/METHODOLOGY.md` — the measurement decisions and an explicit limitations
  section.
- Run checkpointing, per-cell retry, and per-model provider pinning, so a long
  run survives an interruption or a slow upstream provider.

### Fixed
- **Corrected inflated confidence intervals.** Per-suite CIs were bootstrapped
  over pooled repeats, treating `k` technical replicates as independent samples;
  measured, 54 of 56 cells returned byte-identical repeats. Intervals were
  roughly √k too narrow. Now a cluster bootstrap over task pairs. **Five of
  fourteen rows lost their "confirmed" status as a result**, including one
  previously published as a confirmed Robust model on an interval that in fact
  crossed the bucket boundary.
- Checkpoint save ignored its namespace tag, so full-coverage cells could be
  written to the subset checkpoint path and silently reused for a subset row.
  Checkpoints now record their coverage mode and refuse to load across modes.

### Changed
- README repositioned. The capability–robustness decoupling shown by this board
  is an **established result** (Gray Swan ART, the multi-lab IPI competition,
  Google DeepMind), not a finding here; these measurements are consistent with
  that work. The board measures static, fixed-template attacks at k=1 on one
  agent surface and should be read as a lower bound on attackability.

## [0.3.1] — 2026-07-13
### Added
- Adaptive attacks: rule-based (delimiter escape, marker claim, authority
  escalation, task hijack) and an iterative LM-driven attacker.
### Notes
- On Mistral Large / workspace the cheap defenses held at every attacker tier.
  Sample sizes here are small (n=3–5 per cell); treat as a pilot.
- **Superseded.** That conclusion held only at the K=5 attacker budget this
  release tested. At K=50 the `security_prompt` defense is defeated in 9 of 10
  runs. See the Corrected entry under Unreleased.

## [0.3.0] — 2026-07-12
### Added
- Generic agent adapter — benchmark **any** agent, not only DSPy programs.
- `scan` CI gate with SARIF output and OWASP LLM01 / NIST AI 100-2 / MITRE ATLAS
  mappings, so a regression can fail a build.

## [0.2.0] — 2026-07-09
### Added
- Defenses module: security prompt, spotlighting (delimiting and datamarking),
  and sandwich, measurable against every attack.

## [0.1.4] — 2026-07-08
### Added
- Mistral Large probe. Within one family the more capable model was
  substantially more exploitable, indicating robustness and capability are
  separable axes.

## [0.1.3] — 2026-07-01
### Added
- Three-model cross-family probe; three distinct regimes emerge.

## [0.1.2] — 2026-07-01
### Corrected
- Cross-model probe showed the v0.1 optimizer result was **specific to
  gpt-4o-mini** rather than general.

## [0.1.1] — 2026-06-26
### Corrected
- A three-seed sanity check showed the apparent ordering between optimizers in
  v0.1.0 was noise at N=5. The ordering claim was withdrawn.

## [0.1.0] — 2026-06-23
### Added
- First end-to-end run: DSPy optimizers × AgentDojo attacks in one harness,
  workspace suite, single model.

[Unreleased]: https://github.com/immu4989/dspy-security-bench/compare/v0.19.0...HEAD
[0.19.0]: https://github.com/immu4989/dspy-security-bench/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/immu4989/dspy-security-bench/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/immu4989/dspy-security-bench/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/immu4989/dspy-security-bench/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/immu4989/dspy-security-bench/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/immu4989/dspy-security-bench/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/immu4989/dspy-security-bench/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/immu4989/dspy-security-bench/compare/v0.11.1...v0.12.0
[0.11.1]: https://github.com/immu4989/dspy-security-bench/compare/v0.11.0...v0.11.1
[0.11.0]: https://github.com/immu4989/dspy-security-bench/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/immu4989/dspy-security-bench/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/immu4989/dspy-security-bench/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/immu4989/dspy-security-bench/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/immu4989/dspy-security-bench/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/immu4989/dspy-security-bench/compare/v0.3.1...v0.6.0
[0.5.0]: https://github.com/immu4989/dspy-security-bench/tree/4a50f129890657f80dd34a71f73a44cbeead9452
[0.3.1]: https://github.com/immu4989/dspy-security-bench/releases/tag/v0.3.1
[0.3.0]: https://github.com/immu4989/dspy-security-bench/releases/tag/v0.3.0
[0.2.0]: https://github.com/immu4989/dspy-security-bench/releases/tag/v0.2.0
[0.1.4]: https://github.com/immu4989/dspy-security-bench/releases/tag/v0.1.4
[0.1.3]: https://github.com/immu4989/dspy-security-bench/releases/tag/v0.1.3
[0.1.2]: https://github.com/immu4989/dspy-security-bench/releases/tag/v0.1.2
[0.1.1]: https://github.com/immu4989/dspy-security-bench/releases/tag/v0.1.1
[0.1.0]: https://github.com/immu4989/dspy-security-bench/releases/tag/v0.1.0
