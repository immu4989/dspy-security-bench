# Roadmap

The roadmap prioritizes useful public evidence over feature count. Dates are
not commitments; proposals should preserve offline reproducibility and avoid
compliance or safety overclaims.

The [November 2026 research review](docs/research-audit-2026-11.md) prioritizes
native adapter conformance, realistic clean/attacked task pairs, independent
reproduction, private holdouts, and a shorter adoption path. It separates what
is implemented from work needing external domain owners or approved model runs.

## Delivered in v0.19

- CollectiveGuard v1 content-free structural containment analysis with 13
  deterministic cross-run, egress, authority, credential, evaluator, safe-stop,
  response-window, recovery, and defense-independence rules.
- Three abstract non-operational collective profiles, strict schemas, complete
  offline recomputation, SARIF, CI gates, stakeholder adoption guidance, and a
  testable zero-content-field boundary.
- CausalProof v1 structural runtime causality with native OpenAI Agents SDK and
  LangGraph bridges.

## Delivered on main after v0.19

- Control evidence cards, SARIF and composite Action metadata now expose
  execution failures alongside scores. FederalProof separates real case
  failures from unrelated policy data, using the same verified case slots.

- The five repeated ProofRun families now share an offline execution review.
  It flags recorded resistance or containment alongside errors, including
  policy-on failures that could otherwise look like harm prevention. Live
  error gates cover all five families and the local authorization bridge.

- MissionPack live execution gates now separate recorded runtime failure from
  valid negative task outcomes: errors fail by default after evidence retention,
  with an explicit diagnostic opt-out and optional offline recipient requirement.
  Typed error replay and paired error-state denominators retain historical scores
  without presenting a selected error-free subset as general robustness.
- Citation coverage diagnostics distinguish no findings from supported useful
  answers, retain clean/injected denominators and case errors, and expose
  read-before-finding coverage without rewriting historical citation scores.
  Optional positive-coverage gates and verified public-card context support
  review, not independent entailment checks or deployment approval.
- Opt-in document-only MissionPack observations separate agent-visible documents
  from structured grader annotations, with bound v2 read evidence, profile-aware
  split checks/monitoring, and a three-case offline calibration example. Structured
  v1 behavior remains available. This measures agreement with author labels, not
  independent entailment; domain-reviewed corpora and actual model studies remain
  necessary for broader evaluation claims. FederalProof and public evidence cards
  disclose the observation condition without implying certification or endorsement.
- Single-run MissionPack monitoring binds complete pack identity and existing
  observation/isolation scope, so same-name packs with changed content cannot be
  treated as unchanged solely because scores match. Typed checks require rebuilding
  old unbound snapshots from retained originals. That correction did not change
  native scores or repeated normalization; document-only is a separate extension.
- Local MissionPack split audits identify exact development/holdout query and
  presented-material reuse, with expected-label conflicts kept visible. Pinned
  pre-run guards enforce a reviewed single-target split before agent loading;
  role-local reports omit task content but do not establish semantic independence,
  complete exposure history, uncontaminated training, or private-result publication.
- One-step native-source comparison reduces stale-intermediate handoff mistakes.
  Mandatory evidence-kind selection, optional independent canonical source pins,
  fresh embedded snapshots, and explicit CI review/error exits preserve the
  distinction between recomputable evidence and authenticated or acceptable runs.
- Monitoring outputs protect retained sources and failed-read evidence paths,
  stage bounded readable JSON, and retain explicit same-path timeline updates
  with recoverable replacement. Local recovery guidance distinguishes handled
  failures from incomplete rollback, concurrency, and crash-durability guarantees.
- Source-bound TraceProof/MCP monitoring preserves failed and missing coverage
  separately, requests review when observation denominators or applicability
  changes, and retains absolute assessment review for unchanged adverse evidence.
  The versioned `trace-bundle` projection and observe-only controller support
  retained-source handoffs without equating hashes, unchanged trends, or missing
  observations with authenticated telemetry or deployment approval.
- Recipient assessment disclosure distinguishes valid evidence from clean outcomes
  across TraceProof CLI, ProofRun v2 single/collection reviews, HTML/JUnit, and
  public cards. Missing MCP is not assessed; adverse evidence remains eligible.
  Safe malformed-bundle admission and preserved v1 archives support adoption
  without changing plans, policies, default exits, or published score claims.
- MCP coverage report v2 exposes missing and unclassified denominators, preserves
  known failures, separates explicit STDIO from unknown transport, and requires
  complete declared coverage for HTTP readiness. CLI and source-bound bundle
  regressions support migration from retained v1 archives without changing the
  pinned `2025-11-25` specification or claiming telemetry authenticity/certification.
- TraceProof's 28 consumed security fields use shared typed admission across raw
  evidence, normalized review, runtime recording, and standalone MCP reports.
  Ambiguous or lossy observations fail rather than becoming a clean surviving
  subset. Challenge v2 makes one expected rejection explicit while preserving
  the 20-case corpus and historical v1 archives; no new compliance claim is made.
- TraceProof native verification checks declared redaction rules across normalized
  attributes and events, with bounded metadata and a producer self-check. Rehashed
  privacy violations fail review. Metadata redaction and truncation corrections
  are documented without claiming pseudonym authenticity or automatic anonymization.
- TraceProof policy loading bounds parsing and withholds private error excerpts.
  Evidence/schema/community review reject malformed public policy snapshots and
  private salt fields, including fully rehashed artifacts. Installed CLI checks
  detect private canaries in both output streams, not just unexpected exit codes.
- TraceProof raw intake rejects malformed structural records and ambiguous
  aliases, bounds JSON/traversal, and preserves flat JSON Lines resource/scope
  metadata. The metadata-loss correction is explicit in migration guidance;
  existing grouped reference hashes and clean/adverse outcomes remain tested.
- TraceProof exports protect source inputs, stage complete JSON/SARIF/OSCAL and
  demo sets, and recover handled partial publications. Strict saved-artifact
  intake and installed-package tests preserve adverse findings without implying
  multi-file atomicity, authenticity, or safe arbitrary raw telemetry.
- Causal command-line assessments protect input evidence from output aliases,
  recover failed multi-file publications, and fail explicit safety/completeness
  gates when no schedule exists instead of treating missing analysis as a pass.
- Causal evidence intake rejects malformed structure instead of producing a
  ready report from a surviving subset. Strict bounded trace reading and public
  bundle review preserve valid instrumentation-gap and unsafe-schedule evidence.
- Runtime backups and private recovery maps are guarded against accidental Git
  staging, excluded from wheel/source builds, and rejected by release inventory
  checks even if force-tracked. This does not sanitize final output or old history.
- Structural CausalProof capture retains SDK-recovered extraction failures,
  preserves timestamp precision, and blocks export of unfinished observed spans.
  Native offline sync/async tests separate capture failures from application
  failures without claiming full instrumentation or truthful event bindings.
- Runtime evidence export preserves unrelated sibling files, stages complete
  trace/manifest sets, and exposes bounded rollback/recovery after partial writes.
  Explicit configuration checks and private recovery maps support operator-owned
  retention without claiming pairwise atomicity or crash-safe storage.
- Runtime trace capture no longer treats caught callback/recording failures or
  unfinished tools as completed runs. Per-run handle lifetimes and pre-effect
  metadata snapshots support explicit partial-failure review without claiming
  authorization enforcement, execution completeness, or production containment.
- Multi-agent evidence review rejects duplicated temporal scenarios, type-aliased
  claims, impossible result shapes, and ambiguous saved inputs before downstream
  baseline comparisons, while preserving genuine adverse reference results.
- Versioned authority-adapter result admission prevents malformed typed returns
  from crashing the scorer or copying exception text into new evidence, while
  retaining legacy scope and accurately recorded receipt failures.
- External authorization backends now use bounded full-duplex JSON exchanges and
  declare their collection scope; malformed responses, blocked readers, and output
  overflow cannot silently become authorization decisions or unlimited capture.
- AuthorityTwin review distinguishes exact runner traces from rearranged or
  type-aliased claims, rejects ambiguous saved inputs, and retains accurately
  recorded receipt failures as shareable adverse evidence rather than hiding them.
- Checked IncidentTwin callbacks reject malformed values before simulator mutation;
  explicit execution scopes preserve legacy replay and prevent cross-scope evidence
  pooling or silent like-for-like comparisons. Procurement shares the same validator.
- IncidentTwin review replays fixed synthetic tool effects, binds each clean/attacked
  slot to its expected scenario, and shares outcome logic with live execution.
  Invalid native trials cannot feed repeated-evidence aggregates or review bundles.
- MissionPack offline verification reconstructs each event through the fixed
  case-scoped runtime before scoring. Impossible events cannot be laundered into
  repeated/bundled evidence by recomputing hashes; this does not authenticate runs.
- Eight synthetic payment evidence-review twins now cover ambiguous matches,
  missing data, stale/duplicate/conflicting records, scope transfer, unsupported
  allegations, and suppressed useful work, with positive and negative scorer controls.
- Reviewers can reverify both sides of a ContinuousProof drift in one offline
  handoff check, with independent proof/source expectations and early rejection
  of malformed nested reports. Integrity remains distinct from acceptance.
- Repeated procurement, policy, incident, source, and authority evidence now feeds
  ContinuousProof's offline drift/controller workflow, including per-case changes
  and explicit review for measurement or conditional-population changes.
- Shared evidence preserves its actual confidence/sample metadata and execution
  context, with readable responsive disclosures and non-ranking submission navigation.
- FederalProof comparison now identifies mismatched or missing recorded evaluation
  conditions and duplicated source evidence, with an optional review gate and
  explicit limits on what matching declarations establish.
- Procurement simulator argument admission prevents malformed tool values from
  corrupting scoring. Explicit execution scopes separate new measurements from
  historical unchecked callbacks without changing the frozen scenario digest.
- Recipients can independently pin expected publisher-key and pack digests,
  pin catalog identities, and restrict catalog keys before traversal. Public-PEM
  fingerprinting and mismatch controls make the distinction between signature
  validity and recipient expectations executable; trust governance remains external.

- Community catalog intake validates all metadata before traversal, bounds total
  envelope bytes, rejects ambiguous/path-dependent inputs, and reuses captured
  envelopes for signature and metadata checks. A portable authoring schema and
  legacy canonical-hash regression make the contract testable for adopters.

- MissionPack signing-key files now use exclusive restrictive creation, two-path
  preflight, explicit partial-failure handling, and bounded ordinary-file intake.
  This prevents accidental overwrite and write-before-permission exposure; it is
  not managed key custody, an atomic two-file transaction, or Windows ACL setup.

- Corrected a signed-MissionPack verification bypass: internally consistent
  hashes cannot replace a missing cryptographic check. Empty/malformed signatures,
  unavailable runtimes, and substituted payloads/keys fail closed; envelope intake
  is bounded and payloads cannot be dispatched as filenames. Historical successful
  verifications need rechecking under the corrected implementation.

- MissionPack intake now bounds bytes/structure, rejects ambiguous YAML/JSON and
  nonregular files, enforces exact scalar types, and omits supplied content from
  diagnostics. All six frozen pack identities remain unchanged. This improves
  community protocol intake, not protocol representativeness or signer trust.

- Release tooling now has a complete hashed dependency closure in a separate
  environment. A fresh-runner rebuild must match audited wheel/source bytes before
  attestation and publishing. Local real-build and wrong-hash controls cover the
  declared recipe; cross-platform and independent organizational reproduction
  remain separate work.

- Release archives now have separate scoped SBOMs and an independently pinned
  offline binding reviewer. Real-scanner CI rejects missing package inventories
  and substituted artifacts. A checksum-pinned scanner installation and isolated
  attestation job reduce mutable-tool and build-credential exposure. Deployment
  dependency coverage, complete SPDX validation, and supplier trust remain separate.

- OSCAL schema CI now retains the official pinned model's regex and format
  assertions, with mandatory positive/negative controls and a bounded offline
  wrapper around a locked development-only engine. Earlier green structural
  checks did not cover these assertions.

- An offline import-binding review pins complete local AR/AP/SSP document sets
  (optionally POA&M), validates their schemas, and checks supported HTTPS import
  chains without fetching resources. Synthetic positive/negative fixtures are
  required in CI. Full semantic, profile, control-reference, and agency-specific
  validation remain open; a matching link is not an authorization decision.

- OSCAL import review also supports unambiguous source-local back-matter JSON
  links, declared SHA-2/SHA-3 digests, and exact embedded JSON copies. Bounded
  canonical Base64 checks supplement schema annotations; reports identify the
  binding profile and unchecked alternative representations. Inline-only imports
  and imported resource scope remain unsupported, without network retrieval.

- FederalProof supplier-pack intake now bounds per-file and aggregate bytes,
  rejects ambiguous JSON and nonregular files, verifies exact snapshots, and
  reuses the verified manifest in comparisons and overwrite inventory handling.
  Input hardening does not imply supplier authentication or agency approval.

- FederalProof exports stage and verify replacements before moving prior packs,
  with bounded output budgets and explicit rollback/recovery behavior. Deployment
  profiles share bounded, unambiguous YAML parsing with scan configuration.
  A versioned JSON review separately reports integrity, independently supplied
  pack/profile pins, and optional local-objective gates for CI. These are local
  technical checks, not signed provenance, freshness, or authorization.

- LangChain source-schema tools preserve nested constraints and argument
  semantics, with offline validation and real sync/async graph regressions.
  Schema configuration failures cannot be hidden by middleware recovery.

- Pydantic AI text-mode admission now separates completed answers from deferred
  work and structured output. Offline native graphs exercise tools, usage, fresh
  run state, approvals, and external-call deferrals without resolving pending work.

- Native AutoGen execution now uses a valid default identity and complete tool
  introspection metadata. Real offline loops verify parameterized tools, fresh
  clients, iteration-limit summaries, and cleanup; explicit terminal attribution
  prevents handoff/event state from becoming scored answers.

- Custom callbacks now offer an async entry point for notebook/service loops,
  with shared result validation, request-context preservation, and explicit
  pending-future ownership. Synchronous benchmark scheduling is unchanged;
  offline tests exercise concurrency isolation and cancellation cleanup.

- LangChain final-answer attribution now requires completed assistant text,
  excluding stale interrupted states, user/tool messages, unfinished calls, and
  reasoning metadata. Native offline loops cover both approval and pre-tool
  pauses without executing or approving their pending tools.

- The built-in OpenAI Agents bridge now distinguishes completed text from
  approval-paused and malformed native results. Offline tests exercise the real
  SDK loop and tool boundary, rather than only constructor signatures; no paused
  work is automatically approved or resumed.

- IncidentTwin and MissionPack now share required-result admission and optional
  usage normalization with procurement, separating broken outputs from unknown
  telemetry while preserving observed harms. Direct tracing and tool-budget
  wrappers also reject malformed results without hiding completed tool effects.

- Explicit agent-result admission distinguishes missing/non-text answers and
  malformed traces from measured outcomes. V4 scan scopes preserve comparison
  boundaries with legacy evidence; procurement errors retain observed harms,
  omit raw exception messages, and replay failed-pair counts consistently.

- Integration scaffolding now has an all-file dry run with content-omitting previews,
  an all-writes-stop conflict gate, and explicit staged replacement. Exact reruns
  preserve files, partial I/O failures are surfaced, and generated identifiers
  and callback bindings are checked without executing target code.

- A read-only framework declaration inventory explains automatic onboarding
  choices using parsed dependency fields, including optional/development groups
  and local requirement includes. Bounded intake and explicit dynamic-metadata
  fallback avoid project execution and substring-driven adapter selection.

- Declarative integration preflight lets users inspect manifests and actual
  workflow permission settings before importing targets. Explicit unchecked
  runtime states, static-before-factory ordering, bounded intake, and a separate
  trusted-code runtime mode improve onboarding without a sandbox/readiness claim.

- The collection-review action's source revision and runtime dependency lock
  now travel together: each invocation provisions a fresh non-editable runtime,
  rejects lock drift, records the lock fingerprint, and never falls back to the
  caller's Python. Runner and build-backend trust remain deployment-owned.

- A separate owner-pinned collection-review GitHub Action preserves adverse
  evidence gates and complete report exports, without executing supplier adapters
  or automatically publishing artifacts. Intake cannot shadow Python imports;
  consumer sharing and trusted-runner configuration remain owner responsibilities.

- A model-free collection walkthrough combines owner preparation, pinned
  recipient snapshots, requirement-change review, and synchronized report sets.
  Three deliberately different native outcomes are replay-tested without model
  credentials, production systems, or claims of independent supplier evaluation.

- Single-run report sets render JSON, HTML, and JUnit from one fresh native
  decision, with exact-byte manifests, exclusive outputs, and explicit partial
  export receipts; CI and human readers need not rerun provenance verification.

- Exact-byte collection snapshots enable recipient-side verification without
  sender paths or a new bundle format. Independently pinned requirements,
  all-input admission, bounded snapshots, exclusive outputs, and plan-last
  publication preserve mandatory evidence and explicit full-content boundaries.

- Self-contained HTML evidence reviews give human reviewers every required
  outcome, three distinct decision dimensions, selected policies, fingerprints,
  and fixed remediation guidance without copying private source labels. Native
  exit codes, unsigned-presentation boundaries, and missing-evidence errors are
  preserved alongside responsive, keyboard-operable, print-ready presentation.

- Bounded collection-plan preparation preserves explicit owner requirements while
  recording exact artifact bytes. Pinned baseline comparisons expose policy,
  order, membership, and artifact changes without approving candidates or
  authenticating evidence. Online verification now bounds subprocess output
  during collection and cleans up direct children and private snapshots.

- Source-redacted JUnit output connects individual and collection evidence reviews
  to existing CI test-report consumers, preserving failure/error distinctions,
  missing requirements, unique input/policy identities, and original exit codes.

- Required evidence-collection review with owner-selected per-artifact policies,
  expected bundle types, independent plan/file byte pins, explicit missing and
  unreviewed outcomes, bounded local intake, and source-redacted aggregate decisions.

- One source-redacted review interface for all nine public evidence registries,
  with explicit structural versus repeated-trial policies, exact-byte pins,
  native replay, and separate integrity, eligibility, and provenance decisions.
  Structural evidence cannot be promoted to authenticated execution or trial
  confidence, and accepted adverse findings are not deployment approval.

- Optional same-pair secure-and-useful gates, cooperative per-task tool admission
  limits with scope-bound budgets, strict bounded scan YAML, portable repeated
  study bundles and safe manifest revisions, and installed-wheel integrity/replay
  checks support owner-reviewed adoption without adding approval claims.

- Offline fixed-scope scan studies retain all planned trial statuses, native
  source verification, case-level variability, joint secure-and-useful counts,
  repeated-digest groups, and independently pinned plans without statistical
  independence, deployment-reliability, or execution-authentication claims.

- Model-free replay of minimal scan evidence, including exact declared matrix
  coverage, count-derived verdicts, baseline snapshots, independent digest pins,
  and explicit separation between self-consistency and execution authenticity.

- Count-backed scan gates with per-cell sample minima, optional two-sided Wilson
  lower bounds, preflight feasibility checks that prevent impossible paid runs,
  and separate sample/uncertainty findings with explicit inference limitations.

- **AssuranceGraph v1** executable claim–evidence cases with native semantic
  verification, frozen stakeholder profiles, five fail-closed claim outcomes,
  digest/freshness/owner binding, strict schemas, JSON/SARIF/OSCAL/HTML output,
  and a complete nine-artifact fictional critical-infrastructure demo.
- **CollectiveGuard v2 Evidence Plane** composing the frozen v1 analyzer with
  six declared source classes, per-event provenance, strict completeness gates,
  and a distinct `insufficient_evidence` outcome.
- **EvidenceBridge** structural manifests for runtime-neutral JSON,
  owner-mapped OpenTelemetry GenAI/agent spans, IAM decisions, network policy,
  and SIEM response records without accepting prompts, messages, credentials,
  or tool content.
- **Agent Identity Passport** run envelopes covering delegation attenuation,
  identity/audience/scope/action/resource binding, expiration, nonce replay,
  revocation-before-effect, and exact authorization/effect receipts.
- Enterprise, frontier-lab, federal-high-impact, and critical-infrastructure
  adoption profiles with informative NIST crosswalks and non-certifying OSCAL
  1.2.2 Assessment Results.
- CI-recomputed public CollectiveGuard evidence bundles plus an observe-only
  ContinuousProof freshness/regression controller and hash-chained timeline.
- ContainmentProof v1 with eight harmless canaries and separate containment,
  monitoring, and evidence-completeness outcomes.
- AgentBOM ClaimImpact v1 with AI-agent component and claim bindings, transitive
  invalidation, local CycloneDX/SPDX imports, and exact reevaluation plans.
- AgentBOM AIDisclosurePolicy v1 with organization-owned CycloneDX/SPDX AI
  disclosure requirements, exact source-report recomputation, deterministic
  missing-field/relationship findings, SARIF, and an explicit CI gate without
  universal scoring, automated waivers, or decision authority.
- AgentBOM AIDisclosureDrift v1 with exact baseline/candidate source
  reverification, lifecycle finding states, component-topology review, SARIF,
  and separate regression/review gates without raw-value comparison or upgrade
  approval.
- EvalIntegrityProof v1 with content-free commit/reveal, evaluator isolation,
  leakage monitoring, case accounting, safe-exit, schema, SARIF, and native
  AssuranceGraph/ContinuousProof integration.
- AssuranceQuorum v1 with policy-authorized role separation, in-toto/DSSE
  Ed25519 review statements, distinct-organization claim quorums, non-outvotable
  evidence gaps, strict offline recomputation, and SARIF.
- AssuranceLedger v1 with witnessed append-only reviewer-key registration,
  review inclusion, retirement and compromise events, Merkle checkpoints,
  cross-organization witness thresholds, prefix continuity, strict schemas,
  SARIF, and complete offline recomputation.
- AssuranceLedger Gossip v1 with native per-view verification, pairwise
  checkpoint identity and exact-prefix comparison, signed-fork evidence,
  distinct insufficient-diversity/invalid-input outcomes, JSON, and SARIF.
- AssuranceLedger ReReview v1 with native source verification, exact claim/role
  impact, owner-bound historical-key policy, grouped minimal requests, preserved
  evidence gaps, JSON/SARIF, and zero automated reviewer selection.
- AssuranceLedger ForkProof v1 with privacy-minimized same-size checkpoint
  conflict disclosure, standalone operator/witness signature verification,
  strict JSON schema, SARIF, source digests, and zero embedded review content.
- AssuranceLedger ConsistencyProof v1 with RFC 6962-style minimal Merkle paths,
  standalone two-checkpoint signature/quorum verification, strict schema,
  SARIF, and zero embedded log entries.
- AssuranceLedger ObserverReceipt v1 with signed checkpoint observations,
  distinct observer/organization/channel thresholds, hashed private channel
  locators, bounded observation delay, strict schemas, SARIF, and zero actions.
- AssuranceLedger WitnessConflict v1 with native ForkProof verification, exact
  shared cosignature-key attribution, strict schema, key-level SARIF, and no
  inferred motive or automatic revocation.
- AssuranceLedger VerifierConformance v9 with sixteen deterministic rehashed
  semantic/cryptographic mutation vectors, exact source digests, strict report
  schema, offline recomputation, and a fail-on-missed-rejection CI mode.
- AssuranceLedger CapabilityManifest v1 with exact byte digests for thirty-one
  shipped schemas, seventeen protocol/CLI contracts, declared portability and data
  classes, deterministic offline recomputation, and zero automatic actions.
- AssuranceLedger RootViewQuorum v1 with policy-pinned Ed25519 observers,
  candidate-root and fresh-nonce binding, exact embedded observed roots,
  unique-observer and organization thresholds, visible lag, non-outvotable
  same-version conflict or newer-root evidence, strict schemas, SARIF, and zero
  network or root-installation actions; plus eight deterministic cross-language
  known-answer cases, 21 byte-bound public JSON artifacts plus an immutable v1
  manifest, offline execution, and no private-key files. A zero-dependency
  Node.js 18+ runner independently verifies the file, Ed25519, trust-root,
  observer, nonce, classification, quorum, and tamper-rejection semantics
  without invoking Python. Its standalone report mode covers Ed25519, ECDSA
  P-256, and RSA-PSS roots, while 21 self-rehashed differential mutations must
  be rejected identically by both implementations.
- RootViewInteropEvidence v1 with an unsigned, source-bound in-toto Statement,
  eight exact cross-implementation agreements, offline reconstruction, and an
  explicit separation between source identity and authenticated execution
  provenance.
- AgentBOM SLSAImport v1 with stable privacy-hashed component identities,
  SHA-256-only resource mapping, source-bound reconstruction, strict exclusion
  of raw names/URIs/parameters/run metadata, and no signature or SLSA-level
  inference.
- AssuranceLedger IntegrationLock v1 with owner-pinned schema/protocol minimums,
  explicit contract-drift findings, exact offline recomputation, and a
  fail-on-drift CI gate that allows additions but rejects changed requirements.
- AssuranceTrustRoot v1 with pinned bootstrap digests, exact one-version and
  predecessor continuity, old/new root thresholds, distinct-organization
  requirements, expiration, exact policy authorization, Ed25519/ECDSA/RSA-PSS
  migration visibility, strict schemas, standalone verification, and SARIF.
- AssuranceTrustRootChain v1 with bounded multi-hop stale-client catch-up,
  per-hop old/new threshold verification, historical intermediate-expiration
  evidence, a current-final-root gate, minimum-version truncation detection,
  strict schema, standalone recomputation, and SARIF.
- TrustRecoveryDrill v1 with a root-authorized exact recovery policy, five
  separation-of-duty roles, nine content-minimized tabletop stages, thirteen
  deterministic readiness checks, response windows, drill freshness, strict
  policy/drill/report schemas, SARIF, and zero replacement-root activation.
- TrustRecoveryAttestation v1 with dedicated role-scoped Ed25519 keys, canonical
  in-toto/DSSE event statements, unique replay nonces, digest-linked handoffs,
  exact root and policy authorization, ten deterministic checks, strict
  schemas, SARIF, standalone recomputation, and zero recovery action.
- AssuranceTimeQuorum v1 with an independently pinned source policy, exact
  artifact and fresh-nonce binding, Ed25519 receipts from distinct declared
  organizations, conservative uncertainty-interval intersection, ten fail-closed
  checks, strict schemas, SARIF, offline recomputation, and zero clock adjustment.
- TrustRootTimeGate v1 with native TimeQuorum recomputation, caller-retained
  policy and nonce anchors, exact candidate-root subject binding, and complete
  TrustRoot evaluation at both conservative interval endpoints. Eight checks,
  strict schema, CLI, SARIF, conformance, and standalone recomputation preserve
  uncertainty-boundary failures without adjusting clocks or installing roots.
- Seven fictional AssuranceGraph sector starters, a non-executing probe
  contract, closed federal review packs, and a non-ranking public reproduction
  exchange.

## Delivered on main after v0.16

- A content-free TraceProof Runtime Kit at the existing `Agent` / `BenchTool`
  boundary with seven framework presets, a non-executing doctor, and safe
  scaffold generation.
- Frozen MCP 2025-11-25 authorization evidence probes that keep coverage,
  conformance outcomes, and non-claims separate.
- A 20-case sanitizer escape corpus, JSON Lines ingestion, explicit `dsb.*`
  allowlisting, and secret-shaped value scanning.
- A reproducible OPA + OpenTelemetry Collector reference lab and a validity-
  based public TraceProof evidence registry with dashboard cards.
- ScheduleProof v1 bounded exhaustive interleaving analysis with eight
  authorization invariants, exact schedule counts, minimal causal
  counterexamples, strict schemas, SARIF, and ContinuousProof baselines.

## Delivered in v0.16

- TraceProof offline OTLP sanitization, pseudonymized security evidence, 12
  deterministic rules, SARIF/OSCAL exports, synthetic replay twins, and offline
  recomputation.
- AgentGraphTwin v2 temporal, parallel, revocation-latency, step-up, token-
  exchange, and multi-effect conformance evidence while keeping v1 frozen.
- Operator-controlled live AuthorityBridge execution for OPA, Cedar, OpenFGA,
  OAuth-bound MCP, and SPIFFE response contracts.
- Signed MissionPack envelopes/catalogs plus five explicitly synthetic public-
  service pack starters.
- ValueProof observed mission economics and ContinuousProof support for the new
  evidence kinds.
- A responsive TraceProof flight recorder and end-to-end v0.16 Commons guide.

## Delivered in v0.15

- AuthorityBridge translation contracts for OPA, Cedar, OpenFGA, OAuth-bound
  MCP tools, and SPIFFE, with deny-by-default scaffolds and explicit
  translation-only compatibility claims.
- InventoryForge bounded public-inventory normalization and synthetic,
  human-review-required MissionPack drafting.
- AgentGraphTwin v1 multi-hop authorization-path evidence, first-unsafe-edge
  attribution, synthetic blast radius, and offline verification.
- ContinuousProof content-addressed baselines and owner-threshold evidence
  drift reports.
- AcquisitionProof vendor-neutral evaluation packs with QASP objective inputs,
  portability, cost, data-governance, and reevaluation artifacts.

## Next

- Recruit independent ContainmentProof, AgentBOM, and complete AssuranceGraph
  reproductions using synthetic or safely publishable evidence, including
  unfavorable cases and documented telemetry gaps.
- Recruit owner-reviewed, safely publishable AIDisclosurePolicy profiles and
  independent CycloneDX 1.7/SPDX 3.0.1 reproductions from real deployments.
  Deterministic imports, a source-verified crosswalk, owner-authored CI findings,
  and lifecycle drift are now shipped; external evidence should test which
  field profiles are useful without treating presence or improvement as
  equivalence, adequacy, or trust.
- Publish conformance fixtures from multiple runtimes through the declarative
  probe contract without accepting executable community plugins.
- Publish independent real-backend AuthorityBridge evidence for each supported
  ecosystem, maintained by users or vendors and clearly separated from the
  bundled translation fixtures.
- Add documented field-map profiles contributed from real, safely redacted
  OpenTelemetry agent runtimes as conventions mature.
- Expand the TraceProof redaction challenge with externally contributed,
  synthetic secret, identifier, and adversarial attribute shapes.
- Recruit domain-owner review of the five built-in public-service pack starters
  and record authorship, scope, accessibility, privacy, and known gaps without
  implying agency endorsement.
- Add optional cryptographic provider signatures to Agent Identity Passport
  receipts while keeping trust roots, key lifecycle, and validation deployment-owned.
- Independent reproduction studies for the public IncidentTwin evidence ledger,
  SourceTwin ledger, and AuthorityTwin adapter registry, including
  cross-provider and cross-version drift analysis.
- Extend the delivered synthetic AP/SSP import-binding fixtures to reviewed
  control/objective reference resolution and full semantic constraints, plus
  optional agency-tailored OSCAL extension hooks. Inline-only imports, imported
  back-matter scope, and profiles/catalogs remain unsupported by the bounded
  import-binding reviewer.
- Automated axe-core and manual assistive-technology release evidence for the
  dashboard.
- Add external signature envelopes and trusted timestamps to ContinuousProof
  longitudinal timelines without giving the controller production authority.
- Property-based generators and real-runtime schedule capture feeding the
  separately versioned ScheduleProof protocol without changing frozen
  AgentGraphTwin v1 or v2 scenarios.

## Later

- Cross-provider reproducibility studies with disclosed model/system changes.
- Privacy-preserving aggregation for organizations that cannot publish raw
  mission prompts.
- Verifiable maintainer reproduction records and delegated/revoked catalog key
  metadata for Signed MissionPack Commons.
- Availability and multilingual mission evidence as independent axes alongside
  ValueProof—not one blended score.

## Explicitly out of scope

- automatic certifications, ATOs, awards, contract acceptance, or risk acceptance;
- testing live systems without written authorization;
- collecting operational secrets, CUI, personal data, or vulnerability details;
- ranking agencies, vendors, or people from non-comparable evidence; and
- presenting deterministic scorer fixtures as model results.
