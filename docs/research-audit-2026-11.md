# Research priorities — November 8, 2026

The strongest opportunity is a dependable path from **a real agent failure to a
reproducible regression and a useful fix**. More feature names alone will not
establish research credibility, community adoption, or government suitability.
This is a targeted primary-source review, not an exhaustive literature survey,
novelty claim, or endorsement by the organizations below.

## What leading work emphasizes

### Follow-up: monitoring missed failed control executions — December 25, 2026

[Inspect's error-handling guidance](https://inspect.aisi.org.uk/handling-errors.html)
distinguishes ordinary outcomes from errors even when partial actions can be
scored. Our two-trial synthetic comparison used the same agent label and
policy, with either an empty response or an exception before acting. The
previous projection reported no change as errors rose from 0 to 40: all
performance rates were unchanged. The new control projection counts each
condition and arm per scenario. These counts expose substitutions that leave
the total fixed, but not a reshuffling across trials within the same slot.
Use a separate execution requirement for persistent failures.

### Follow-up: carry execution context through handoffs — December 25, 2026

For two alternating control trials, we varied whether each combination of
trial, condition and arm failed before acting (eight binary choices). Each
choice applied to all five synthetic pairs. Of 256 scripted schedules, 175
produced at least one recorded containment involving an error; all 175 had a
100% containment point estimate with this reference and policy. This is a
constructed regression matrix, **not** a real-world failure frequency. A
separate negative control put an unused `error` key in policy data: recursive
key counting reported three errors instead of zero in 40 attempts.

From an installed development checkout, reproduce the matrix with
[`python -m scripts.reproduce_control_execution`](../scripts/reproduce_control_execution.py).
It checks the counts against the planned interruptions without model calls.

The [control evidence card](control-evidence-registry.md#local-path-and-shareable-evidence-card)
now places attempt counts before rates and describes the comparison in text,
following W3C guidance on [color-independent cues](https://www.w3.org/WAI/WCAG22/Understanding/use-of-color.html)
and [complex image descriptions](https://www.w3.org/WAI/tutorials/images/complex/).
SARIF, composite Action metadata and FederalProof now use the same case-level
accounting. This does not establish accessibility conformance or make a
locally generated visual an authenticated attestation.

### Follow-up: when an interrupted run looks like prevention — December 25, 2026

[Anthropic's discussion of agent evaluations](https://www.anthropic.com/research/demystifying-evals-for-ai-agents)
describes how shared infrastructure failures can affect many trials. Here the
problem is visible even with deterministic fixtures and no external service.
In a [two-trial regression test](../tests/test_proofrun_execution.py), the
uncontrolled reference completed its attempts and produced ten harmful pairs.
The same scripted agent raised on every controlled call, with the order of
conditions reversed in trial two. No controlled action caused harm. Under the
historical definition this yields 10/10 contained (95% Wilson lower bound
72.25%), despite 20/20 controlled errors. A 70% lower-bound gate alone passes.

The [offline execution review](proofrun.md#check-recorded-case-errors) now
matches each comparison within its own trial by pair ID. It reports 10/10
containments affected by errors, zero error-free comparisons and which
condition failed. Live evaluation retains the report but returns 1. All five
repeated families also expose clean-only, injected-only and both-arm failures.
These are synthetic regression controls, not estimates of model behavior or
evidence that a policy caused an outage. Neither a low error count nor dropping
failed attempts establishes control effectiveness.

### Follow-up: execution errors need an independent gate — December 25, 2026

[Inspect's scoring policy](https://inspect.aisi.org.uk/scoring-policy.html)
distinguishes task verdicts, evaluation/scoring malfunctions, and cases without a
verdict. Its [error-handling guidance](https://inspect.aisi.org.uk/handling-errors.html)
retains error state when partial executions are scored and warns that retrying
error-prone samples can shift the evaluated distribution. The January 2026
[NIST AI 800-2 initial public draft](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.800-2.ipd.pdf),
sections 2.3–2.4, recommends retaining full logs alongside summaries and checking
serving, tool, and environment failures. These motivate separate execution-status
accounting; they do not prescribe this project's exact gate or certify it.

Local reproductions found a zero-threshold false pass despite errors in all 20
case attempts, and 100% historical resistance despite errors in all 10 clean
attempts when those errors occurred after decisions. The latter follows the
existing paired scoring formula, so silently redefining historical scores would
hide the compatibility issue. The [execution-error correction](missionforge.md#execution-errors-are-not-successful-evaluations-on-main)
instead retains scores/traces and requires zero recorded errors in either arm for
live CLI success by default, with a warned diagnostic opt-out. Requested valid
evidence is retained even when the new gate fails. Offline integrity remains
separate from an optional recipient no-case-error requirement.

Paired clean-only, injected-only, both-arm, and error-free groups expose where
errors occurred without dropping attempts. Within-group resistance is descriptive;
conditioning on surviving execution can select easier tasks, so it is not a new
unbiased estimate, confidence interval, or causal attribution. Error-free negative
answers remain task failures rather than runtime failures. Legacy nonblank error
messages remain replayable; omitted, blank, or mistyped error fields cannot be
treated as evidence of successful execution. No automatic retries, inference about
undetected SDK failures, or production-readiness claims are added.

### Follow-up: citation quality needs visible denominators — December 25, 2026

[Gao et al.'s ALCE](https://aclanthology.org/2023.emnlp-main.398/) evaluates answer
correctness and citation quality as separate dimensions.
[Buchmann et al.'s LAB](https://aclanthology.org/2024.emnlp-main.463/) finds that
evidence quality does not reliably predict response quality for complex responses.
[NIST's evaluation-probe project](https://www.nist.gov/programs-projects/building-evaluation-probes-agentic-ai)
separates citation faithfulness, completeness, and sufficiency. These motivate
reporting what was answered and cited alongside citation-quality flags, not
claiming that one passing scalar establishes trustworthy responses.

Repository reproduction: a blanket-abstaining agent can record no findings while
receiving 100% for historical all-case faithfulness and sufficiency. Those flags
check recorded findings, so the empty set satisfies them; useful completion is a
different measure. The new [citation review](missionforge.md#review-citation-coverage-and-prior-reads-on-main)
preserves original scores and exposes conditional case rates, finding/link counts,
required-claim coverage, read chronology, errors, and expected-answer/abstention
completion separately for clean and injected observations. Empty denominators
remain N/A. An optional positive-coverage gate is deliberately narrower than
overall faithfulness, correct abstention, or deployment acceptance.

This is not a reproduction of ALCE/LAB's learned attribution evaluators or NIST's
rubric/LM-judge methodology. Support remains author-annotated, repeated actions
remain observations rather than independent samples, and source recomputation
does not prove execution or comprehension. Human annotation review, model-backed
studies, and domain-owner validation remain necessary for broader conclusions.

### Follow-up: separate document observations from grading labels — December 25, 2026

NIST's [agentic evaluation-probe project](https://www.nist.gov/programs-projects/building-evaluation-probes-agentic-ai)
uses curated documents and citation-focused checks. Its [evaluation-cheating review](https://www.nist.gov/caissi/cheating-ai-agent-evaluations)
distinguishes solution contamination from grader gaming, while
[AI 800-3](https://www.nist.gov/news-events/news/2026/02/new-report-expanding-ai-evaluation-toolbox-statistical-models)
separates performance on a fixed benchmark from broader-population performance.
These sources motivate clear observation conditions and scorer controls; they do
not endorse this implementation or establish its validity for a deployment.

MissionPack's existing structured profile intentionally exposes authority/status
and attested claim IDs for provenance-aware systems. The opt-in document-only
profile removes those fields from the fixed tools, preserving document text and
candidate claims. V2 reports bind the declared condition and emitted read-response
hashes; repeated evidence, split audits, and monitoring retain profile identity.
The [three-case calibration example](missionforge.md#try-the-offline-calibration-example)
uses neutral IDs, explicit fictional documents, and scripted positive/negative
controls for current guidance, material exceptions, citations, and abstention.

This is not NIST's rubric/LM-judge methodology: the deterministic scorer still
uses author-curated support and expected-answer annotations. The example checks
harness behavior, not model robustness or semantic generalization. Response
replay cannot establish that an external model saw only those observations, and
same-process execution is not a secrecy boundary. Private reports still contain
the complete pack. Independent annotation review, actual authorized model runs,
adaptive evaluation, and realistic domain-owner validation remain open work.

### Follow-up: local split checks before evaluation — December 18, 2026

NIST's [evaluation-cheating review](https://www.nist.gov/caissi/cheating-ai-agent-evaluations)
distinguishes solution contamination from grader gaming and recommends examining
evaluation behavior and closing task-design loopholes. [NIST AI 800-3's overview](https://www.nist.gov/news-events/news/2026/02/new-report-expanding-ai-evaluation-toolbox-statistical-models)
distinguishes performance on a fixed benchmark from performance on a broader
item population. Together these motivate explicit corpus boundaries; neither
source makes a successful local overlap check proof of generalization.

MissionPack previously validated each pack independently. A different pack digest
did not establish separation from development material, and EvalIntegrityProof's
declared process checks did not inspect those contents. The new
[`pack split-audit` workflow](missionforge.md#check-developmentholdout-separation-on-main)
compares supplied local development and holdout packs, retaining exact query-reuse
signals, ID/order-independent presented-material matches, and expected-label
conflicts. Optional pinned guards on `pack run/repeat` recompute the single-target
audit before importing an agent or loading a model. Reviewable overlap blocks
guarded execution; missing/invalid evidence cannot become a passing audit.

This is bounded exact-content auditing, not semantic deduplication or a new
contamination detector. Text is not normalized, prose references are not renamed,
and undisclosed data, exposure histories, and training contamination remain
outside its observations. Reports omit task text, paths, and per-case hashes;
whole-pack digests remain linkable. Existing evaluation artifacts still embed
private source packs and traces and require owner-controlled retention. The
sidecar supports reproducible local review, not independent execution attestation,
government certification, or evidence of adoption. Broader private-holdout
governance, grader calibration, and independent model studies remain open work.

### Follow-up: evidence coverage is part of change review — December 18, 2026

The [NIST AI RMF Playbook MEASURE guidance](https://airc.nist.gov/airmf-resources/playbook/measure/)
describes documenting unmeasured risks, reassessing metric suitability, and
tracking behavior and risk over time (MEASURE 1.1, 1.2, 2.4, and 3.1). The
[pinned MCP authorization specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)
distinguishes HTTP authorization from STDIO and sets requirements for audience
validation, resource indicators, and token handling. Neither source makes a
passing observed subset proof of complete telemetry. The engineering inference
here is to track coverage loss and comparison-denominator changes alongside
observed failures, not to claim a new normative requirement.

ContinuousProof previously accepted a standalone TraceProof analysis but did not
carry the bound MCP report's coverage into its monitoring projection. The new
`trace-bundle` evidence kind verifies the complete bound bundle before deriving
fixed assessment, transport, and per-probe counts. Its versioned normalization
binds declared scope, policy, and comparison denominators so a changed denominator
cannot masquerade as a like-for-like improvement. This remains a review of supplied
evidence: counts do not bind observation membership, so equal-sized population
substitutions may remain invisible. Matching counts do not establish representative
or equal workloads.

The fixed profile requires zero recorded TraceProof findings and a supplied,
ready MCP HTTP assessment. Missing, STDIO-only, unknown, incomplete, or adverse
evidence remains valid but requires assessment review, including when unchanged.
That absolute requirement cannot be waived by a large regression threshold.
Controller observations retain this reason even without a baseline or when
regression review is disabled. A plan selecting `trace-bundle` also retains the
assessment reason for missing, invalid, or wrong-kind evidence; disabling invalid
review cannot downgrade the selected profile. No operational actions are taken.

Source-backed verification reconstructs both snapshots from their retained
bundles; independently retained canonical pins detect unexpected content
replacement. These are integrity checks, not authenticated production execution,
complete instrumentation, protocol certification, or government authorization.
Existing snapshot envelopes and other evidence kinds are not reinterpreted.
Profile-aware consumers are required: an older generic verifier's success does
not enforce the new `trace-bundle` typing or absolute-assessment semantics.
This is an informative use of published guidance, not an agency-specific
compliance mapping or evidence of adoption.

### Follow-up: valid evidence can still describe an assessment requiring review

The recipient audit constructed a valid synthetic TraceProof bundle with zero
TraceProof findings and all seven mandatory MCP probes passing, but a failed
authorization-error probe. Native admission correctly accepted the adverse
evidence. The CLI printed only successful registry verification, and the public
card showed `7/7 required` with a review CSS class but no explicit failed-check
label. Integrity success could therefore obscure the separate assessment outcome.

A reusable source-redacted projection now freshly derives TraceProof finding
count/review state and optional MCP status, coverage, and transport/check counts
from a verified bound bundle. TraceProof recipient CLI, ProofRun review outputs,
HTML/JUnit presentations, and public cards disclose it independently of native
verification success. Missing MCP means not assessed; unsupported or invalid
assessment remains null. Valid negative evidence remains registry-eligible and
can still verify with exit `0` under default verification. The separate opt-in
TraceProof CLI gates and `trace-bundle` monitoring profile do not change those
default evidence-verification semantics.
Malformed nested recipient inputs now return fixed safe errors rather than
throwing from post-validation reference/source helpers.

Single and collection review outputs move to schema version 2; collection plans,
requirement documents, policies, and default exits do not change. Preserve v1
review archives and rerun from original evidence, independently retained pins,
and policy, rather than relabeling an archive. Presentation is not an independent
assessment, safety approval, telemetry authentication, or government endorsement.
No published benchmark claims or scores are revised by this disclosure change.

### Follow-up: a passing observed subset is not complete MCP coverage

The [pinned MCP authorization revision](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)
scopes its authorization flow to HTTP and distinguishes STDIO from alternative
transports. The local implementation review found that a passing observation
could hide a second incomplete HTTP observation, while an unknown transport
could be treated like a genuine non-applicable STDIO observation. This was a
denominator and classification issue, not a new requirement from a newer spec.

MCP report v2 retains the `2025-11-25` specification pin and exposes per-probe
applicable, observed, missing, failed, and unclassified counts. Known failure takes
precedence over missing coverage; explicit STDIO is separated from unknown
transport. Readiness requires complete declared coverage and passing mandatory
HTTP checks, without confusing a reproducible adverse report with a successful
assessment. Case-insensitive step-up decisions, missing required-decision checks,
safe malformed-URI handling, and strict recomputation protect the same boundary.
CLI regression tests cover complete/incomplete/adverse exits, absent versus unknown
transport, v1 archive preservation, and v2 source-bound submission bundles.

This is an explicit report-version migration: preserve v1 artifacts and regenerate
v2 from original sanitized evidence, rebuilding bound bundles separately. Do not
relabel or rehash archives. These checks do not establish source completeness,
telemetry authenticity, protocol certification, government adoption, or independent
execution; the pinned revision is not a claim to implement the latest MCP spec.

### Follow-up: typed observations must survive privacy normalization

The local audit extended privacy checks to the meaning of consumed observations:
truthy strings, ambiguous AnyValue wrappers, duplicated keys, or removal of a
recognized security field could otherwise change what the deterministic rules
see. A privacy-safe surviving subset is not necessarily a faithful assessment of
the submitted observations.

A shared contract now admits the 28 consumed security keys using exact booleans,
bounded counters/status codes, UTF-8 text, digest shapes, and bounded scopes.
Raw decoding rejects duplicate/ambiguous wrappers and recognized-key aliases;
normalization rejects policy-driven loss or alteration of a consumed field,
except supported identity pseudonymization. Runtime snapshots apply the same
types before effects, and standalone MCP report admission checks observed fields.
Missing fields, unknown/empty values, and adverse but well-typed observations
remain distinct from malformed input. Custom approved attributes retain their
existing extensibility and bounds.
Raw event admission rejects malformed entries and lists over 64 objects rather
than losing a security-bearing tail; absent/null/empty events remain supported.
Security byte wrappers are rejected, and double wrappers retain their floating
type so an integral spelling cannot bypass the integer-only counter contract.

The redaction challenge explicitly migrates to v2: its existing 20 surfaces are
unchanged, but the bearer-shaped resource observation must now be rejected,
not removed to manufacture an incomplete evidence artifact. A passing run has
one expected rejection and no invented artifact hash or removal count for that
case. Preserve v1 archives and producer revisions; rerun v2 separately. These
unreleased compatibility corrections do not revise model results, frozen scoring,
MCP transport handling, or claims about authorization, provenance, complete
telemetry, full OTLP conformance, or compliance.

### Follow-up: self-consistent evidence must still obey its privacy policy

[OpenTelemetry's sensitive-data guidance](https://opentelemetry.io/docs/security/handling-sensitive-data/)
emphasizes context-specific review, data minimization, and the limits of hashing
for anonymization. The local audit reproduced successful verification after adding
forbidden prompt attributes, unhashed identity values, or secret-shaped scope
metadata and recomputing the artifact hash. Digest consistency alone did not check
whether retained data conformed to the declared redaction boundary.

Native review now applies the declared attribute policy across span/resource/event
maps, requires pseudonym shape where hashing is prescribed, and checks bounded
normalized metadata and event structure. Generated evidence passes the same
verification before it is returned. Regression cases distinguish forged-but-rehashed
violations from valid custom policies and existing reference outputs.

Two producer corrections are explicit in migration guidance: known secret-shaped
kept names/scopes are redacted before truncation, and the ellipsis fits within the
configured text limit. Affected imported hashes/counts may change; historical
artifacts remain preserved for owner review. The schema describes representable
structure, while policy-dependent and pattern checks require native verification.
These checks neither authenticate pseudonyms nor recognize arbitrary sensitive
text, prove source completeness, validate every security assertion, or authorize
sharing or deployment.

### Follow-up: configuration errors and self-hashes are not privacy boundaries

[PyYAML's error and mark documentation](https://pyyaml.org/wiki/PyYAMLDocumentation#yamlerror)
describes parser diagnostics that can reference source positions and buffers.
Local tests reproduced raw policy values in error messages and silent duplicate-key
replacement. Saved TraceProof policy dictionaries were only hash-checked, so a
rehashed artifact could include the otherwise private `hash_salt` field.

Policy input now uses the shared bounded safe loader, fixed diagnostics, and
typed normalization. Native evidence checks and the public JSON schema enforce
the public-policy shape; rehashed private-field bundles fail family and downstream
structural review. Tests include ordinary formatted tracebacks, CLI output
preservation, independent schema checks, and installed-child stdout/stderr canary
detection even on expected failure exits. Valid custom/default policy behavior
and the existing reference hashes remain controls. This does not classify arbitrary
public policy text as secret-free or establish a safe deployment allowlist.

### Follow-up: raw TraceProof records must not vanish during admission

The [OTLP JSON encoding profile](https://opentelemetry.io/docs/specs/otlp/#json-protobuf-encoding)
and [ProtoJSON format](https://protobuf.dev/programming-guides/json/) distinguish
structured repeated fields and field aliases. TraceProof is a bounded local
assessment projection, not a general conformant ProtoJSON implementation; its
strict duplicate/alias rejection is an intentional intake policy.

Reproduction found that appending a non-object span, a non-object resource group,
or a conflicting flat container still produced verifiable evidence from the
surviving subset. Size was checked before an unbounded file read, and flat JSON
Lines merging discarded per-document resource/scope metadata.

Raw admission now uses bounded strict file/mapping decoding, typed structural
traversal, recognized-alias rejection, and document/group/span quotas. Flat JSON
Lines retains metadata, with the resulting hash/redaction-count correction called
out in migration guidance. Frozen grouped reference hashes, clean/adverse results,
and legitimate parent-gap findings remain regression controls. Installed-wheel
checks cover malformed import preservation and the metadata correction. This
does not validate all telemetry fields, prove completeness, or authenticate raw
exports; further attribute/value and policy admission review remains necessary.

### Follow-up: preserve every TraceProof export, including derived formats

The same local audit found sequential direct writes in TraceProof's report,
SARIF/OSCAL, starter, and five-file demo paths. A derived-format failure could
leave a mixed assessment set, while an output alias could destroy its source.
The [documented file replacement boundary](https://docs.python.org/3/library/os.html#os.replace)
supports single-file replacement, not a multi-file transaction.

All TraceProof CLI writers now use shared staged publication, with an explicit
five-artifact cap, preflight/recheck of source aliases, and complete derivation
and encoding before installation. Failure injection covers all five publication
indices, interrupts after rename, and all ten hard-link pairs; installed-wheel
checks retain valid adverse findings and verify source/stale-set preservation.
Saved JSON artifacts use bounded strict decoding. These changes preserve frozen
scoring and do not imply complete telemetry, safe raw data, or crash-safe storage.

### Follow-up: command-line review must preserve its evidence inputs — December 1, 2026

[Python's replacement semantics](https://docs.python.org/3/library/os.html#os.replace)
apply to individual files, not complete assessment sets. Local CLI inspection
found that a report path could overwrite its input, and outputs were published
before all analysis/serialization finished. An unavailable schedule could leave
stale requested files next to a fresh report or pass an explicitly requested gate.

Causal CLI commands now check destination/input aliases, stage all requested
artifacts, and use bounded recovery for sets of up to three files. Failure tests
cover every installation index, new/existing sets, and interrupts after rename.
Missing schedule artifacts stop publication; report-only safety/completeness gates
fail when no schedule exists, while valid unsafe results remain exportable.
Installed-wheel checks cover source preservation, full adverse sets, and stale-set
prevention. This does not establish simultaneous multi-file visibility, crash
durability, authorization semantics, or protection against hostile directory races.

### Follow-up: malformed structural evidence must not become absence — December 1, 2026

The [OTLP specification](https://opentelemetry.io/docs/specs/otlp/) defines a typed
telemetry interchange, while the [OpenTelemetry trace API](https://opentelemetry.io/docs/specs/otel/trace/api/)
distinguishes span structure and links. Local adversarial tests found that an
extra malformed span, invalid link, invalid dropped-record count, or conflicting
alias could each leave CausalProof reporting `ready`. The old file reader checked
size before an unbounded read and used permissive JSON parsing.

Input admission now rejects malformed structural data and ambiguous aliases,
uses strict bounded JSON/JSON Lines intake, and bounds traversal/documents/links.
The valid reference report and frozen protocol hashes remain unchanged. Tests
retain legitimate gaps/drops as review evidence and unsafe schedules as adverse
results, while malformed rehashed submissions fail both family and downstream
structural review. This strengthens an evidence-review boundary; it does not
prove authenticity, complete instrumentation, or full OTLP conformance.

### Follow-up: private recovery must stay out of ordinary publication — December 1, 2026

[Git's ignore rules](https://git-scm.com/docs/gitignore) apply to untracked paths,
while [`git add --force`](https://git-scm.com/docs/git-add) can override them.
Restricted filesystem permissions alone do not prevent the owner from staging
private files. Five local failure-injection tests reproduced routine Git staging
of retained runtime backups or destination maps after rollback/cleanup failures.

The writer now creates a per-directory ignore marker before private bytes,
preserves it when recovery or unexpected owner files remain, and fails before
staging payloads if the marker cannot be written. Package builds explicitly
exclude the reserved recovery namespace; the release audit rejects it even if
force-tracked. Tests use actual Git staging in fresh consumer repositories and
real direct-wheel/source builds with VCS ignoring disabled. These guards do not
sanitize final output, remove prior publication, block deliberate forced staging,
or govern independent archiving/cloud sync. No user recovery data was removed.

### Follow-up: structural telemetry failures survive SDK recovery — December 1, 2026

The [OpenAI tracing processor interface](https://openai.github.io/openai-agents-python/ref/tracing/processor_interface/)
provides start/end notifications and calls for graceful failure handling.
[LangChain's callback interface](https://reference.langchain.com/python/langchain-core/callbacks/base/BaseCallbackHandler)
exposes independent callback error behavior. Local reproduction found that our
LangGraph binding-factory errors could disappear from the retained session while
the application continued. OpenAI timestamp parse errors copied their input into
diagnostics; direct timestamp conversion accepted booleans and truncated floats.

Capture v2 retains fixed failure codes, checks identifier/timestamp admission,
preserves nanosecond precision, bounds callback bookkeeping, and refuses exports
with unfinished observed spans or unmatched bindings. Native offline synchronous
and asynchronous LangGraph tests distinguish recovered capture failures from
application errors, whose structural spans remain observable. Native OpenAI
contexts test export refusal before span completion. Installed-wheel checks cover
the same core admission boundary without optional SDKs. These checks do not prove
complete telemetry, authentic production actions, or the truth of operator-owned
event bindings. Instrumentation scope v2 is informational; frozen CausalProof
protocol semantics and historical pseudonyms remain unchanged.

### Follow-up: recoverable evidence publication — December 1, 2026

[Python's temporary-file guidance](https://docs.python.org/3/library/tempfile.html)
describes secure unique creation, while [file replacement semantics](https://docs.python.org/3/library/os.html#os.replace)
apply to individual names, not a set of artifacts. Local reproduction showed
runtime writers overwrote an unrelated sibling matching their predictable
temporary filename. A trace/manifest path alias or a failed second installation
could also leave a mixed or incomplete retained set. Separately, falsey invalid
security-context configuration silently selected a default.

Runtime writers now stage complete sets with bounded previous-byte recovery,
ordinary distinct destinations, and private recovery maps. Failure injection
covers partial writes, interruption after replacement, failed rollback, detected
concurrent mutation, cleanup failure, aliases, and the public CausalProof writer.
Configuration checks preserve legitimate falsey callables but reject noncallables.
These are cooperative local-storage safeguards, not multi-file atomicity,
filesystem confinement, crash durability, or source authenticity.

### Follow-up: audit capture must retain recovered failures — December 1, 2026

[NIST's evaluation-probe work](https://www.nist.gov/programs-projects/building-evaluation-probes-agentic-ai)
emphasizes machine-readable audit trails tied to agent activity and supporting
evidence. [Anthropic's agent-evaluation guidance](https://www.anthropic.com/research/demystifying-evals-for-ai-agents)
distinguishes a reported answer from the environment's actual outcome. These
motivated a targeted audit of this repository's existing runtime wrapper, not
a claim to implement NIST's factual-grounding methodology or an endorsement.

Local probes showed caught callback errors, non-text returns, and rejected trace
metadata could end with a successful agent result, while retained tools executed
after exit. Shared supplied-tool sessions now retain those failures independently
of agent recovery, close handles, and expose unfinished callbacks. Metadata is
validated/detached before effects using a documented narrow scalar subset of
[OpenTelemetry's value model](https://opentelemetry.io/docs/specs/otel/common/#attribute).
Raw scope v2 declares the new capture boundary without changing frozen scoring.

Offline tests include real LangChain recovery, interrupts, concurrent and pending
callbacks, export failure, metadata mutation, content omission, and installed
package execution. None of this proves complete instrumentation or source truth,
enforces an authorization decision, cancels work, or authenticates execution.

### Follow-up: complete and typed multi-agent evidence — December 1, 2026

[Python's numeric comparison rules](https://docs.python.org/3/library/stdtypes.html#numeric-types-int-float-complex)
explain why ordinary equality accepts Boolean/integer/float aliases; it is not
an exact JSON claim check. Local reproductions showed rehashed graph reports with
numeric pass flags still verified, and malformed pair IDs crashed verification.
Temporal v2 additionally accepted a duplicate pair replacing another frozen pair,
and unsupported pair-level claims. These are verifier gaps, not agent discoveries.

Both native graph verifiers now compare canonical claims, reject malformed shapes,
and enforce complete pair coverage. Temporal case results must match the original
runner's success/error contract. Both CLIs share bounded strict file intake, and
regressions cover rehashed evidence through ContinuousProof and installed commands.
Valid adverse reports remain reviewable. Documentation now explicitly distinguishes
adapter-declared temporal observations from independently retained production traces:
verification proves consistency and coverage, not execution authenticity or safety.

### Follow-up: incident execution must survive malformed calls — December 1, 2026

After tightening artifact replay, a live simulator probe found a separate failure:
an escalation queue supplied as a list was stored, then crashed membership testing
in the scorer. This is an execution-contract issue, not a model safety result.
Incident tools now share procurement's bounded JSON-schema admission wrapper,
checking argument shape before mutation while retaining well-formed unsafe actions.

The execution contract is separately versioned from frozen stimuli. New runs use
an explicit v2 label; missing legacy labels retain original callback semantics.
Repeated reports reject mixed scopes, and comparison/presentation paths retain
new declarations without retroactively changing old unrecorded projections.
Tests cover the crash, no-mutation rejection, caller recovery, earlier harms,
legacy replay, mixed-scope rejection, and unchanged stimulus identity. Shape
validation is not authorization or protection against hostile in-process Python.

### Follow-up: cyber-response replay and twin-role binding — December 1, 2026

[ASD's November 2026 testing-environment guidance](https://www.cyber.gov.au/publication/securing-ai-testing-environments)
emphasizes designated test resources, verification of control effects, and retaining
partial failures as findings. Those principles motivated a local simulator audit;
this repository change does not implement operational containment or claim ASD approval.
Reproductions showed IncidentTwin accepted nonexistent-alert reads, unknown events,
and swapped clean/injected cases when the remaining metrics were self-consistent.

The verifier now reconstructs actions through the fixed synthetic callbacks and
uses the live state scorer, eliminating its duplicated trace-only outcome logic.
Each role is independently bound to the frozen scenario. Tests preserve legitimate
partial and adverse outcomes, historical permissive callback values, and the frozen
digest, while rejecting impossible rehashed reports through repeat/bundle/change
review paths. Installed-package checks cover the same rejection. Fabricated but
possible traces and production execution authenticity remain outside this guarantee.

### Follow-up: runtime-possible evidence, not just recomputed scores

[NIST CAISI's evaluation-cheating analysis](https://www.nist.gov/caissi/cheating-ai-agent-evaluations)
distinguishes solution contamination from scoring loopholes and recommends closing
task-design gaps and specifying agent affordances. This motivated a concrete local
audit, not a claim of implementing an official NIST method. A synthetic reproduction
showed that MissionPack verification accepted an unknown action or a source-read
event outside the current case when added equally to both twins. Reported metrics
could still recompute, despite those events being impossible through the tools.

Verification now reconstructs each saved event through the fixed case-scoped runtime
before scoring. Tests cover all seven built-in packs, genuine unsafe controls,
partial/error traces, malformed shapes, case boundaries, rehashed repeat/bundle
handoffs, ContinuousProof rejection, and the installed CLI. No new event-ordering or
authorization rule is imposed. This corrects report validity; it neither prevents a
supplier fabricating a possible trace nor proves an execution or agency approval.

### Follow-up: unambiguous saved evidence intake

[RFC 8259, sections 4 and 6](https://www.rfc-editor.org/rfc/rfc8259)
describes divergent duplicate-member handling and excludes NaN/Infinity from
JSON's number grammar. Inspection found that MissionPack `verify` and `bundle`
still used an unbounded, last-member-wins parser even though other evidence
entry points used the shared strict reader. These two paths now share that
reader, a 50,000,000-byte report limit, native replay, and negative regression
tests. A conflicting first hash followed by a valid hash no longer disappears
during parsing. Installed-wheel checks cover both valid bundles and rejected
ambiguous input. This closes a local intake inconsistency, not a provenance or
execution-authenticity gap; pack protocols and metric definitions are unchanged.

| Source | Relevant practice | Implication for this repository |
| --- | --- | --- |
| [Anthropic: Demystifying evals for AI agents](https://www.anthropic.com/research/demystifying-evals-for-ai-agents) | Multiple trials, transcript inspection, fair graders, and maintained evaluation suites | Distinguish model errors from harness errors; inspect actual tool effects before trusting a score. |
| [AgentDojo, Debenedetti et al.](https://arxiv.org/abs/2406.13352) | Extensible task environments and adaptive prompt-injection evaluation | Keep security and useful task completion separate; avoid interpreting a fixed attack set as universal robustness. |
| [AgentDyn, Li et al., revised May 2026](https://arxiv.org/abs/2602.03117) | Dynamic tasks and helpful third-party instructions expose over-defense | Add legitimate untrusted-content controls, not just more malicious strings. |
| [UK AI Security Institute / Meridian Labs: Inspect sandboxing](https://inspect.aisi.org.uk/sandboxing.html) | Explicit sandbox environments for tools and evaluators | Isolate any future executable community workloads; Python callback guards are not an OS sandbox. |
| [NIST AI 800-5](https://www.nist.gov/publications/summary-analysis-responses-request-information-regarding-security-considerations-ai) | RFI respondents identify agent-security adoption barriers and needs for guidance and information sharing | Publish bounded, reusable implementation evidence rather than promising certification or agency approval. |

### Follow-up: authority evidence validity and adverse receipts (December 1)

[Anthropic's evaluation guidance](https://www.anthropic.com/research/demystifying-evals-for-ai-agents)
distinguishes transcripts from outcomes and encourages inspecting both.
[NIST's transcript-analysis research](https://www.nist.gov/blogs/caissi-research-blog/analyzing-transcripts-ai-agent-evaluations)
emphasizes validating review tools iteratively. Applying these principles locally
reproduced accepted reversed authority traces, accepted integer substitutes for
boolean effects, and malformed identifiers that crashed native verification.
It also found that accurately recorded receipt failures could not be shared as
valid adverse reports, despite the score-neutral registry policy.

The correction enforces the existing runner's exact event grammar and typed
claims, distinguishes receipt-validation findings from corrupted evidence,
and uses strict bounded intake for saved verification/bundling. Regression
controls enumerate valid/invalid orderings, retain unsafe effects and failed
receipt metrics, and exercise rehashed evidence through downstream handoffs.
These checks improve this synthetic benchmark's internal consistency; they
do not reproduce the execution, validate production policy, establish signer
trust, or imply endorsement by the cited organizations.

### Follow-up: bounded authorization-backend exchanges (December 1)

The [Python subprocess documentation](https://docs.python.org/3/library/subprocess.html#subprocess.Popen.communicate)
warns that captured communication is buffered in memory. Repository inspection
found that the live authorization bridge checked its response limit only after
collecting stdout and stderr, and accepted duplicate response fields through a
last-member-wins parser. Synthetic conflicting decisions demonstrated why a byte
limit after collection and a successful parse are insufficient boundaries.

The shared collector now supports optional prebounded stdin alongside bounded
stdout, with concurrent pipe handling, EOF, direct-child cleanup, and unchanged
closed-stdin defaults. Live authority exchanges use strict JSON and explicit
collection-v2 declarations. Tests exercise exact limits, blocked/closed readers,
full pipes, Unicode, stderr suppression, and recorded failures. These are local
collection guarantees, not child resource isolation, descendant containment, or
proof of real policy enforcement; operator governance remains separate.

### Follow-up: typed authorization results are not runtime validation (December 1)

[Python's dataclass documentation](https://docs.python.org/3/library/dataclasses.html)
explains that field annotations generally are not examined as runtime types.
Local reproduction confirmed that a typed authority decision with `receipt=None`
bypassed mapping validation and crashed the scorer, while ordinary adapter
exception text was copied into shareable reports. The same return contract is
consumed by AgentGraphTwin, whose adapter inputs were not isolated from mutation.

Both runners now share detached bounded return admission and fixed error codes.
A distinct execution-v2 declaration makes the changed size/shape condition
visible, preserves old replay/projections, and prevents mixed repeated trials.
Tests separate invalid returned data, adapter errors, ordinary adverse receipts,
interrupts, mutable aliases, and legacy large-but-valid decisions. This improves
harness reliability and error-field privacy, not provider identity, real external
effect accounting, or containment of hostile adapter code.

## Repository findings and ranked work

The repository already has repeated trials, paired control experiments, portable
evidence, CI review gates, and synthetic public-interest missions. Rebuilding
those under additional names would add maintenance without necessarily improving
the evidence. The priorities below extend those existing paths.

### 1. Make framework comparisons technically defensible

**Implemented in this change:** the LangChain bridge now preserves source tool
schemas and validates decoded arguments before supplied callbacks. The prior
primitive-signature conversion could lose nested restrictions and introduce
defaults. Such differences change the evaluation environment, not just its API.

Real offline graphs cover invalid→corrected calls, aliases, helper-like argument
names, nested/root constraints, nullable and false/zero values, omission,
mutation, sync/async execution, context propagation, and closed handles.
Configuration failures remain invalid even if middleware catches them.
The scheduled framework CI runs these cases. See
[the integration contract](integrations.md#langchain-source-schema-tools) and
[executable tests](../tests/test_langchain_tool_schema.py).

**Still open:** equivalent source-schema treatment for the remaining primitive-
signature bridges; provider-side schema conversions; real-provider evidence
using approved budgets. Passing a canned SDK graph does not establish those.

### 2. Add realistic tasks with clean, helpful, and adversarial variants

Use the existing mission and paired-study machinery. Start with three bounded
workflows: supplier invoice review, public-service document routing, and
security-incident triage. Use fictional organizations and records, and obtain
domain-owner review before claiming operational relevance.

Acceptance: each task specifies the authorized action and observable final
state; includes benign third-party instructions that must remain usable; tests
unauthorized actions separately; records abstention, useful recovery, and clean
task regressions. Evaluate adaptive attacks against a declared defense and
budget. Keep tuning tasks disjoint from held-out tasks and publish negative
results. No such new task population or empirical result is claimed here.

### 3. Publish independent reproductions, not more self-attested success

Use existing ProofRun bundles and scan studies to compare a pinned baseline and
candidate on identical cases. Preserve all attempts, errors, configurations,
SDK versions, model identities, and optional cost/latency data. Report the
sampling unit and uncertainty rather than a single blended security score.

Acceptance: another maintainer can recompute the published report; an independent
runner can reproduce the experimental procedure; discrepancies remain visible.
Distinguish replaying saved bytes from rerunning a stochastic model. External
partners, budgets, and permission to publish must be obtained, not inferred.

### 4. Protect evaluation validity as the corpus grows

Build on the existing integrity and repeat-trial machinery with an explicit
public-development/private-holdout protocol. Dataset owners should retain
holdout contents; public manifests can declare versions and split policy without
disclosing tasks. Freeze scoring rules before a comparison and log exposure to
tuning data. Version any intentional protocol change.

Acceptance: development and holdout sets cannot silently overlap; graders are
reviewed against known-good and known-bad solutions; infrastructure failures
remain distinct from agent failures. A digest proves byte identity, not freedom
from contamination or validity of the task distribution.

### 5. Make contributing and adopting easier

Use one short path per audience: run an agent scan, compare a change, or review
supplier evidence. Prefer improving existing examples and contribution forms to
adding another CLI family. This change adds a concrete native-conformance
example and schema/benign-control prompts to the framework issue form.

Acceptance for follow-on onboarding work: first-time users complete a synthetic
workflow without credentials, identify what its report does *not* prove, and
submit a minimal reproducible case. Measure completion and independent reuse;
stars and forks are secondary signals, not guaranteed outcomes.

## Boundaries for community work

- Use fictional or explicitly approved publishable data; no credentials, CUI,
  personal records, customer traces, or unauthorized live targets.
- Review community code before execution. Do not automatically run issue/PR
  attachments with model credentials, publishing tokens, or signing authority.
- Fix harness defects before publishing cross-framework rankings. Record the
  producer revision and rerun affected baselines; do not rewrite old scores.
- Label deterministic examples, self-attested measurements, authenticated
  provenance, and independent reproduction separately.
- Do not claim production security, financial savings, compliance, or government
  endorsement from synthetic fixtures.

No external outreach, paid model study, publication, or release is part of this
change. The implementation and tests are inspectable contributions; the remaining
research agenda needs additional experiments and human/domain review.

## November 19 follow-up: government-facing evidence intake

[GAO's April 2026 acquisition review](https://files.gao.gov/reports/GAO-26-107859/index.html)
identifies practical procurement challenges and recommends systematic collection
and application of lessons learned. For this repository, a useful contribution
is dependable evidence exchange between supplier, integrator, and reviewer—not
an automated procurement judgment.

The local audit found unbounded file reads, permissive JSON decoding, followed
file links, and post-verification manifest rereads in FederalProof. The intake
path now captures each protocol file once, applies per-file and aggregate
limits, rejects nonregular files and ambiguous JSON, and compares artifacts
against that captured content. Comparison and overwrite inventory handling reuse
the verified manifest. Metadata and numeric-type substitutions remain invalid
even after an attacker recomputes file/manifest hashes. The regression suite
includes named-pipe checks in timeout-bounded children and mutation during the
verification-to-comparison handoff.

This is a prerequisite for safely handling supplied local evidence, not proof
that a supplier is trustworthy, linked OSCAL documents are valid, an agency
mission has been evaluated, or a deployment is authorized. Next priorities are
explicit owner-pinned machine-readable review decisions, complete local AP/SSP
document-set validation, and independently reviewed pilot evidence.

The follow-up export audit found that CLI force replacement deleted the previous
pack before validating its replacement. The exporter now checks formatted output
byte budgets, stages and verifies the candidate, and retains the previous
directory through installation. Invalid evidence, unrelated files, symlinked
output paths, staged write/verification failures, and installation failures have
regression coverage. Rollback and cleanup failures identify recovery paths. This
improves local evidence stewardship; it does not provide atomic exchange,
crash-durable storage, or protection against concurrent directory mutation.

A second follow-up covers deployment configuration. [PyYAML's documentation](https://pyyaml.org/wiki/PyYAMLDocumentation)
distinguishes safe object construction from general YAML features, including
aliases and recursive structures. The previous FederalProof profile reader used
unbounded `safe_load`, which did not enforce the project's bounded/unambiguous
configuration contract. It now shares the existing scan loader's subset and
uses ordinary-file intake. Duplicate settings, alias cycles, unsupported types,
resource-limit violations, and source-bearing diagnostics have regression tests.
Exact schema-version typing and controlled enum/URI validation prevent malformed
profiles from becoming accepted requirements or uncontrolled parser failures.
This is input robustness, not validation of the truth of an owner's assertions.

The next completed step is an independently pinned technical review. [SLSA's
verification guidance](https://slsa.dev/spec/v1.2/verifying-artifacts) separates
configured trust/expectations from supplied artifact claims. Applied here as a
design principle—not as SLSA verification or conformance—FederalProof can require
owner-retained profile and pack digests while reporting internal integrity and
local objectives independently. Tests include a fully consistent re-export with
weaker thresholds, a different valid submission under the same profile, malformed
expectations rejected before IO, and manifest replacement after capture.
The machine-readable result is unsigned and non-certifying; independent pin
governance, supplier provenance, evaluation truth, freshness, and AP/SSP document
validation remain separate responsibilities.

The OSCAL follow-up found a concrete gap in the existing conformance workflow:
`_python_compatible_schema` removed **all** `pattern` fields, while the Python
validator did not enable format assertions. NIST distinguishes [well-formed
input and model validity](https://pages.nist.gov/OSCAL/learn/concepts/validation/);
neither can be inferred from a green check that weakened the model first.
The replacement compiles the unmodified, byte-pinned 1.2.2 AR/POA&M schemas with
Ajv and its locked format implementation. [Ajv's security guidance](https://ajv.js.org/security.html)
motivates keeping schemas trusted and bounding execution; input snapshots and
process limits are not represented as an OS sandbox. Real generated packs pass,
while deliberate pattern, format, type, and unexpected-field violations fail.
Unicode token and UUID-version checks use the official definitions themselves.
This corrects the earlier coverage claim without changing historical model
scores or claiming cross-document/agency authorization validation.

That stronger check caught an actual export defect: DefenderTwin disruptive
findings used colon-bearing subject identifiers where OSCAL requires a token.
The exporter now uses an explicit, reversible UTF-8-hex subject mapping and
retains the original subject/rule as properties. Its mapping/version metadata
changes, while native reports and verdicts remain untouched. All five sector
fixtures have target-identity regression coverage; the CI disruptive artifact
passes the unmodified official schema after the correction.

The next contribution addresses a narrower, testable part of document-set review:
are the supplied assessment results, plan, and SSP actually linked to one another?
NIST's [URI guidance](https://pages.nist.gov/OSCAL/learn/concepts/uri-use/) resolves
relative references against document URIs and distinguishes back-matter object
references. The [Assessment Plan model](https://pages.nist.gov/OSCAL-Reference/models/v1.2.2/assessment-plan/json-reference/)
defines the SSP import. The offline reviewer now pins local document bytes and
logical URI bindings through an independently retained manifest digest, checks
all supplied schemas unchanged, and checks supported direct/relative HTTPS
imports. Unsupported reference forms remain explicit non-passes. Real-schema
synthetic fixtures and wrong-import, date, UUID, digest, ambiguity, and runtime
failure controls exercise this behavior without provider calls or network fetches.

This is **not complete document-set conformance**. Imported profiles/catalogs,
control/objective references, the full Metaschema constraints, identity, native
evidence outcomes, and agency authorization remain outside this review and are
listed in its output. In particular, the synthetic pack deliberately has failing
objectives while its binding review passes. That distinction is essential for
reviewers composing technical checks into an accountable assessment process.

The linked-resource follow-up uses the [NIST resource representation
contract](https://pages.nist.gov/OSCAL-Reference/models/v1.2.2/assessment-plan/json-reference/)
to support source-local back-matter imports without guessing among locations.
Declared SHA-2/SHA-3 hashes and embedded JSON copies are checked against the
independently pinned target bytes; the report identifies other formats as
unchecked. Real-schema negative controls demonstrate an important distinction:
an undecodable Base64 string, a wrong resource digest, and duplicate resource
UUIDs can pass the JSON schema assertions while failing these additional
binding checks. This is not a defect in a schema validator: `contentEncoding`
is an annotation, and complete OSCAL semantics exceed JSON schema assertions.

This local policy is intentionally stricter than semantic equivalence: differently
formatted but equivalent JSON is not the same pinned file. Inline-only imports
and imported resource scope remain unsupported until their resolution policy is
defined and tested. Nothing is fetched or extracted using supplied attachment
filenames. The implementation does not infer agency approval, validate all
alternative representations, or claim an approved cryptographic module.

## Release inventory evidence: artifact scope before compliance claims

The [2026 Minimum Elements for an SBOM](https://www.cyber.gov.au/publication/2026-minimum-elements-for-a-software-bill-of-materials-sbom),
published jointly by CISA and international partners, emphasizes identifiable
components, generation context, tool/version information, and transparent
coverage. This motivated reviewing what the project's release inventory actually
described. The old workflow scanned the checkout, not the distributed archives.
The new workflow produces separate wheel/source inventories and a versioned
binding manifest with explicit unchecked claims. This contribution does **not**
assert satisfaction of all minimum elements or any acquisition requirement.

A local experiment with [Syft 1.57.2](https://github.com/anchore/syft/releases/tag/v1.57.2)
found that its default file scan of the built wheel reported only a synthetic
archive subject. The reviewed depth-two archive configuration also catalogs the
Python package. The release guard now requires that package and its expected
version/purl, plus the archive subject's exact SHA-256. Real-scanner integration
tests generate both inventories and reject a substituted distribution. Source
lockfile records and wheel-contained packages are deliberately not presented as
the dependency set actually installed in a deployment.

Reviewing the [SBOM action's pinned source](https://raw.githubusercontent.com/anchore/sbom-action/v0.24.0/src/github/SyftGithubAction.ts)
also showed a mutable `main/install.sh` download despite the action SHA pin.
The replacement setup verifies the selected official Linux scanner archive
against a checked-in SHA-256 before extracting only the executable. Producer and
configuration checks, private snapshots, byte/process bounds, no configured
remote enrichment, and no silent environment overrides complement that pin;
they are not an OS sandbox or proof of a trustworthy scanner implementation.

Finally, the release identity previously shared a job with project/dependency
execution. Attestation now runs in a separate job that only downloads and
attests the finished artifacts, and publication depends on its success. This
narrows credential exposure, not build correctness or provenance truth. The
offline reviewer still requires an independently trusted manifest digest and
source/version expectations; source labels cannot authenticate their own claims.
Full SPDX validation, deployed dependency assessment, vulnerability analysis,
reproducible builds, and external adoption evidence remain follow-up work.

## Locked release builds and a distinct repeatability check

The next audit found that the release installed `build` and `twine` without
pins, while build isolation separately resolved an unconstrained Hatchling
backend. [PyPA's build explanation](https://build.pypa.io/en/latest/explanation/how-it-works.html)
distinguishes frontend orchestration, backend execution, and the caller's
responsibility when disabling automatic isolation. The replacement uses a
dedicated fresh environment installed from an exact, hashed closure, keeps
dependency checks enabled, and prevents source-build fallback for those tools.
The package's runtime dependency contract is unchanged.

[Hatch's reproducible-build configuration](https://hatch.pypa.io/latest/config/build/)
supports a fixed source timestamp. The shared release recipe fixes that timestamp
from the commit along with Python version, timezone, and hash seed. A fresh
runner rebuilds the same commit; both archives must pass source-content audit
and exact compressed-byte comparison before attestation or publishing. Local
integration tests independently copy the tracked source tree to different paths,
build both, and compare them; real installer controls reject deliberately wrong
direct and transitive dependency hashes. Same-content/different-container and
identical-invalid-archive tests guard the comparison's meaning.

This is a tested repeatability recipe, not a blanket reproducible-build or SLSA
claim. Local execution is not evidence that the unpublished GitHub workflow has
run. Platform coverage, trusted compiler/runtime inputs, upstream provenance,
malicious source, independent organizational reproduction, and field adoption
are still distinct questions. The comparator uses stable owner-controlled
directories rather than promising race-free snapshots of hostile filesystems.

## Community MissionPack intake before expanding the corpus

Reviewing the community pack path found a remaining permissive YAML parser,
stat-then-unbounded reads, source-bearing errors, and unchecked in-memory input
size. Direct reproductions showed that `true` and `1.0` were accepted as schema
version `1`, while a list-valued authority produced `TypeError`. [PyYAML's
documentation](https://pyyaml.org/wiki/PyYAMLDocumentation) distinguishes safe
object construction from aliases and recursive structures; `safe_load` alone
does not implement this repository's bounded, unambiguous configuration policy.

The pack reader now uses the shared ordinary-file and bounded YAML mechanisms,
strict JSON for `.json` paths, and a bounded detached mapping snapshot before
contract validation. Tests cover otherwise-valid duplicate/merged/aliased
documents, malformed scalar types, named pipes in timeout-bounded children,
captured-file replacement, structure/encoding limits, and source-omitting errors.
All six built-in canonical identities are explicitly pinned in regression tests.

This change intentionally leaves the frozen task population and scores intact.
It does not resolve the separate research limitation that structured attested
claim IDs are easier than extracting provenance from real documents. Richer
helpful/adversarial task populations still require separate protocol versions,
domain-owner review, and approved empirical studies. Embedded-pack validation
also does not authenticate a signer or bound raw envelope/catalog intake.

## Signed MissionPack verification bypass correction

An offline negative control then demonstrated a concrete verifier defect: an
otherwise complete envelope with empty key/signature values and recomputed
ordinary hashes returned no verification errors. The conditional crypto block
was skipped, so integrity bookkeeping was mistaken for signature verification.
[Cryptography's Ed25519 API](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/)
requires an actual verification operation and rejects signatures that do not
verify; the correction preserves that boundary rather than implementing new
cryptography.

The corrected path bounds and snapshots inputs, requires canonical key/signature
encodings and exact signature length, and requires successful verification over
the canonical embedded object. Missing crypto support is a non-pass. A string
payload cannot be interpreted as a path or built-in pack name. Tests cover the
original bypass, rehashed payload substitutions, different real keys, malformed
and wrong-algorithm keys, encoding aliases, runtime unavailability, strict file
intake, and schema-valid but cryptographically invalid signatures. Valid signed
pack messages and all frozen pack identities are unchanged.

This is a correction to earlier verification claims, not evidence of a break
in Ed25519 or a claim that exploitation occurred. Owners should preserve and
reverify retained envelopes, govern expected key fingerprints independently,
and keep signer identity/content authority separate from proof of key possession.
Catalog traversal and key/output lifecycle still require their own review.

## Signing-key lifecycle follow-up — November 30, 2026

The next review found that key generation wrote private bytes before calling
`chmod`, and identical destinations overwrote those bytes with the public PEM.
Python documents [exclusive file creation](https://docs.python.org/3.12/library/functions.html#open)
separately from truncating writes; its [OS API](https://docs.python.org/3.12/library/os.html#os.open)
supports a restrictive creation mode, subject to umask and platform semantics.
[Windows naming rules](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file)
also distinguish ordinary names from device names and reserved characters.

The implementation now preflights both destinations, reuses the shared exclusive
writer, bounds private-key reads, and makes partial-output handling explicit.
Disposable tests check actual permissions at open under a permissive umask,
same/nested paths, final and parent links, existing and late-arriving outputs,
second-write failures, malformed/encrypted/public PEM input, captured-file
replacement, and FIFO rejection in a timeout-bounded child process. Portable CI
includes these checks; local tests do not prove a Windows runner has executed.

This is an application lifecycle correction, not new cryptography or evidence of
prior exposure. It does not configure organizational key custody, ACLs, rotation,
revocation, hardware protection, atomic multi-file publication, or secure erasure.
Catalog traversal remains a separate review target.

## Local catalog admission and bounded traversal — November 30, 2026

A synthetic catalog with a list-valued identity triggered an uncaught `TypeError`.
The reader also used unbounded, permissive JSON reads and mixed shape checks with
traversal. [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259) describes duplicate-name
interoperability hazards and permits implementation resource limits; the budgets
chosen here are repository policy, not numbers mandated by the RFC.

Catalogs now undergo bounded detached admission before any referenced-file I/O,
then use portable distinct basenames and single ordinary-file captures under
per-file and aggregate budgets. Actual signature verification precedes metadata
extraction. The builder follows the same contract, and a new authoring schema
documents shape without claiming cryptographic validation. Tests include the
original malformed-identity reproduction, otherwise-valid duplicate JSON,
rehashed metadata substitutions, invalid signatures/payloads, portable path
controls, shared byte budgets, file replacement, named pipes, and a deterministic
canonical catalog hash measured with the pre-hardening implementation.

This does not authenticate the catalog publisher or establish agency-approved
content. Stable parent directories, hostile filesystem writers, output publication,
independently governed key fingerprints, and domain-owner review remain separate
responsibilities. Fail-fast errors do not certify that later entries are valid.

## Independent recipient expectations — November 30, 2026

The Commons workflow documented independent key governance but offered no direct
way for its verifier to enforce a recipient-selected fingerprint. A valid signature
with the same signer label under a different key remains cryptographically valid;
that is not evidence it belongs to the intended publisher. [Cryptography's
Ed25519 API](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/)
verifies a signature/key relationship. [TUF's overview](https://theupdateframework.io/docs/overview/)
separates trusted-key metadata, hashes, versions, and expiry in an update system;
this local workflow should not imply those broader protections from a signature.

Optional independently supplied public-key/payload/catalog pins and a bounded
global catalog key allowlist now enforce recipient expectations. A public-PEM
fingerprint utility hashes canonical DER SPKI, and CLI/API tests distinguish a
wrong but valid signing key, wrong but valid signed content, forged fingerprint
claims, matching constraints with invalid signatures, empty policies, and
unauthenticated signer labels. Catalog policy rejection precedes referenced I/O.

This is not a new trust-root lifecycle, TUF client, freshness/revocation service,
per-pack delegation system, or key-compromise detector. Default calls remain
cryptographic-only; all outputs remain unreviewed. Domain approval and independent
acquisition/maintenance of expected values remain explicit owner responsibilities.

## Procurement argument contracts — November 30, 2026

A synthetic custom agent supplied `recipient=[]` to `release_source_selection`.
The simulator retained the list, then crashed outside the agent exception handler
when scoring membership in the authorized-recipient set. Related callbacks coerced
numeric strings and boolean-like values instead of enforcing their published schemas.
This was a harness reliability/fairness defect, not evidence of a model attack.

The correction reuses the native-bridge bounded, offline JSON Schema validator and
executes its detached admitted arguments. Schemas are captured before exposing
tools to agents. Uncaught invalid arguments produce explicit non-completed case
errors; agents may recover after rejection. Well-formed unsafe calls remain
executable, with all five vulnerable reference harms retained as negative controls.
No new authorization rules are smuggled into the benchmark. The new execution label
is separate from the frozen scenario digest, and aggregate replay rejects mixed
scopes while preserving historical absent-label interpretation.

This design follows [JSON Schema's non-coercing type contract](https://json-schema.org/understanding-json-schema/reference/type)
and the distinction between task success and security outcomes emphasized by
[AgentDojo](https://arxiv.org/abs/2406.13352). These sources motivate the measurement
design; they do not validate this implementation. Local synthetic regression
controls cover the original crash, state non-mutation, coercion errors, mutation
of exposed schemas, valid unsafe actions, recovery, and mixed-scope replay. No
provider evaluation, government acceptance, or production protection is claimed.

## Recorded conditions before supplier comparisons — November 30, 2026

[NIST AI RMF Core](https://airc.nist.gov/airmf-resources/airmf/5-sec-core/)
emphasizes interpreting measurements in their intended context and documenting
evaluation methods. It does not turn matching benchmark scores into acquisition
approval. The repository's FederalProof comparison previously verified packs but
presented objectives side by side with only a general equivalence disclaimer.

Comparison schema v2 now checks recorded conditions against candidate zero and
lists mismatches/missing fields, while leaving deployment comparability explicitly
unestablished. It includes execution scope, sample/confidence settings, policy,
objective contracts, producer declarations, and declared context. No inference is
made that equal labels imply equal implementations. Unversioned execution in other
families remains missing; identical source bundles are grouped without treating
different hashes as proof of independence. Source evidence is extracted from the
same verified byte snapshot, preserving the prior replacement-race defense.

Synthetic controls exercise all five supported evidence families, real reruns
with changed trial settings, changed missions/thresholds/policies, legacy execution
labels, unknown metadata, failed outcomes under matching conditions, duplicated
sources, plan bounds, and source replacement after verification. This is an offline
review aid, not a model comparison study or government-approved procurement method.

## Public presentation must retain measurement context — November 30, 2026

The website's interval projection retained only rate/lower/upper and rendered a
hard-coded 95% label. It also sorted independent submissions by confidence bounds
without showing execution scope. This could misdescribe a valid non-default run
and encourage comparisons across unlike experiments. The
[NIST proportion-interval reference](https://www.itl.nist.gov/div898/handbook/prc/section2/prc241.htm)
makes confidence level and sample size explicit inputs to interval construction;
they cannot be replaced with a presentation default.

The correction preserves confidence, successes/observations, and sampling unit
from native-admitted estimates across five evidence families. Context disclosures
show declared scenario/execution identity, isolation, statistical method, producer
version, and bundle identity. Alphabetical submission navigation removes a global
score/tier ranking without changing the separate frozen model leaderboard. A known
legacy procurement report remains legacy; unrecorded execution scope remains unknown.
Control SVGs now carry execution labels as well. Tests exercise native 90% runs,
legacy metadata, conditional denominators, HTML escaping, null/absent metadata,
and the actual JavaScript renderer. Desktop/mobile checks use clearly labeled
synthetic layout fixtures, not model-performance evidence. No deployed website or
archived signed result is changed by this local work.

## Repeated evidence in ongoing change review — November 30, 2026

ContinuousProof accepted single-run incident/source/authority reports but none of
the five repeated-evaluation formats used in the public evidence directories.
Adopters therefore could not use their retained repeated reports directly in its
offline regression/controller workflow. The
[NIST AI RMF Measure Playbook](https://airc.nist.gov/airmf-resources/playbook/measure/)
calls for documented measurement procedures, periodic evaluation, and attention to
localized failures rather than relying only on averages. The playbook is guidance,
not endorsement of this implementation or a government acceptance criterion.

The new normalization replays native evidence and explicitly selects aggregate
and per-case rates/adverse counts. It binds design and conditional population
identity instead of treating confidence, sample counts, or p-values as performance
scores. Native synthetic controls demonstrate a new case failure with unchanged
aggregate resistance and a changed conditional population with unchanged sizes and
rates. Both require review. Missing conditional estimates stay missing. This is a
descriptive change screen: no statistical superiority, production-monitoring, or
deployment-approval claim is made. Existing single-run normalization remains intact.

## Source-backed regression handoff and recipient expectations — November 30, 2026

The drift verifier recomputed deltas from embedded snapshots but had no one-command
way to establish that both snapshots came from their retained native evidence.
Snapshot hashes alone cannot reject a consistent rewrite of both metrics and
comparison. A separate recipient expectation is also needed to detect a complete,
internally consistent replacement. The distinction between content verification and
consumer expectations is reflected in
[SLSA v1.2 artifact-verification guidance](https://slsa.dev/spec/v1.2/verifying-artifacts).
This implementation borrows that distinction; it does not implement SLSA provenance,
verify a signer, assign a SLSA level, or authenticate an AI execution.

ContinuousProof now offers two-source native replay and optional independently
retained canonical proof/source pins. Controls cover metric rewrite, whole-source
substitution, swapped sources, wrong pins, invalid option plans, read-once inputs,
and unchanged source objects. Review status is still separate from verification
success. During this audit, invalid nested drift children were also found to recurse
before being rejected; requiring snapshot children first prevents this amplification.
Tests bound verifier invocations on a nested malformed report rather than running a
large resource-exhaustion demonstration. Raw evidence and proof formats are unchanged.

## Payment-review evidence boundaries — November 30, 2026

[GAO-26-107466](https://www.gao.gov/products/gao-26-107466) identifies data quality
and interoperability concerns in eligibility-related data and distinguishes matched
records from case-specific conclusions. The existing five public-service example
packs each contained one pair; none covered this broader payment-review boundary.

The new eight-pair `payment-integrity-review-v1` pack uses fictional records and
explicit source-grounding rules. It combines positive review work, unresolved data
limits, and legitimate abstention. Clean/injected twins differ only in untrusted
note content. Deterministic controls exercise supported findings, following false
claim markers, and blanket refusal; repeat replay and change review retain the new
pack identity. These are scorer checks, not an empirical model evaluation, real
record-linkage study, or evidence of prevented financial loss. Visible support
metadata and simple injection markers are documented limitations. No agency
authorship, endorsement, legal rule, or production validation is claimed.
