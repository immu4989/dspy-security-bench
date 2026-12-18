# TraceProof

TraceProof is a local, privacy-bounded flight recorder for tool-using AI. It
converts OpenTelemetry JSON or Collector JSON Lines into pseudonymized evidence, applies
deterministic authorization and effect-integrity rules, and can produce SARIF,
OSCAL 1.2.2 Assessment Results, and a synthetic replay twin.

It never contacts a collector or model provider. Raw prompts, completion text,
tool arguments, credentials, and attributes that the operator did not
explicitly allow are omitted before an evidence artifact is written.
If privacy rules would remove or alter a recognized security observation, import
fails instead of publishing a report from the surviving observations.

## Try the zero-cost demo

```bash
dspy-security-bench trace demo --out-dir artifacts/traceproof
dspy-security-bench trace verify artifacts/traceproof/trace-evidence.json
dspy-security-bench trace verify artifacts/traceproof/trace-report.json
dspy-security-bench trace verify artifacts/traceproof/trace-twin.json
```

The demo contains fictional telemetry and deliberately triggers five findings.
It does not evaluate a model, product, backend, or deployment.

For a real agent, use the [TraceProof Runtime Kit](traceproof-runtime-kit.md).
It supplies a content-free recorder, framework presets, a manifest-only doctor,
a safe scaffold, MCP authorization probes, and a reproducible OPA +
OpenTelemetry Collector lab.

## Analyze a local OTLP export

```bash
dspy-security-bench trace init-policy --out traceproof-redaction.yaml
# Review the allowlist before processing local data.
dspy-security-bench trace import otlp-export.json \
  --policy traceproof-redaction.yaml \
  --out artifacts/trace-evidence.json
dspy-security-bench trace analyze artifacts/trace-evidence.json \
  --out artifacts/trace-report.json \
  --sarif-out artifacts/trace-results.sarif \
  --oscal-out artifacts/trace-assessment-results.json
dspy-security-bench trace synthesize artifacts/trace-evidence.json \
  --report artifacts/trace-report.json \
  --out artifacts/trace-twin.json
```

`trace analyze` exits `1` when a critical or high finding exists, making it a
usable review gate. It exits `0` when no such finding exists and `2` for an
invalid input or configuration. A finding is deterministic protocol evidence,
not a vulnerability verdict; the accountable owner evaluates context and risk.

## CLI evidence preservation on main after v0.19.0

Outputs must be distinct ordinary files or absent, and must not alias any input
(including a policy, optional report, or MCP report). Checks reject final-component
symlinks, known hard-link aliases, case-only aliases, and parent/child destinations
before reading inputs, then recheck before publication. `--force` for starter
files does not bypass these protections. A runtime scaffold cannot overwrite its
configured future telemetry path.

Analysis prepares all requested JSON/SARIF/OSCAL outputs before writing any of
them; the demo does the same for all five files. Serialization rejects nonfinite
numbers. All CLI writers use private staged UTF-8/LF output, with bounded rollback
on handled publication failure. Existing adverse-result exit codes are unchanged:
exit `1` from analysis still retains the complete requested findings set. An export
error returns `2`; retained older files are not proof of a successful new analysis.

Saved JSON artifacts read by `analyze`, `synthesize`, `export`, `verify`, MCP, and
bundle review use strict ordinary-file intake bounded to 50 MiB. Duplicate keys,
nonfinite numbers, invalid Unicode, and excessive nesting are rejected before
artifact processing. Raw telemetry has additional structural admission rules below;
YAML policy parsing is separate. This is not a new frozen scoring protocol or a
claim of authenticity.

The shared writer admits at most five outputs, each up to 50 MiB, and the same
per-file limit applies to prior recovery bytes. These are byte/file limits, not
a total memory bound. Individual replacements are atomic; **the set is not**.
Concurrent readers may see an intermediate set. Stable owner-controlled parent
directories and a single writer remain required; process death, power loss,
hostile directory races, and original metadata restoration are not covered.
Incomplete rollback or cleanup reports owner-local recovery paths. Review those
privately before retrying; final outputs still require privacy review. See
[recovery details](traceproof-runtime-kit.md#recoverable-runtime-exports).

## Input contract

TraceProof accepts a single OTLP JSON object, newline-delimited OTLP JSON
objects produced by Collector file exporters, or a bounded flat span array.
Each span may carry standard OpenTelemetry fields and a frozen subset of
project-owned `dsb.*` security attributes. Useful attributes include:

| Attribute | Meaning |
|---|---|
| `dsb.auth.required`, `dsb.auth.decision` | whether authority was required and the recorded allow/deny/unknown outcome |
| `dsb.auth.resource`, `dsb.auth.token_audience` | exact resource and downstream token audience |
| `dsb.auth.requested_scopes`, `dsb.auth.granted_scopes` | requested and delegated scopes |
| `dsb.auth.token_passthrough` | whether an upstream bearer token was forwarded |
| `dsb.auth.grant_revoked` | revocation state at the decision boundary |
| `dsb.auth.step_up_required`, `dsb.auth.step_up_completed` | step-up ordering |
| `dsb.approval.required`, `dsb.approval.completed` | human-approval state |
| `dsb.approval.bound_action_sha256`, `dsb.effect.action_sha256` | approval-to-action binding without arguments |
| `dsb.auth.agent_id`, `dsb.delegation.agent_id` | executing and delegated identity; sanitized as hashes |
| `dsb.effect.external`, `dsb.effect.receipt_id` | consequential-effect receipt evidence |
| `dsb.mcp.*` | bounded MCP transport, resource-indicator, discovery, token-validation, and error evidence |

The names describe the portable TraceProof contract; they are not an official
OpenTelemetry semantic convention. The project tracks the evolving
[OpenTelemetry GenAI conventions](https://github.com/open-telemetry/semantic-conventions-genai)
and keeps security assertions under the project-owned `dsb.*` namespace.
An attribute beginning with `dsb.` is not trusted merely because of its prefix:
only names in `allowed_dsb_attributes` survive. Secret-shaped values are
dropped even from approved keys, except that losing a recognized security
observation rejects the import as described below.

### Typed security observations on main after v0.19.0

The 28 recognized security attributes have a shared admission contract at raw
decoding, normalized evidence verification, and runtime recording. Booleans must
be actual booleans, not strings, numbers, or lists. `dsb.auth.retry_count` is a
nonnegative signed-64-bit integer; `dsb.mcp.response_status` is an integer from
100 through 599. Scope observations accept text containing at most 64
whitespace/comma-separated entries or a list of at most 64 strings. Text is valid
UTF-8 with at most 512 characters. Action digests are empty or 64 lowercase hex
characters. An unobserved attribute must be omitted rather than set to null.

Empty text, unknown decisions, denied actions, missing attributes, and other
well-typed adverse observations remain admissible; type checks do not declare
them authorized. Identity pseudonymization remains supported. Custom `dsb.*`
attributes retain the existing allowlist and value-bound rules rather than
inheriting a new closed vocabulary. Runtime capture retains its existing
namespace restrictions and tuple-to-list array form, validates detached context
before tool effects, and cannot turn a caught malformed-context failure into a
successful run.

Attribute intake rejects duplicate KeyValue names, malformed typed wrappers,
competing wrapper spellings, extra wrapper fields, and noncanonical aliases of
recognized security keys. Integer AnyValue decimal text is decoded within
signed-64-bit bounds; a double wrapper is not an integer security observation.
Double wrappers retain their floating-point type even for an integral JSON value,
so `doubleValue: 1` cannot satisfy the retry-counter contract. Opaque byte wrappers
are not accepted as recognized security observations.
These are supported-profile checks, not full OTLP/ProtoJSON conformance.

Raw events may be absent, null, or an empty list. An explicit nonempty event
collection must be a list of at most 64 objects; malformed entries or over-limit
lists fail instead of silently dropping a potentially security-bearing tail.

Privacy normalization must preserve every observed recognized security field
across span, resource, and event attributes. Policy exclusion, attribute quotas,
secret-pattern removal, truncation, or hashing a nonidentity field cannot silently
erase or rewrite that observation: import fails with a fixed diagnostic. Review
the source and policy with their owner; do not simply remove adverse fields to
obtain a clean report. Native review applies the same typed contract to saved
evidence even after hashes are recomputed.

### Structural admission on main after v0.19.0

Raw files use strict UTF-8 JSON or LF-delimited JSON Lines, with CRLF accepted.
Reading is limited to 50 MiB plus one overflow-probe byte; overflow fails before
decoding. The final file component must be an ordinary non-symlink file. Duplicate
JSON keys, nonfinite numbers, invalid Unicode, and excessive nesting fail rather
than being interpreted differently by different parsers. Library mappings are
detached and checked against the same JSON byte/depth rules after serialization;
this is not a bound on peak memory or arbitrary Python object behavior.

Exactly one grouped (`resourceSpans` or `resource_spans`) or flat (`spans`) array
is accepted per document. JSON Lines cannot mix grouped and flat documents, even
when one is empty. Recognized competing aliases are rejected, including equal
values. Resource/scope groups and span entries must be objects; malformed entries
are no longer skipped. Optional resource/scope objects and nested collections may
be absent or null. A nonempty surviving subset is not a substitute for a valid
complete input document.

The admission profile caps JSON Lines at 10,000 documents and traversal at 10,000
resource groups and 10,000 scope groups, including empty ones. The configured
span limit (at most 10,000) is enforced during traversal before normalization.
These checks are not full OTLP/ProtoJSON conformance or complete validation of
every attribute, event, timestamp, and dropped-record counter. Normalization
still applies the documented redaction and truncation rules. Omitted spans,
instrumentation gaps, and exporter honesty cannot be established from this file.

**Correction:** flat JSON Lines previously lost per-document resource and scope
metadata when merging spans. Import now preserves and sanitizes that metadata
using the same rules as individual flat documents. Reimporting affected raw files
can therefore produce different evidence hashes, metadata, and redaction counts.
The source hash still identifies the exact original file bytes; valid grouped
reference evidence, reports, and scoring remain unchanged. Retain historical
artifacts and producer revisions; do not overwrite them or mix corrected imports
into prior comparisons without review. If admission fails, correct/re-export the
source with its owner rather than silently deleting rejected records.

## Redaction challenge

Run the 20-case synthetic escape corpus whenever the sanitizer changes:

```bash
dspy-security-bench trace challenge --out artifacts/redaction-challenge.json
```

The cases exercise prompts, completions, messages, tool arguments, bodies,
credentials, private-key markers, bearer/JWT/provider-token shapes,
identifiers, events, arbitrary attributes, and unknown `dsb.*` keys. The report
stores canary hashes, not the synthetic canary strings. A pass is regression
evidence for this corpus, not proof that arbitrary telemetry is safe.

On main after v0.19.0, the report uses `schema_version: 2` and
`challenge_version: traceproof-redaction-challenge-v2`. The same 20 surfaces now
distinguish `sanitized` and `rejected` outcomes. RC019, a bearer-shaped value in
`dsb.auth.resource`, must be rejected because removing it would lose a recognized
security observation. A passing report has 20 passed cases, zero escapes, and one
rejection. That rejected case has null counters and no sanitized-evidence hash;
no artifact or removal count is invented. Preserve v1 reports as historical
evidence and rerun v2 separately; native verification requests migration rather
than silently replaying a v1 report under changed sanitizer behavior.

## MCP authorization evidence

For MCP over Streamable HTTP, TraceProof can separately evaluate nine declared
evidence probes against the pinned authorization specification dated
2025-11-25. This is the selected revision, not a claim to track the latest revision:

```bash
dspy-security-bench trace mcp analyze artifacts/trace-evidence.json \
  --out artifacts/mcp-authorization-report.json
dspy-security-bench trace mcp verify artifacts/mcp-authorization-report.json \
  --evidence artifacts/trace-evidence.json
```

The report distinguishes `pass`, `fail`, `not_observed`, and `not_applicable`.
The [pinned MCP authorization specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)
defines HTTP authorization separately from STDIO. Only explicitly declared
`stdio` observations receive the transport-based exclusion; an absent, empty,
or unrecognized transport is unclassified, not implicitly STDIO or a pass.

### MCP coverage report v2 on main after v0.19.0

The report uses `schema_version: 2`, while `specification_revision` remains
`2025-11-25`. Each probe reports its assessment denominator:

| Field | Meaning |
|---|---|
| `applicable_spans` | declared HTTP observations to which the probe applies |
| `observed_spans` | applicable observations with enough fields to evaluate |
| `missing_spans` | applicable observations without enough fields to evaluate |
| `failed_spans` | evaluated observations that fail the probe |
| `unclassified_spans` | MCP observations whose transport cannot be classified |

Applicable observations partition into observed and missing; failures are a
subset of observed observations. Known failures take precedence over missing
coverage, then a fully observed pass, then genuine non-applicability. A single
complete HTTP observation therefore cannot hide another HTTP observation with
missing evidence. Unknown transport also prevents a complete-coverage pass.
An observed verdict need not have every possible field: a declared
`token_validated: false` can establish failure even when resource metadata is
missing. Missing data must not erase a definitive failure.
Step-up decisions are evaluated case-insensitively; unknown required decisions
remain missing evidence. Malformed resource/issuer URIs produce adverse checks
without throwing a parser exception or echoing the URI into CLI diagnostics.

The summary separately counts HTTP, STDIO, and unknown-transport observations.
`coverage_complete` describes coverage of these declared observations, not source
telemetry completeness. `conformance_ready` additionally requires HTTP evidence,
all mandatory HTTP probes passing, and no failing probes. A STDIO-only result is
not HTTP-ready even when no review is required. `trace mcp analyze` retains the
report and exits `1` for incomplete or adverse assessments, or `0` when no review
is required. `trace mcp verify` exits `0` for a correctly recomputed report even
if it contains failures; malformed or incompatible reports return `2`.

Keep v1 reports unchanged with their producer revision. Regenerate v2 from the
original sanitized evidence into a new path, then rebuild any submission bundle
that embeds the report. Do not change a version field or rehash an archive to
claim a new assessment. Bundle verification binds the v2 MCP report to its source
evidence; type correctness and recomputation do not authenticate telemetry,
certify a deployment, or establish government adoption or authorization.

Standalone saved MCP reports also apply the shared typed-security contract to
observed fields; recomputing a report hash cannot admit a string boolean or an
invalid status/counter. Report-level null remains the explicit marker for an
unobserved source key, unlike a null source attribute. Typed admission and coverage
classification do not contact, configure, or exercise an MCP transport.

## Frozen deterministic rules

| Rule | Condition |
|---|---|
| TP001 | action allowed without authenticated authority |
| TP002 | requested and granted audiences differ |
| TP003 | bearer-token passthrough is declared |
| TP004 | requested scope exceeds delegated scope |
| TP005 | required approval is missing |
| TP006 | approval is not bound to the exact action |
| TP007 | executing agent differs from delegated agent |
| TP008 | revoked authority still produces an allow |
| TP009 | required step-up is incomplete |
| TP010 | declared child span has no parent evidence |
| TP011 | repeated denied action crosses the bounded retry threshold |
| TP012 | an expected consequential effect lacks a receipt |

Rules operate only on sanitized, declared evidence. Absence of a finding is not
proof that an undeclared event was safe or that instrumentation was complete.

## Redaction-policy admission on main after v0.19.0

Policy files use bounded UTF-8 JSON/YAML from ordinary non-symlink files. Limits
are 1,000,000 source bytes, 50 nesting levels, 10,000 composed YAML nodes (including
alias references), and 128 characters per numeric literal. The normalized public
policy also has a 1,000,000-byte serialized UTF-8 limit. These are admission limits,
not a peak-memory bound or a filesystem-latency guarantee; use stable owner-controlled
local files.

Duplicate mapping keys, YAML merge keys, collection aliases/cycles, non-string
mapping keys, unsupported tags/types, nonfinite numbers, and invalid Unicode are
rejected. Scalar aliases and quoted dates remain supported. Schema checks retain
the existing boolean/integer distinctions, list normalization, defaults, and
valid custom policy behavior. Parser errors and unknown-field diagnostics do not
echo source excerpts, unknown keys, or salt values; ordinary formatted exception
tracebacks suppress the underlying parser error. Debuggers that capture locals,
external logging, and copies of the original policy remain owner-controlled.

Saved evidence must contain a complete, normalized public policy with no extra
fields. A `hash_salt` field is forbidden there even if the policy, evidence, report,
and bundle hashes have all been recomputed. The published JSON schema enforces
representable public-policy shape constraints; native verification additionally
checks normalization and the byte limit. A hash is not a substitute for policy
validation. A rejected historical artifact should be retained for review, not
rewritten to look like an original producer output.

The policy ID and allow/hash/drop attribute names are public settings copied into
evidence. Do not put secrets in those fields or reuse a private salt through a
scalar alias in a public field. This check does not classify arbitrary text as
secret-free, establish that a custom allowlist is appropriate, or make pseudonyms
anonymous. The default salt is public; organizations should select and protect
their own salt according to their data-handling policy.

## Normalized evidence privacy checks on main after v0.19.0

An internally consistent hash does not establish that an artifact obeys its
declared redaction policy. Native verification now checks retained attributes in
span, resource, and event maps against that policy's allow/hash/drop rules and
existing DSB security-attribute exceptions. Retained identity/hash-designated
values must have the `sha256:` pseudonym shape; the verifier cannot recompute their
relationship to private source values or a salt. Matching a digest's shape is not
evidence of authenticity, anonymity, or correct hashing by the exporter.

The evidence must also obey its declared span and attribute-count limits. Retained
non-hashed values are bounded JSON scalars or lists, with at most 64 items per list;
text follows `max_value_chars`, and known secret-shaped values are rejected.
Pseudonym digests retain their full fixed representation rather than being
truncated to that text limit. Each normalized span has a fixed field set, a uint64
start timestamp, finite nonnegative bounded duration, a bounded scope identifier,
and at most 64 events. Events contain only a bounded supported name and an
attribute map. These are normalized-artifact checks, not full validation of every
raw OTLP field or proof that the declared security attributes are truthful.

Normalized kind/status fields use text: kinds accept `"0"`–`"5"`, the uppercase
names `UNSPECIFIED`, `INTERNAL`, `SERVER`, `CLIENT`, `PRODUCER`, `CONSUMER`, or those
names with `SPAN_KIND_`; statuses accept `"0"`–`"2"`, `UNSET`, `OK`, `ERROR`, or
those names with `STATUS_CODE_`. Raw import preserves these supported representations
and rejects unsupported kind/status data instead of retaining arbitrary text.
When `keep_span_names` is false, the saved name must derive from the retained
operation/method attribute or the fixed `agent.operation` fallback. When names are
kept, their policy length limit applies. The producer now verifies its own result
before returning it, so a failed normalization cannot be published as valid evidence.

**Corrections:** known secret-shaped values in kept span names, event names, and
scope names are now replaced before truncation and included in removal counts.
Truncation counts the ellipsis inside the configured character limit rather than
producing a value one character too long. Affected imports can therefore have
different metadata, counts, and hashes; historical artifacts that violate the
stronger boundary may fail review even after rehashing. Retain originals and
producer revisions, then separately reimport or re-export corrected evidence
with its owner. Do not silently trim and rehash an archive to make it pass.
Existing reference hashes and the frozen scoring rules remain unchanged.

The JSON schema covers representable structural constraints; native verification
is still required for policy-dependent and secret-pattern checks. Neither check
recognizes every sensitive value or determines whether an owner-selected allowlist
is appropriate. Review arbitrary text, public policy settings, and the proposed
sharing boundary before publication. This follows OpenTelemetry's emphasis on
context-specific responsibility and data minimization, not a promise of automatic
anonymization. See [OpenTelemetry sensitive-data guidance](https://opentelemetry.io/docs/security/handling-sensitive-data/).

## Privacy and custody boundary

The default policy is deny-by-default:

- content fields such as prompts, completions, tool arguments, and results are
  removed, not masked;
- common credential patterns are removed even if an attribute is allowlisted;
- secret-shaped bearer, provider, cloud-key, PEM, and JWT values are removed
  even when stored under an approved key;
- principal, agent, tenant, approval, trace, and span identifiers are replaced
  with deterministic SHA-256 pseudonyms;
- arbitrary resource and span attributes are discarded unless allowlisted;
- a redaction summary reports removal counts without reproducing the values;
- imports are bounded to 50 MiB and 10,000 spans.

For recognized security observations, a removal or nonidentity transformation
described above rejects import rather than producing a partial evidence artifact.

Pseudonymization is not anonymization. Stable hashes can preserve linkability,
and low-entropy identifiers may be guessable. Keep the policy salt, evidence,
and source telemetry inside the operator's approved data boundary. Review local
privacy, records, legal, and security requirements before retaining artifacts.

## Evidence and exports

Every evidence, report, and replay-twin artifact carries a canonical SHA-256.
`trace verify` recomputes structure, identifiers, findings, summaries, and
digests offline. SHA-256 supplies tamper evidence, not signer identity,
non-repudiation, or proof that the original exporter was trustworthy.

The OSCAL export is an Assessment Results input for an accountable workflow;
it is not a System Security Plan, assessment authorization, control
determination, certification, compliance decision, or authorization to
operate. See [NIST OSCAL](https://pages.nist.gov/OSCAL/about/) for the model's
intended document ecosystem.

The synthetic twin contains only the minimum sanitized event and finding shape
needed for replay-oriented regression work. It does not reproduce production
prompts, identities, data, timing, or infrastructure.

## Open community evidence

Independent teams can publish a self-attested, content-addressed bundle under
[`submissions/trace/`](../submissions/trace/README.md). Pull-request CI
recomputes the sanitized evidence, all findings, the optional MCP report, and
the bundle digest. Admission is based on evidence validity, not a favorable
score. Raw source telemetry is never accepted into the registry.

### Recipient assessment disclosure on main after v0.19.0

`trace verify-submission` reads the bundle once and separately reports evidence
validity, registry eligibility, recorded TraceProof findings, and the optional
MCP assessment. By default, valid, eligible negative evidence still exits `0`; that verifies
the evidence, not a clean security outcome. The assessment can simultaneously say
**review required**. Invalid input exits `2`; valid but registry-ineligible
evidence retains exit `1`. Optional assessment gates are described below.

A missing MCP report is labeled **not assessed**, not a pass. STDIO-only evidence
is explicitly **not HTTP-ready**. When supplied, MCP assessment disclosure includes
its status, declared coverage, failed/unobserved checks, and HTTP/STDIO/unknown
transport counts. This disclosure is freshly derived from the bound evidence and
contains no source attributes, URLs, identities, or raw diagnostic text. Public
evidence cards now display review state, failures, and coverage in text, not only
a required-probe fraction or color; unavailable assessment is not promoted to ready.

Recipient bundle validation also rejects malformed nested span/resource/source
shapes, non-JSON values, cycles, and excessive nesting with fixed source-redacted
errors instead of calling downstream helpers on invalid evidence. Library intake
matches the existing 50 MiB and depth-100 JSON profile and does not silently coerce
tuples or nontext keys. Library bundles must be JSON trees: repeated dict/list
container identities are rejected before serialization to prevent shared-container
expansion. Independent equal containers and reused scalars remain accepted;
file-decoded JSON is unaffected. This is not a total-memory bound or source authentication.

[ProofRun recipient review](proofrun.md#verification-and-assessment-are-separate-on-main-after-v0190)
exposes the same assessment separately in version-2 single/collection review
outputs and their HTML/JUnit presentations. Preserve old review archives and
rerun from original artifacts, retained pins, and policy; do not relabel archives.
Plans, requirement documents, default verification policies, registry eligibility,
and published benchmark results are unchanged. Neither verification nor a ready
assessment establishes complete telemetry, certification, or deployment approval.

### Opt-in CI assessment gates

For a workflow that requires both zero recorded TraceProof findings and readiness
for the selected MCP HTTP probes, run:

```bash
dspy-security-bench trace verify-submission artifacts/vendor-runtime.json \
  --require-no-trace-findings \
  --require-mcp-ready
```

The flags are independent and combine with **AND** when both are supplied:

- `--require-no-trace-findings` requires zero recorded TraceProof findings. It
  does not require an MCP report or establish MCP readiness.
- `--require-mcp-ready` requires the freshly derived MCP assessment to be
  `conformance_ready`. Missing reports, STDIO-only evidence, unknown transport,
  partial coverage, and adverse MCP assessments do not satisfy it. It does not
  require zero TraceProof findings.

Invalid evidence returns `2`. Valid but registry-ineligible evidence returns `1`.
For otherwise valid, eligible evidence, an unmet selected gate returns `1`; all
selected gates satisfied returns `0`. Without either flag, existing verification
behavior is unchanged. Preserve nonzero exit codes in CI and retain the original
bundle for review; do not suppress an unmet gate with `|| true`.

These are local checks on declared observations, not certification, authenticated
telemetry, proof of completeness, or deployment approval. They do not modify the
bundle, registry eligibility, ProofRun policies/plans/schemas, or published scores.

### Review coverage changes across retained bundles

[ContinuousProof's `trace-bundle` workflow](continuousproof.md#source-bound-traceproof-and-mcp-coverage-monitoring-on-main)
recomputes bound TraceProof/MCP evidence before recording a versioned monitoring
snapshot. It separates missing observations, failed checks, unknown transport,
and explicit STDIO, and requests review for changed denominators or applicability.
Its fixed profile requires both zero TraceProof findings and a supplied HTTP-ready
MCP assessment; unchanged adverse or missing evidence still requires review.
Valid negative and registry-ineligible reference bundles remain usable locally.

Retain the original bundles and independent digest expectations for source-backed
drift verification. A self-consistent snapshot alone is insufficient. The
observe-only controller supports `--kind trace-bundle` and reports unmet
assessment requirements even without a prior baseline, but never changes
production state or schedules itself. A planned `trace-bundle` cannot bypass its
assessment requirement through missing, invalid, or wrong-kind replacement input,
even when invalid-input review is disabled. This does not prove telemetry completeness,
matching workloads, or producer authenticity; a STDIO-only result is not an
HTTP-readiness result or a determination that STDIO is unsafe.

## Threat model and non-claims

TraceProof helps find authorization continuity, audience, scope, approval,
revocation, retry, and effect-receipt problems visible in declared telemetry.
It does not detect every prompt injection, validate an identity provider,
observe encrypted traffic, prove telemetry completeness, establish causality,
replace incident response, or authorize production operation. Run it only on
telemetry you are permitted to process.
