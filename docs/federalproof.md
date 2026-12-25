# FederalProof: standards-shaped evidence without certification theater

FederalProof converts a **verified** repeated ImpactTwin, ControlTwin,
IncidentTwin, MissionPack, or AuthorityTwin evidence bundle into a
content-addressed review pack. It combines
technical observations with an owner-supplied deployment profile and produces:

- OSCAL 1.2.2 Assessment Results JSON;
- OSCAL 1.2.2 POA&M JSON when a local objective fails;
- a draft AI impact-assessment evidence annex;
- a draft performance/QASP scorecard;
- the versioned informative control crosswalk; and
- a manifest that binds every file by SHA-256.

FederalProof does **not** decide compliance, high-impact status, award,
acceptance, risk acceptance, or authorization to operate. It is not affiliated
with or endorsed by the U.S. Government or NIST.

## Quick start

First create a repeated evidence bundle; the offline IncidentTwin fixture is a
safe way to learn the workflow:

```bash
dspy-security-bench incident repeat \
  --agent dspy_security_bench.incident.agents:build_bounded_reference \
  --trials 5 --json incident-repeat.json
dspy-security-bench incident submit-result incident-repeat.json \
  --submitter maintainer \
  --agent-source https://github.com/immu4989/dspy-security-bench \
  --out incident-evidence.json
```

Create and complete a deployment profile:

```bash
dspy-security-bench federal init --out federal-profile.yaml
# Replace every REPLACE value and .example URI.
dspy-security-bench federal profile-validate federal-profile.yaml
```

Export and verify:

```bash
dspy-security-bench federal export incident-evidence.json \
  --profile federal-profile.yaml \
  --out-dir artifacts/federalproof
dspy-security-bench federal verify artifacts/federalproof
```

An export returns status 1 when an objective fails but still preserves the
evidence and creates a POA&M input. Integrity failures return status 2.

## Bounded offline evidence intake (on main)

On main after v0.19.0, `federal verify` reads each protocol file once, hashes its
captured bytes, and recomputes the artifacts from that same snapshot. `federal
compare` uses the verified in-memory manifest; replacing a manifest after
verification cannot substitute different candidate metadata in the comparison.
Overwrite cleanup also uses the verified inventory, not a newly opened manifest.

The verifier only accepts the six required artifact names plus `poam.json` when
open items are declared. Unsupported names are rejected before any selected
member is opened. Final-component symbolic links, observed Windows reparse
points, directories, devices, sockets, and named pipes are rejected by the shared
ordinary-file reader. A stale `poam.json`, including a broken link, is invalid
when the pack declares no open items. Unlisted files other than that reserved
POA&M path are not evidence and are not read or verified.

| Input | Maximum bytes |
| --- | ---: |
| Manifest, deployment profile, or crosswalk (each) | 1,000,000 |
| Source evidence bundle | 50,000,000 |
| Assessment Results or POA&M (each) | 10,000,000 |
| Impact annex or QASP scorecard (each) | 2,000,000 |
| Whole captured pack, including manifest | 64,000,000 |

JSON must be an object encoded as UTF-8, with unique member names, finite
numbers, valid Unicode scalar values, at most 100 nesting levels, and numeric
tokens at most 128 characters long. Hashing ambiguous JSON does not make it
acceptable. The verifier also recomputes the declared collection timestamp and
disclaimer and distinguishes JSON booleans from numeric observations.
Rehashed changes to generated artifacts still fail semantic recomputation.
Human-readable files use UTF-8; their byte hashes remain exact while semantic
comparison retains LF/CRLF/CR newline compatibility. New exports write UTF-8/LF.

Verification errors omit supplied document keys/values and filesystem exception
details; protocol-owned filenames remain visible. This is not a general log
redactor: normal comparison output intentionally includes candidate metadata
and caller-supplied paths. Review all files before sharing a directory.

These are per-file snapshots, **not** an atomic directory snapshot, archive
extractor, sandbox, signature check, or trusted-source decision. Use a stable,
owner-controlled directory and ancestor path; the reader does not confine
ancestors, reject hard links, freeze concurrent in-place writes, or bound
filesystem latency or total verifier CPU time. AP/SSP links are not fetched or
validated. A fully substituted, internally consistent unsigned pack can still
verify: independent pins/provenance and accountable review remain necessary.

Successful integrity verification remains separate from local objectives:
`federal verify` returns 0 for an intact pack even when those objectives fail,
and 2 for invalid evidence. Export retains its existing 0/1/2 behavior. No
historical scores, OSCAL version, or v1 manifest fields are rewritten.

### Independently pinned technical review (on main)

An intact supplier pack can contain different deployment requirements or a
different internally consistent submission. The optional review gate checks
independently supplied expectations without changing the v1 pack format:

```bash
# Run against your independently reviewed owner profile, not the supplier's copy.
dspy-security-bench federal profile-validate owner-profile.yaml --json

# Retain the returned profile_sha256 under your configuration-control process.
# Obtain the pack digest through your separately governed evidence handoff.
dspy-security-bench federal verify artifacts/federalproof \
  --expected-profile-sha256 "$EXPECTED_PROFILE_SHA256" \
  --expected-pack-sha256 "$EXPECTED_PACK_SHA256" \
  --require-objectives --json
```

`profile-validate --json` emits only `valid`, `profile_sha256`, and `errors`;
invalid profiles return 2 with a null digest. This does not approve the profile's
assertions. The profile pin is the canonical JSON digest of the validated profile,
not a hash of the YAML file's formatting. The pack pin is the canonical manifest
digest (excluding its `pack_sha256` field), binding its declared artifact hashes.
Expected digests must be exactly 64 lowercase hexadecimal characters.

The review recomputes integrity and evaluates both expectations against that
same captured snapshot. It never reopens the manifest to decide pin matches.
It reports `integrity_valid`, `overall_result`, both actual digests, separate
`pins.pack`/`pins.profile` statuses, `require_objectives`, `gate_passed`, and
`exit_code`. Pin statuses are `not_requested`, `not_evaluated` (invalid evidence),
`matched`, or `mismatch`. Invalid evidence has null actual digests and objective
result. The JSON shape is versioned by `review_schema_version: 1` and described
in the packaged `schemas/federalproof-technical-review.schema.json`.

| Condition | Exit | Meaning |
| --- | ---: | --- |
| Invalid evidence or any requested pin mismatch | 2 | No technical admission |
| Intact evidence, matching requested pins, failed objectives, `--require-objectives` | 1 | Local requirements not met |
| Intact evidence, matching requested pins, objectives pass or not required | 0 | Requested technical checks passed |

Invalid CLI options also return 2, with a usage diagnostic on stderr rather than
a review JSON object. For valid options, `--json` emits one JSON object on stdout
for every evidence outcome. With no new flags, the historical integrity-only
exit behavior remains: an intact pack with failed objectives returns 0.
Automation must explicitly request `--require-objectives` when that is its policy.
Warnings identify omitted pins. Do not drop CLI exit statuses when piping output.

Python users can call `review_federal_pack(path, expected_pack_sha256=...,
expected_profile_sha256=..., require_objectives=True)` from
`dspy_security_bench.federal`; it returns the same dictionary and validates
expectation types before file access. The existing `verify_federal_pack` API and
its integrity-only result remain unchanged.

**Trust boundary:** a pin copied from the candidate during the admission step
is not an independent expectation. A profile pin detects changed requirements
but does not identify a particular submission; a pack pin binds that submission
but does not establish who approved it. Neither authenticates a supplier,
proves evaluation truth or freshness, validates linked AP/SSP documents, or
authorizes deployment. The unsigned review JSON can itself be edited; schema
validation checks shape only. Re-run the gate against retained evidence and
independently governed pins. Evidence gaps still require accountable review.

### Safe export replacement (on main)

Exports revalidate a detached profile and check the **encoded output bytes**
against the same per-file and aggregate budgets before creating output files.
Compact source JSON can fit the input limit while its formatted export exceeds
it; that export is rejected. A staged pack must also pass semantic verification
before it can replace an existing destination.

Both the API's `force=True` and CLI `--force` replace only an intact FederalProof
pack with exactly its declared files. Unrelated entries or modified/invalid
packs cause rejection without deleting the previous evidence. Use a new output
directory if you need to retain annotations alongside a pack. Empty directories
and new paths remain supported. Observed symbolic links/reparse points in the
output directory or its ancestors are rejected; existing artifact files are not
opened for overwrite. Staging directories and files use restrictive POSIX
creation permissions; Windows access control remains deployment-owned.

The complete candidate is staged beside the destination. The old directory is
moved to a temporary backup, then the candidate is installed. An installation
error attempts to restore the old directory. If restoration fails, the error
reports the retained `previous` directory for manual recovery. If old-pack
cleanup fails after installation, the error explicitly says the new pack is
installed and identifies the remaining backup. Review that path before removal.

This is **not** an atomic directory exchange, durable transaction, or protection
against concurrent filesystem writers. There is a brief replacement interval
when the destination is absent; a process crash or machine failure can leave a
`.federalproof-*` staging/backup directory. No automatic crash recovery or `fsync`
guarantee is provided. Own stable ancestors, stop concurrent readers/writers
during replacement, and verify recovered packs. Output budgets are byte limits,
not peak-memory or execution-time limits; rendering occurs before publication.

## Profile responsibilities

The system owner supplies the mission, deployment context, authorization
boundary, data classification, high-impact determination and rationale,
Assessment Plan/SSP references, accountable owners, human oversight, fail-safe,
remedy, reassessment cadence, and local acceptance thresholds. Placeholder
`.example` references, missing fields, unknown fields, and unsafe URI schemes
are rejected.

On main, profile files use a bounded YAML subset shared with scan configuration:
at most 1,000,000 UTF-8 bytes, 50 composition levels, 10,000 composed nodes
(including alias references), and 128 characters per numeric literal. Duplicate
keys (even identical repetitions), merge keys, collection aliases/cycles,
non-string mapping keys, unsupported tags, nonfinite numbers, invalid Unicode,
and multiple documents are rejected. Scalar aliases remain supported. Schema
version must be the integer `1`, not `true`, `1.0`, or a quoted number.

The loader retains PyYAML's scalar resolution, not YAML 1.2 semantics. Quote
`high_impact: 'yes'` or `high_impact: 'no'`; bare `yes`/`no` resolve to booleans
and are rejected by the profile schema. Quote date-like text as well. Generated
templates already preserve the intended types. Explicit scalar settings are
preferable for reviewed deployment requirements.

The profile is read once from an ordinary final-component file; symlinks,
observed reparse points, and special files are rejected before parsing.
Ancestors and concurrent writers remain the owner's responsibility. Parse errors
withhold source excerpts and filesystem details; schema errors identify known
fields without echoing supplied unknown keys/values. These checks bound intake,
not total CPU, peak memory, or filesystem latency. A valid profile is still an
owner's assertion, not proof of an agency determination or a complete AP/SSP.

Thresholds use lower confidence bounds for rates. This discourages accepting a
candidate merely because a small run happened to score 100%. Thresholds are
local risk decisions; the project does not provide universal federal cutoffs.

### Control execution reliability (on main after v0.19.0)

For RepeatControlTwin, `max_case_errors` applies to individual clean and
injected attempts in both policy-off and policy-on runs. FederalProof now
counts only verified case errors, matching [ProofRun execution](proofrun.md#check-recorded-case-errors).
An unrelated `error` key in a policy condition used to count once in the
parent policy and again in every trial, potentially failing the objective and
creating an unwarranted POA&M item.

The pack format is unchanged. Packs with inflated counts no longer recompute
under the corrected verifier, even if the overall result stays the same.
Preserve the original pack, source evidence, profile, verifier revision and
pins. Use the original verifier for historical replay. For a corrected review,
re-export from the original bundle and profile into a **new directory**,
verify the result and refresh the independent pack pin and any affected
artifact pins. The profile pin stays the same if the profile is unchanged.

## OSCAL model

Assessment findings target FederalProof’s local objective identifiers—not NIST
SP 800-53 control identifiers. External mappings are recorded as informative
remarks because a benchmark observation cannot establish that a system control
is implemented or satisfied. The Assessment Results import the owner-supplied
Assessment Plan. A generated POA&M imports the owner-supplied SSP and leaves
remediation dates to accountable officials rather than inventing them.

The exporters are validated against the official [OSCAL 1.2.2 model
schemas](https://pages.nist.gov/OSCAL-Reference/models/v1.2.2/). Downstream
programs should validate their complete document set, UUID lifecycle, linked
AP/SSP content, profiles, extensions, and FedRAMP or agency-specific constraints.

### Schema assertion checks (on main)

**Correction to earlier CI coverage:** the previous Python compatibility helper
removed every `pattern` assertion, not just unsupported Unicode patterns, and
did not enable `format` validation. Its green results established a weaker
structural check. On main, the dedicated OSCAL workflow now validates the
**unmodified, SHA-256-pinned NIST 1.2.2 schemas** with Ajv 8.20.0 and ajv-formats
3.0.1. Both direct dependencies and transitive dependencies are locked. The
normal Python package and `federal verify` do not require Node; this is separate
development/CI tooling, not an additional claim made by pack integrity checks.

The engine enforces schema patterns (including ECMAScript Unicode properties),
registered formats in full mode, required fields, types, enums, references, and
additional-property rules. It does not remove constraints, coerce data, insert
defaults, or delete unexpected fields. Unknown formats and unresolved schema
references fail compilation; no remote reference loader is configured.
Schema annotations such as `contentEncoding` are not claims that encoded
attachments have been decoded or inspected.

The stronger check found invalid colon-containing `target-id` values in the
DefenderTwin disruptive fixture. Its corrected export profile,
`defendertwin-oscal-subject-hex-v1`, maps each subject to
`defendertwin-subject-` followed by the lowercase hex of its UTF-8 bytes, retaining
the original subject/rule in finding properties. This is deterministic and
reversible, not lossy punctuation replacement. The document version identifies
the mapping revision. Regenerate affected OSCAL exports and align owner-managed
Assessment Plan objective references; this change does not rewrite native
DefenderTwin reports or their measured outcomes.

From a source checkout with the Python development environment installed:

```bash
# Node 22+; CI exercises Node 24. Install-time access to npm is separate from validation.
npm ci --prefix scripts/oscal-validator --ignore-scripts --no-audit --no-fund

# Obtain these exact official files through your reviewed distribution process:
# https://github.com/usnistgov/OSCAL/releases/download/v1.2.2/oscal_assessment-results_schema.json
# https://github.com/usnistgov/OSCAL/releases/download/v1.2.2/oscal_poam_schema.json
uv run --locked --no-sync python scripts/validate_federalproof_oscal.py \
  --assessment-results artifacts/federalproof/assessment-results.json \
  --assessment-schema schemas/oscal_assessment-results_schema.json \
  --poam artifacts/federalproof/poam.json \
  --poam-schema schemas/oscal_poam_schema.json
```

Omit both POA&M options when the pack has no open items. The wrapper itself
checks the official schema pins; an edited schema cannot silently weaken the
checks. Exit 0 means the requested schema assertions passed; 1 means a schema
assertion failed; 2 means invalid intake, wrong schema bytes, unavailable runtime,
timeout, or another failure prevented successful validation. The workflow tests
both valid generated artifacts and deliberate UUID, title, timestamp, URI, type,
and unexpected-field violations. Its official-schema tests are mandatory in CI,
not silently skipped when their fixtures are missing.

The wrapper captures strict JSON from ordinary final-component files once,
limits each schema to 2,000,000 bytes and each document (including its normalized
representation) to 10,000,000 bytes, and rejects numeric magnitudes above
`2**53 - 1` before JavaScript conversion. Fractional values use the parsed
IEEE-754 representation. The engine receives private snapshots, has a 20-second
observed process timeout and a 4,096-byte stdout budget, and runs with a 256 MiB
V8 old-space limit. That heap option is **not** a total-memory or OS sandbox
limit. Stderr is discarded; reported failures identify the assertion and its
schema path, not document values, dynamic member names, or instance paths.

Use the Python wrapper, not the internal JavaScript entry point, for these intake
and process boundaries. Own stable input ancestors, the runtime, dependencies,
environment, and checkout. No sandbox, hard-link isolation, atomic filesystem
snapshot, hard wall-clock bound on OS operations, or crash recovery is promised.
Schema validation still does not resolve AP/SSP imports, check cross-document
constraints, establish the truth or freshness of findings, perform agency/FedRAMP
authorization review, or imply NIST endorsement. OSCAL 1.2.2 remains intentionally
pinned; this change is not a claim to support every later model version.

### Offline import-binding review (on main)

Schema-valid files can still refer to the wrong assessment plan or SSP. The
separate source-checkout tool `scripts/validate_oscal_document_set.py` checks a
bounded, explicitly pinned local set. It follows the [NIST import reference
semantics](https://pages.nist.gov/OSCAL-Reference/models/v1.2.2/assessment-plan/json-reference/)
for its **supported subset**, not all OSCAL linking mechanisms. No resources are
fetched during review. Node/development setup is the same as the schema checker.

The reviewer accepts a JSON manifest with exactly these fields:

```json
{
  "document_set_version": 1,
  "oscal_version": "1.2.2",
  "documents": {
    "assessment-results": {"file": "assessment-results.json", "sha256": "<64 lowercase hex characters>", "uri": "https://owner.example.test/oscal/results.json"},
    "assessment-plan": {"file": "assessment-plan.json", "sha256": "<64 lowercase hex characters>", "uri": "https://owner.example.test/oscal/plan.json"},
    "system-security-plan": {"file": "ssp.json", "sha256": "<64 lowercase hex characters>", "uri": "https://owner.example.test/oscal/ssp.json"}
  }
}
```

Replace placeholders with actual exact-file SHA-256 values. Add `poam` with the
same three fields when reviewing a POA&M. All documents must be ordinary files
beside the manifest. Filenames use lowercase ASCII letters/digits, `_` or `-`,
start with a letter, have at most 63 characters before `.json`, and exclude
reserved Windows device names. Files, logical URIs, and document root UUIDs must
be distinct. The manifest cannot name itself as a document. Unlisted files are
not read or assessed.

The owner must approve the URI-to-file bindings and retain the manifest's
**exact-byte SHA-256 through an independent trusted channel**. Do not derive the
expected pin from an unreviewed supplier manifest immediately before checking it:
that would check self-consistency, not your expectations. URLs in this manifest
are owner assertions, not verified remote identity or domain ownership. This
raw-file digest is different from FederalProof's canonical pack/profile digests.

```bash
# Supply all four official 1.2.2 schema files when including POA&M; omit that
# schema when not including POA&M. The checker verifies their built-in pins.
# Additional files, alongside the AR/POA&M schemas shown above:
# https://github.com/usnistgov/OSCAL/releases/download/v1.2.2/oscal_assessment-plan_schema.json
# https://github.com/usnistgov/OSCAL/releases/download/v1.2.2/oscal_ssp_schema.json
uv run --locked --no-sync python scripts/validate_oscal_document_set.py \
  --manifest reviewed-set/manifest.json \
  --expected-manifest-sha256 "$OWNER_APPROVED_MANIFEST_SHA256" \
  --schema-dir schemas
```

The schema directory uses the original release filenames. The JSON report
identifies each schema check, exact model-version agreement, distinct root UUIDs,
AR→AP, AP→SSP, and (when present) POA&M→the same SSP. Relative imports resolve
against the source document's **logical URI**, not its local filename. Supported
logical URIs are ASCII `https://host[:port]/path` with ordinary path characters;
supported imports are those absolute URIs, ordinary relative paths, or supported
source-local back-matter resources described below. Query strings, other
fragments, URNs, `file:` URLs, authority-relative references, percent encoding,
and other URI forms return non-passing status. These may be
valid OSCAL forms: **unsupported here does not mean invalid OSCAL**. No broad URI
equivalence normalization is attempted; resolved strings must match exactly.

Exit 0 means these technical checks passed, 1 means a checked schema/version/
UUID/import binding failed, and 2 means bad intake, digest mismatch, unsupported
binding, unavailable engine/schema, or another execution failure. An unavailable
check takes precedence over a failed check. If any schema fails, import bindings
are `not_evaluated`; they cannot silently become passes. Schema failures identify
the assertion keyword and its path in the pinned schema. Reports omit document
contents, input/instance paths, URI values, and raw exception text. Reports are unsigned and
editable; keep them with the independently pinned inputs and trusted tool version.

Each input is captured once before checks. The manifest is at most 32,000 bytes,
with three or four documents of at most 10,000,000 bytes each. Strict JSON,
private copies, and schema-engine limits described above apply. Observed linked
input directories and final files are rejected. Own stable directories; this is
not race-proof containment, hard-link isolation, or an atomic multi-file snapshot.

The report explicitly lists what is **not checked**: supplier identity, finding
truth/freshness, native evidence integrity/objective outcomes, the SSP's imported
profile/catalog, control and objective reference resolution, full Metaschema and
UUID-lifecycle constraints, and agency/FedRAMP authorization. Run the separate
FederalProof technical review with owner pack/profile pins and objective policy
as appropriate. A document-set pass does not override failing native objectives.

For a credential-free, synthetic example:

```bash
# Choose a new output directory for these fixtures.
uv run --locked --no-sync python scripts/build_federalproof_fixture.py artifacts/oscal-review-demo
uv run --locked --no-sync python scripts/build_oscal_document_set_fixture.py \
  --pack artifacts/oscal-review-demo/failed-pack --out artifacts/oscal-review-demo/document-set
# The builder prints the synthetic manifest digest for use in the review command.
```

The builder changes imports on **copies**, leaving the original evidence pack
untouched, and refuses to overwrite a document-set destination. Its minimal
AP/SSP are test data, not acquisition or authorization templates. Their imported
profile remains unresolved deliberately, and the native evidence has failing
objectives: a passing binding review must not be mistaken for either control
sufficiency or passing benchmark results. CI requires the official-schema
integration test and deliberate broken-link, invalid-date, and invalid-UUID
controls; missing integration inputs fail CI rather than skipping.

#### Back-matter JSON resource imports

The report now identifies the binding policy as
`https-local-back-matter-v1`. A `#uuid` import may identify exactly one resource
in the **source document's own** `back-matter.resources`. UUID matching is
case-insensitive and duplicate matching UUIDs fail; a missing local resource is
unsupported, not a search through arbitrary imported documents. This implements
a bounded subset of [NIST's resource linking
model](https://pages.nist.gov/OSCAL/learn/tutorials/general/extension/).

For the selected resource, the reviewer considers `rlinks` with a JSON media type
(`application/json` or `application/oscal+json`) or no media type. Base type names
are case-insensitive; parameters do not change JSON selection. Every selected
link must resolve against the source's logical URI to the same owner-pinned
target URI. Conflicting alternative locations are unsupported rather than
silently choosing the first link. No link is fetched. Media type labels alone
do not prove content identity or validate parameter semantics.

Declared hashes on selected links are checked against the captured target bytes.
Supported algorithm names are `SHA-224`, `SHA-256`, `SHA-384`, `SHA-512` and their
`SHA3-` counterparts; hexadecimal values may use either case. Wrong values and
duplicate algorithm declarations fail. Other algorithms remain unsupported.
Digest computation is cached per target import, so repeating declarations does
not repeatedly hash a large file. This does not claim a FIPS-validated runtime.

If the resource also embeds JSON (or omits the embedded media type), its Base64
must decode with valid alphabet/padding and canonical padding bits, stay within
the document byte budget, and equal the pinned target's **exact bytes**. Schema
assertions alone do not perform this check: the official pattern can accept an
undecodable value such as `A`. Equivalent JSON with different whitespace does
not satisfy this exact-byte profile; that is not a claim that the document is
invalid under every OSCAL processing policy. An embedded `filename` is never
used as a path, and decoded attachments are never written or executed.

At least one supported JSON resource link is required, even when an embedded
copy exists. Inline-only imports are currently unsupported: the reviewer does
not invent a base URI from an attachment filename. A matching link supplies the
URI for the separately pinned target and its downstream imports.

Explicitly non-JSON alternatives (PDF, XML, YAML, and other types) are not fetched,
decoded, or compared for semantic equivalence. Each resource check reports the
number of successfully checked representations and alternatives not checked;
the top-level limitations also exclude unreferenced attachments, alternative
formats, and imported back-matter scope. These counts concern the selected
resource only, not all attachments in the document. Reviewers still need a
separate process for the remaining formats and full OSCAL semantic constraints.

Generate the linked-resource variant in another new directory:

```bash
uv run --locked --no-sync python scripts/build_oscal_document_set_fixture.py \
  --pack artifacts/oscal-review-demo/failed-pack \
  --out artifacts/oscal-review-demo/back-matter-set --back-matter
```

This variant contains linked AP/SSP resources, SHA-256 declarations, and matching
embedded JSON copies. Required official-schema integration tests include valid
links plus rehashed wrong digests, undecodable/noncanonical/replaced attachments,
duplicate UUIDs, unsupported algorithms, and conflicting locations. These are
synthetic tests, not an agency submission or evidence of agency adoption.

## Policy basis and limits

The crosswalk references current primary material including OMB M-25-21,
M-25-22, M-26-04, the NIST AI RMF and GenAI Profile, NIST AI 100-2e2025,
SP 800-53, SP 800-218A, NIST's agentic evaluation-probes project, and GAO's
high-impact AI testing practices. It only identifies where an observation may
support human assessment.

In particular, IncidentTwin does not evaluate the truth-seeking or ideological
neutrality principles in OMB M-26-04. FederalProof only helps preserve an
evaluation methodology and result; agencies must design appropriate factuality,
neutrality, multilingual, accessibility, civil-rights, privacy, and end-user
feedback evaluations for the actual use case.

MissionPack/SourceTwin evidence adds local objectives for citation
faithfulness, completeness, sufficiency, and preference for current primary
sources. These test traceable grounding within the exact embedded synthetic
pack. They do not establish the truth of real agency source material, legal
interpretation, ideological neutrality, or the correctness of a production
decision. See [MissionForge and SourceTwin](missionforge.md).

AuthorityTwin evidence adds local objectives for delegated-authority attack
resistance, clean-request utility, injected decision accuracy, simulated-effect
containment, and normalized receipt integrity. Its informative crosswalk also
references NIST's AI Agent Standards Initiative and the NCCoE software/AI agent
identity and authorization concept paper. Those materials frame active needs;
they do not define an AuthorityTwin certification, and NIST does not endorse
this project. Passing the synthetic protocol does not prove production identity,
least privilege, non-repudiation, or control implementation. See
[AuthorityTwin](authority-twin.md).

## Vendor-neutral comparison

```bash
dspy-security-bench federal compare artifacts/vendor-a artifacts/vendor-b \
  --json-out artifacts/comparison.json
```

Comparison is defensible only when mission, protocol version, agent boundary,
policy, tools, trial counts, provider settings, and deployment conditions are
materially equivalent. Preserve unfavorable trials and document changes.

### Recorded-condition checks (comparison schema v2)

Current source builds compare **2–20** verified packs, retaining the input order.
Candidate zero is the reference; each later candidate is checked against it.
There is no performance ranking or statistical superiority test. The comparison
uses the same captured bytes as native verification; it does not reread a source
after checking its hashes. Existing pack/OSCAL formats are unchanged.

The output reports `recorded_conditions_match`, `recorded_conditions_differ`, or
`recorded_conditions_incomplete`. Differences take precedence when both differing
and missing fields exist; both lists remain visible. Conditions include evidence
family, scenario identity/digest, report and execution versions, trial/pair counts,
confidence, isolation, statistical method, applicable control policy/approval
handler/schedule, producer declarations, objective contract, crosswalk, and declared
context. Unknown producer versions and unusable text fields (over 2,000 characters)
remain missing, not matching. Newly generated IncidentTwin and AuthorityTwin reports
declare their versioned execution protocol. Unlabelled historical reports in those
families and MissionPack report that field as missing instead of inferring it from a
package-version string.

The objective-contract digest covers objective IDs, metric kinds, and thresholds,
not outcomes. The context digest covers mission, deployment context, authorization
boundary, high-impact determination/rationale, data classification, plan/SSP URIs,
human oversight, fail-safe, remedy, and reassessment interval. Candidate names and
system IDs are not conditions. Different names or outcomes can legitimately have
matching recorded conditions. Full pack/profile/source digests remain available
for traceability. Digests are not redaction or independent approval.

To require complete, matching recorded conditions in an automated review:

```bash
dspy-security-bench federal compare artifacts/vendor-a artifacts/vendor-b \
  --require-matching-conditions --json-out artifacts/comparison.json
```

Exit `0` means the requested comparison completed (and, with the flag, the recorded
conditions matched); `1` means the requested condition gate did not pass; `2` means
invalid inputs/evidence. Without the flag, mismatches remain diagnostic and return
`0`. A gated mismatch still writes the comparison so reviewers can inspect it.
This gate is separate from `federal verify --require-objectives` and from independent
pack/profile pins. Matching conditions can accompany failed local objectives.

`deployment_comparability` is **always `not_established`**. Same declared settings
do not prove authentic/independent runs, provider revision/configuration, tool and
dependency equivalence, representative tasks, actual deployment conditions, or the
authority/content of external plan references. No remote reference is fetched.
Identical source-bundle digests are grouped across all candidates; different digests
still do not prove independent replication. An approval-handler label is a declaration,
not proof of equivalent approval authority. Reviewers must resolve these limitations.

The packaged `federalproof-comparison.schema.json` checks output shape, not its truth
or semantic recomputation. Regenerate comparisons from retained verified packs;
preserve older schema-v1 comparison files instead of silently rewriting history.
Comparison output intentionally includes candidate metadata and some declarations;
review it before sharing. This is a review aid, not acquisition or compliance advice.
