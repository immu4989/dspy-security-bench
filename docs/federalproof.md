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
