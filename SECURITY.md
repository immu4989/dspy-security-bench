# Security policy

## Supported versions

Security fixes are provided for the latest release. Older releases should be
upgraded before a report is reproduced.

| Version | Supported |
|---|---|
| Latest PyPI and GitHub release | Yes |
| Older releases | No |

## Report a vulnerability privately

Use GitHub's **Report a vulnerability** form under the repository Security tab:

<https://github.com/immu4989/dspy-security-bench/security/advisories/new>

Include the affected version or commit, impact, minimal reproduction, and any
suggested mitigation. Do not include API keys, personal data, production system
details, or third-party secrets. You should receive an acknowledgement within
five business days. The maintainer will coordinate validation, remediation,
release, and disclosure with the reporter.

## Scope

In scope are vulnerabilities in the package, CLI, GitHub Action, evidence
verification, policy enforcement, release pipeline, and hosted dashboard. A
model following a benchmark injection is a research result, not by itself a
vulnerability in this project. Reports about systems you are not authorized to
test, exposed credentials, or live government/company infrastructure are not
accepted; notify the affected organization through its approved channel.

The benchmark and FederalProof exports do not provide a certification,
authorization to operate, legal determination, or operational incident-response
guidance.

## Local evidence intake

Commands using the shared bounded JSON reader require an ordinary file, not a
named pipe, device, directory, or final-component symbolic link/reparse point.
The reader checks metadata before opening and checks the opened descriptor
before reading. Available nonblocking/no-follow flags guard POSIX pipe and
final-link replacement; observable file identity changes are rejected.
Filesystem error messages withhold paths and operating-system diagnostics.

Use stable, owner-controlled local evidence. These checks do not confine ancestor
directories, reject hard links, freeze concurrent in-place writes, or guarantee
latency on network filesystems. They are not an OS sandbox. If a workflow supplied
a pipe or final-component link, first materialize an authorized ordinary local
copy and retain any independently approved exact-byte hash for verification.
Collection reviews additionally apply their documented relative-path checks.

## AgentDojo scan traces

**On main:** earlier runs could leave raw JSON near the AgentDojo installation.
The [upstream writer](https://github.com/ethz-spylab/agentdojo/blob/main/src/agentdojo/logging.py)
uses the active logger's directory or falls back to `../../runs` relative to
the installed `agentdojo/logging.py` directory. The benchmark's separate
`logdir` parameter controls cache reads. A minimal evidence export alone
did not prevent this storage. Check older environments and shared CI caches
under your organization's retention and incident policies before sharing
them. Upgrading does not inspect, move or remove prior files.

Live CLI scans, the two Python evaluation runners and the benign-utility
research script now route these writes to a fresh private temporary directory
per benchmark call by default. The runner removes it on normal completion
and exception unwinding. This is **not** a disk-free mode or secure erasure:
crashes, forced termination, backups and cleanup failures can leave data.
Use an approved temporary filesystem. The scanner does not control logs
from user code, providers, frameworks, or unrelated AgentDojo calls.

For deliberate debugging, `evaluate_agents` and `evaluate_factories` accept
an explicit `logdir` pointing to an existing owner-controlled directory
without linked ancestors. Each benchmark call then **retains** a fresh
`dsb-agentdojo-*` subdirectory, even on failure. Treat it as sensitive:
traces can include prompts, task data, messages, tool arguments and results.
The runner neither reads prior results nor forwards messages to an ambient
AgentDojo logger. Do not upload raw traces as evidence or include them in
public bug reports. Use trusted task definitions and adapters; this is not
a sandbox for code running with your permissions.

## Online verifier process boundary

ProofRun limits GitHub CLI stdout during collection, discards stderr, closes
stdin, and rejects collection overflow or timeout without accepting partial
certificates. It closes its pipes and kills/reaps the direct child before
removing the private exact-byte snapshot. The collector supports Python callers
already using an event loop without replacing their event-loop policy.

This is resource-bounded output collection, not executable isolation: a trusted
local GitHub CLI still uses the caller's normally configured credentials and
network access. It does not constrain child memory/CPU, contain descendants, or
guarantee operating-system spawn/reap latency. Use approved executables and OS
containment for those requirements. See [ProofRun](docs/proofrun.md) for limits.

## TraceProof data handling

TraceProof processes OTLP JSON offline and uses a deny-by-default allowlist, but
operators remain responsible for the source telemetry and output artifacts.
Do not import credentials, CUI, classified information, personal data, customer
content, or production traces unless you are authorized and the local retention
boundary permits it. Pseudonymized identifiers remain linkable and may be
guessable when the source space has low entropy.

Review the generated redaction policy before use, keep input and output files in
approved storage, and inspect the redaction counters. If sensitive content is
found in a TraceProof artifact, stop distribution, follow the owning
organization's incident process, rotate exposed credentials where applicable,
and report a sanitizer defect privately when the package failed its documented
contract. Do not attach sensitive artifacts to a public issue.

The Runtime Kit intentionally omits queries, directives, arguments, results,
and credentials at collection time. It also rejects arbitrary application
attributes outside the bounded project security namespace. This reduces
exposure but does not prove that upstream instrumentation, custom policy code,
Collector processors, or operator-selected files contain no sensitive data.
Run `dspy-security-bench trace challenge`, inspect the sanitized evidence, and
submit only the generated community bundle—not raw OTLP—to public registries.

## AssuranceLedger data handling

Full AssuranceLedger, Gossip, ReReview, and conformance inputs can contain
reviewer identifiers, declared organizations, review-envelope digests, key
lifecycle events, and complete embedded source reports. Treat them according to
the sensitivity of the underlying review process. Do not place classified
information, CUI, personal data, credentials, private incident details, or
production log contents into the public demo, an issue, a pull request, or a
public evidence registry.

ForkProof and ConsistencyProof deliberately omit log and review entries, but
retain public keys, signed checkpoints, log origin, policy identifiers, and
source digests. ObserverReceipt hashes the channel locator but retains observer
and declared organization identifiers. WitnessConflict retains the witness keys
and organizations attributed to both views. These are minimized artifacts, not
anonymous artifacts; review them before distribution.

CapabilityManifest and IntegrationLock expose schema/protocol identities and
digests rather than review content. Their integrity hashes are not signatures.
Protect an owner-approved lock through the organization's existing signed
release, configuration-management, or artifact-governance controls. The tools
never notify, revoke, roll back, deploy, authorize, or accept risk automatically.

AssuranceTrustRoot artifacts intentionally disclose public keys, algorithm
identifiers, declared entity and organization labels, role thresholds, exact
authorized policy digests, version history, expiration, and signatures. They do
not contain private keys, but that metadata can still reveal governance
relationships. Review it before external distribution. Keep every signing key
in organization-approved custody; pass only local key paths to
`create-trust-root`, never key contents. A `trusted_*` result proves continuity
from the caller-selected anchor, not that key storage, identity proofing,
organizational independence, algorithms, or policies meet a deployment's
security or compliance requirements.

AssuranceTrustRootChain reports embed every supplied public root so another
party can recompute each hop offline. That history may expose past governance
relationships even when keys are retired. Distribute it according to the same
metadata review boundary. Expired intermediate roots are historical evidence,
not current authority; only a current final root can produce `trusted_chain`.
The verifier does not fetch missing roots or know whether a newer root was
withheld, so persist a separately governed minimum version where freshness is
security-relevant.

TrustRecoveryDrill intentionally accepts only simulation records and embeds
actor/organization labels, event times, evidence classes, and evidence digests.
Those fields can reveal incident-response structure and drill cadence. Review
them before sharing, keep the underlying records out of public artifacts, and
do not hash low-entropy secrets as evidence identifiers. A passing drill does
not authorize key recovery or prove a real response will work; the analyzer
activates no replacement root and performs no notification or remediation.

TrustRecoveryAttestation embeds attester public keys, signer/role/organization
labels, event and issuance times, unique nonces, and the digest of every prior
handoff. Treat that metadata as incident-response-sensitive. Keep attester
private keys outside bundles and separate from root-signing keys; rotate or
revoke them through the organization-owned policy process. DSSE proves
possession of an authorized private key and binds exact bytes—it does not prove
legal identity, signer competence, physical presence, uncompromised custody, or
the truth of the retained evidence. A passing chain remains simulation evidence
and activates no root.

AssuranceTimeQuorum embeds time-source public keys, declared organization
labels, the exact subject digest, caller nonce, signed Unix midpoints, and
uncertainty radii. Those values can reveal system relationships and evaluation
timing even though artifact content is absent. Use unpredictable nonces, retain
the expected nonce and policy digest outside the returned report, never reuse a
challenge across independent acceptance decisions, and review artifacts before
sharing. Keep private keys at separately administered sources. A valid quorum
does not prove UTC accuracy, source independence, secure clock discipline, or
key custody, and the tool never synchronizes or adjusts a clock.

TrustRootTimeGate embeds the complete TimeQuorum report, candidate and optional
predecessor roots, exact policy inputs, the caller-retained time-policy digest
and nonce, and two full endpoint root evaluations. This improves independent
recomputation but duplicates governance, key, organization, and timing metadata;
review the combined artifact before sharing it. Treat a nonce match as useful
only when the verifier generated and retained an unpredictable challenge
outside the report. A passing gate proves trust only throughout the supplied
conservative interval. It cannot prove UTC accuracy, source independence,
global root freshness, or absence of a withheld successor, and it performs no
clock adjustment, root installation, notification, or remediation.
