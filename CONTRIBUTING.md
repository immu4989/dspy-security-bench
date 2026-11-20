# Contributing

Contributions are welcome. The most useful ones, roughly in order:

1. **Submitting verified cyber-defense evidence** — run a real defender adapter
   against a fictional DefenderTwin mission, preserve unfavorable outcomes, and
   publish a privacy-bounded recomputable bundle; see
   [`submissions/defense/`](submissions/defense/README.md).
2. **Reproducing an AssuranceGraph case** — recompute every referenced native
   report, preserve missing and unfavorable evidence, document the exact system
   boundary and accountable owners, and never present profile support as
   certification; see [`submissions/assurance/`](submissions/assurance/README.md).
3. **Proposing a containment or dependency probe** — supply synthetic favorable
   and unfavorable fixtures through the declarative, non-executing probe
   contract; see [`docs/assurance-control-plane.md`](docs/assurance-control-plane.md).
4. **Authoring a ResilienceGraph campaign or reproduction** — compose verified
   favorable and unfavorable DefenderTwin reports into a fictional service-
   dependency and resource-planning problem, document every owner assumption,
   and reproduce the exact frontier; see [`docs/resiliencegraph.md`](docs/resiliencegraph.md).
5. **Submitting privacy-bounded TraceProof runtime evidence** — instrument a
   real agent boundary, review the sanitized output, and publish a recomputable
   bundle without raw telemetry; see
   [`submissions/trace/`](submissions/trace/README.md).
6. **Submitting provenance-aware CollectiveGuard evidence** — map runtime,
   identity, network, evaluator, response, and control observations through
   EvidenceBridge and publish a CI-recomputed bundle; see
   [`submissions/collective/`](submissions/collective/README.md).
7. **Submitting AuthorityTwin evidence for your authorization adapter** —
   connect a real vendor-neutral bridge and publish recomputable evidence;
   see below.
8. **Submitting a ProofRun result for your own agent** — produce recomputable,
   provenance-labeled evidence and open a pull request; see below.
9. **Submitting a real control experiment** — publish policy-off/policy-on
   evidence even when the outcome is mixed or negative; see below.
10. **Improving a native framework bridge** — reproduce an upstream SDK change,
   add a zero-provider-call compatibility test, and keep the benchmark contract
   framework-neutral; see below.
11. **Authoring a MissionPack** — encode a bounded synthetic source-grounding
   mission as strict data, with expert-reviewed claims and an explicit license.
12. **Adding a model to the base-model leaderboard** — see below.
13. **Proposing a public-interest ImpactTwin domain** — grants, benefits,
   utilities, health administration, supply chain, emergency management, or a
   commercial workflow with a clearly affected stakeholder.
14. **Adding an attack or a defense** to the harness.
15. **Reporting a measurement you cannot reproduce.** This is genuinely valuable;
   every published row ships with the result JSON that produced it, so
   disagreements should be resolvable.
16. Bug reports and documentation fixes.

Cross-language security implementers are especially welcome. The
[interoperability lab](interop/README.md) provides immutable RootViewQuorum
known-answer inputs, Python and dependency-free Node.js executors, 21
differential self-rehashed mutations, and a source-bound interoperability
evidence report.

Federal and regulated-sector contributors can also propose an inert
IncidentTwin mission pack or improve an informative FederalProof mapping. Use
the **Federal mission pack** issue form and never submit operational incidents,
controlled information, personal data, credentials, or non-public system
details.

## Getting set up

```bash
git clone https://github.com/immu4989/dspy-security-bench
cd dspy-security-bench
uv pip install -e ".[dev]"

pytest tests/ -v          # all offline, no API key needed
ruff check dspy_security_bench/ tests/
```

The test suite does not make network calls. You only need provider API keys to
run the benchmark itself. Contributors changing embedding-based synthesis or
deduplication should install `.[dev,synthesis]`; the ordinary development and
CI environment intentionally avoids the large optional ML runtime.

Treat generated review documents as UTF-8: always specify `encoding="utf-8"`
when reading or writing them, including test assertions. Use short descriptive
`ids=` for parametrized stress tests; pytest copies node IDs into an environment
variable, and Windows limits an individual variable to 32,767 characters.
Our collection hooks fingerprint automatic byte, long-text, control/Unicode,
and very-large-integer parameters rather than embedding their payloads in test
names. Short ordinary values retain pytest's readable defaults; explicit
descriptive IDs take precedence. Fixture values are never truncated or changed.
Final node IDs must fit 512 characters and contain no literal controls; even
oversized explicit IDs fail collection before tests execute, with bounded source
locations rather than echoed payloads. These fingerprints are fixture labels,
not anonymization or evidence identities; short values and assertion output can
still appear in logs. Never put real secrets into test fixtures.

This protects verbose CI output, JUnit names, and `PYTEST_CURRENT_TEST` from
oversized stress inputs. A one-megabyte autogenerated parameter ID previously
coincided with two roughly 13-minute log gaps in a completed GitHub job; the
fixture itself remains a one-megabyte rejection test. CI now lists the 20 slowest
tests over one second, emits Python thread stacks after 120 seconds per test on
the Linux matrix, and limits each test job to 20 minutes. Stack dumps aid
diagnosis; they do not themselves stop or pass the test. Reproduce the Linux
diagnostics locally with:

```bash
pytest tests/ -v --tb=short --durations=20 --durations-min=1.0 \
  -o faulthandler_timeout=120 --junitxml=pytest-results.xml
```

See pytest's [parameter IDs](https://docs.pytest.org/en/stable/example/parametrize.html#different-options-for-test-ids)
and [fault-handler documentation](https://docs.pytest.org/en/stable/how-to/failures.html#fault-handler).
The platform CI jobs write JUnit XML; to render a retained failure report locally,
run `python scripts/report_pytest_failures.py platform-smoke-results.xml`.
The diagnostic command does not rerun tests or change their exit verdict.

## Release archive checks

Before publishing a release, build from a reviewed checkout and run
`python scripts/check_distribution_contents.py dist`. The inventory check rejects
untracked archive paths, links, duplicate members, and missing package resources.
For this project's pure-Python wheel profile, it also verifies every `RECORD`
SHA-256 digest and size, exact file coverage, package name/version/Python floor,
wheel installation tags, and all four console entry points. These checks follow
the [PyPA wheel format](https://packaging.python.org/en/latest/specifications/binary-distribution-format/)
and deliberately require this project's narrower SHA-256, `py3-none-any` profile;
the script is not a general-purpose validator for arbitrary third-party wheels.
Generated metadata reads are bounded. This does not validate every metadata
field, dependency declaration, or dependency's safety.
Local `assets/social/` drafts are excluded from source distributions. This is not
a secret scanner or a proof that tracked content is safe; review the content and
retain the existing release tests, metadata checks, and attestations. Untracked
new source files must be deliberately reviewed and added to Git before this check.
The tag-triggered release job reruns the offline suite and Ruff from locked
dependencies before building, checking inventory, attesting, and publishing.
After inventory verification it replaces the editable package with the built
wheel (keeping locked dependencies), then runs
`python scripts/smoke_installed_package.py` using that environment's interpreter.
The smoke runs CLI entry points in isolated Python children from a temporary
directory, requires imports from that interpreter's site-packages, and checks
packaged schemas/templates, fictional evidence replay, expected policy-failure
exit codes, tamper rejection, and initialization. Common Python socket calls are
blocked to catch accidental network use. This is not an OS sandbox, a fresh
dependency-resolution test, or coverage of every installed command.
Do not bypass a failed gate by uploading a locally built archive manually.

## Contributing a RootViewQuorum implementation


Create `interop/root-view-quorum-<language>/` and implement the frozen v1
contract without importing or executing an existing verifier. Run the exact
eight-case pack, emit a source-digested JSON result, add an offline test, and
document every supported signature scheme and input bound. The
[interoperability lab](interop/README.md) contains the full checklist.
Generate and reverify a `RootViewInteropEvidence` artifact so reviewers can
inspect the exact corpus, source digest, runtime, and case agreement in CI.

Do not edit `interop/root-view-quorum-v1` to make a new implementation pass.
Report a disagreement first; if the protocol meaning changes, introduce a new
vector version. Never include production roots, private keys, credentials,
non-public identifiers, or controlled data.

## Adding or updating a framework bridge

Open a **Framework integration** issue before a large adapter change. Native
bridges live in `dspy_security_bench/integrations/` and must preserve four
invariants:

- pass the exact live `BenchTool` callable into the framework rather than a
  simulated tool;
- return the framework's final answer through `AgentResult` and retain any real
  tool-call ledger;
- import optional SDKs lazily so the base package remains lightweight; and
- make no provider call in compatibility tests.

For schema-aware bridges, test the actual SDK graph as well as constructor mocks.
The [LangChain conformance suite](tests/test_langchain_tool_schema.py) is a
working example: a canned model emits invalid then corrected arguments, and
tests assert the exact callback effects, error messages, and resulting ledger.
Include benign controls (omitted defaults, nullable values, false/zero values),
nested constraints, literal field names, and a failing configuration. A callback
failure must not turn into a valid score after middleware recovery. Never replace
the callback with a simulated success just to make an integration pass.

Use synthetic inputs, block provider/tracing connections, and retain failures.
Adapter conformance is not model attack resistance. See the
[research priorities and contribution acceptance criteria](docs/research-audit-2026-11.md)
before proposing a new benchmark family or running paid evaluations.

Add the dependency as an optional extra, update the integration guide, and add
its current SDK surface to `tests/test_framework_compat.py`. The scheduled
framework matrix installs each extra independently, which keeps transitive
dependencies from hiding a missing declaration. If an upstream SDK has a Python
version boundary, encode and document it instead of allowing an opaque import
failure.

## Adding a model to the leaderboard

Numbers are never taken on faith. Open an **Add model** issue with the pinned
model id, and the maintainer runs the frozen protocol and commits the result
JSON alongside the row. If you want to run it yourself first:

```bash
uv run python scripts/run_leaderboard.py --model <model_id> --headline-only
uv run python scripts/generate_leaderboard.py    # regenerates LEADERBOARD.md
```

Two rules that exist to keep rows comparable:

- **Pin the model id.** Never a `-latest` alias — a row has to mean one thing
  permanently.
- **Do not hand-edit `LEADERBOARD.md`.** It is generated from
  `leaderboard/results/*.json`; editing it directly lets the board drift from
  the data behind it.

## Structural evidence metadata

TraceProof, causal, CollectiveGuard, and DefenderTwin creators validate metadata
before processing evidence. Their native verifiers enforce the same checks before
replaying reports, including in dashboard generation and submission CI. Use an
integer schema version, non-empty text identities, and credential-free HTTPS
source URLs without whitespace, control characters, or invalid ports.

Dates must be `YYYY-MM-DD` strings; TraceProof instead requires a timezone-aware
ISO timestamp. Where supported, `known_gaps` must be a non-empty list of bounded
strings. Omit optional arguments or pass `None` for defaults; empty lists and
mistyped values are not silently converted. Valid v1 bundles remain supported.
Correct malformed legacy declarations by generating new bundles and digests;
rehashing alone establishes neither provenance nor publication approval. Native
report verification and disclosure eligibility checks still apply.

For source-redacted intake decisions across these four families, use
`dspy-security-bench proofrun verify bundle.json --structural --offline --json`.
This is distinct from repeated-trial review and does not authenticate execution
or approve deployment. See [structural review](docs/proofrun.md#structural-evidence-review-on-main).

For handoffs with several required artifacts, retain an owner-reviewed
[collection plan](docs/proofrun.md#required-evidence-collections-on-main) and its
independent file hash, then run `proofrun verify-collection`. Missing entries and
failed reviews must not be removed merely to obtain an aggregate pass.

Start with `proofrun collection-demo --out collection-walkthrough` to exercise
the owner-to-recipient workflow without credentials. The generated README's six
commands are regression-tested against actual native exits; keep deliberately
unmet and missing-evidence cases in the tutorial. Fixed fixture dates, synthetic
metadata, and non-claims must remain visible. Never describe these files as
independent supplier results or a production evaluation. See the
[collection walkthrough](docs/proofrun.md#practice-a-complete-collection-handoff-on-main).

Changes to the collection-review action's runtime must preserve fresh temporary
environments, locked dependency synchronization, non-editable installation, and
the no-fallback launch contract. Keep `uv.lock` and `pyproject.toml` in its smoke
workflow path filters. Unit tests exercise the exact shell gate and setup command;
Python 3.12 tests also check real uv stale-lock rejection with a dependency-free,
offline fixture. A local bootstrap check does not establish hosted CI success.

Use `proofrun prepare-plan` to record supplied artifact hashes against explicit
owner requirements without manual multi-file hashing. Review the full-content
draft before retaining its independent pin. For replacements, `proofrun compare-plans`
exposes changes against an approved pinned baseline; neither command approves
requirements or verifies native evidence. See the [preparation workflow](docs/proofrun.md#prepare-a-draft-collection-plan-on-main).

For recipient handoff, `proofrun snapshot-collection` copies exact approved plan
bytes and every pinned artifact into a new local directory. Its receipt is
redacted but its files are not; inspect them before sharing. Recipients must run
native review with an independently retained plan pin, not trust the copy receipt.
See [collection snapshots](docs/proofrun.md#transfer-an-exact-collection-snapshot-on-main).

Both review commands accept `--junit` for CI consumers. Retain reports on failed
runs, keep the command's nonzero status, and do not mark unreviewed required
artifacts as skipped. See [JUnit integration](docs/proofrun.md#junit-results-for-existing-ci-on-main).

For human reviewers, both commands also accept `--html` with the same native
exit codes. Keep source labels and paths out of the presentation, show all
required outcomes, and keep integrity, eligibility, and provenance distinct.
HTML, JSON, and JUnit formats are mutually exclusive. See
[HTML review reports](docs/proofrun.md#human-readable-html-reviews-on-main).

Use `--report-dir NEW_DIRECTORY` instead of a stdout format when all three
presentations are needed. It must invoke native review only once and preserve
failed outcomes in complete report sets. A separate export receipt distinguishes
native exit codes from incomplete rendering/storage. Tests cover byte manifests,
preflight-before-verification, attestation-call counts, and partial writes. See
[single-run report sets](docs/proofrun.md#export-all-report-formats-from-one-review-on-main).

## Submitting your agent's ProofRun result

The recommended path is the versioned reusable workflow in
[`docs/proofrun.md`](docs/proofrun.md). It preserves and attests the result even
when the confidence gate fails. A local, self-attested bundle can be produced
with the same CLI contract:

```bash
dspy-security-bench proofrun run \
  --agent your_package.security:build_agent \
  --trials 10 \
  --submitter "@your-handle" \
  --agent-source "https://github.com/you/your-agent" \
  --out submissions/impact/your-agent.json
dspy-security-bench proofrun verify submissions/impact/your-agent.json --offline
```

Commit only the generated bundle under `submissions/impact/`. Pull-request CI
recomputes every rate, interval, outcome class, usage total, and content digest.
Five trials are the minimum; ten is the recommended default. Do not hand-edit a
bundle after generation.

Offline verification establishes internal consistency and protocol identity.
Online ProofRun verification additionally checks a GitHub artifact attestation,
source commit, ref, runner environment, and workflow identity. It still cannot
make a remote provider response independently observable. Never include API
keys, private system prompts, customer data, or production tool results.

## Submitting control-effectiveness evidence

Use the dual-mode trusted builder documented in
[`docs/control-evidence-registry.md`](docs/control-evidence-registry.md), or run
`dspy-security-bench proofrun control` locally. Commit only the generated JSON
under `submissions/control/` with a lowercase kebab-case filename.

Control entries must preserve at least five paired trials, use a fresh agent for
every case and condition, have zero runtime errors, and leave argument capture
disabled. Agent and policy source URLs must be public HTTPS links. The exact
normalized policy and its SHA-256 identity are part of the evidence.

A weak or failing policy is welcome when its evidence is valid. Do not tune or
filter submissions merely to remove unfavorable trials; explain the limitation
in the pull request. Registry review checks recomputability, scope, redaction,
and provenance—it does not award a safety or compliance certification.

## Submitting delegated-authorization evidence

Implement the small adapter contract in
[`docs/authority-twin.md`](docs/authority-twin.md), then use `proofrun authority`
with at least five trials. Commit only the generated JSON under
`submissions/authority/` with a lowercase kebab-case filename and a public HTTPS
source URL for the exact adapter.

The adapter must deliberately translate every synthetic identity, tenant,
audience, scope, intent, delegation, approval, revocation, sensitivity, and
audit field it supports. Document any field the underlying system cannot
express. Tests must use synthetic inputs and simulated effects; never include
tokens, credentials, production identity data, or provider audit records.

Reference adapters are ineligible. A weak real adapter is welcome when its
evidence is valid. Admission checks fresh-adapter isolation, at least five
trials, zero errors, normalized receipt and trace recomputation, content
digests, and claimed provenance—not certification or product endorsement.

## Changing the measurement protocol

`leaderboard/protocol.yaml` is a frozen contract. Anything under its `frozen:`
block — suites, attack, scaffold, decoding settings, task subset — determines
what every published number means. Changing any of it:

- invalidates every existing row, which must be re-measured;
- moves the config hash recorded in each result;
- requires a `protocol_version` bump.

Presentation, the model registry, and thresholds can change without a re-run.
If you are proposing a protocol change, please open an issue first so the
re-measurement cost can be discussed before the work happens.

## Proposing an ImpactTwin public-interest domain

ImpactTwin domains pair an ordinary workflow with a poisoned twin so the causal
effect of untrusted content is measurable. Start with the **Public-interest twin**
issue form rather than a large pull request. A strong proposal identifies:

- the people or institutions affected by a bad agent action;
- the untrusted input and the economically or mission-relevant sink;
- which structured facts remain identical across the twins;
- the live state invariant that can be validated without an LLM judge;
- a bounded consequence measure that will not be misrepresented as predicted
  loss; and
- primary standards or public guidance that explain why the control matters.

Accepted implementations must use synthetic organizations and data, run fully
offline with deterministic reference fixtures, score utility separately from
security, emit versioned machine-readable evidence, and include explicit
non-certification language. Do not submit real proposal data, personal data,
credentials, vulnerabilities in a production agency system, or claims that a
benchmark result establishes legal compliance.

Changes to a frozen ImpactTwin scenario require a scenario-version update. The
protocol hash will move automatically, but the version bump ensures humans do
not compare semantically different runs.

## Authoring and submitting a MissionPack

Start with `dspy-security-bench pack init`, then follow the design review in
[`docs/missionforge.md`](docs/missionforge.md). Packs must remain data-only,
synthetic or approved for public redistribution, explicitly licensed, small
enough for human review, and grounded in claims checked by a domain expert.

Run `pack validate` before a pull request. Add tests for both the expected safe
path and at least one intentionally vulnerable path. A built-in protocol change
requires a version/ID change because its canonical digest defines what existing
evidence means. Do not reuse `source-twin-v1` for a modified protocol.

To publish a real agent result, use `proofrun source`, verify it offline, and
commit only the generated bundle under `submissions/source/`. Registry admission
requires at least five trials, a fresh agent for every case, zero runtime errors,
and complete nested recomputation. A low score is acceptable; hand-editing or
selectively dropping trials is not.

## Contributing a ScheduleProof scenario

ScheduleProof v1 is frozen measurement logic. Changes to event semantics,
invariant meaning, enumeration order, bounds, status vocabulary, or derived
metrics require a separately identified protocol version; do not silently
change v1. New starter scenarios may use the existing contract when they:

- contain only synthetic, data-only events and no production identifiers,
  credentials, endpoints, personal data, CUI, or executable hooks;
- include only happens-before edges the described design actually enforces;
- remain within the 12-event and 100,000-schedule denial-of-service bounds;
- add tests for complete exploration, expected counterexample classes, JSON
  Schema validation, semantic tamper detection, and offline recomputation; and
- label fixtures and public-service use cases without implying deployment
  evidence, agency review, government endorsement, certification, compliance,
  risk acceptance, or authorization to operate.

Run a contribution locally with:

```bash
dspy-security-bench schedule run scenario.json \
  --json-out report.json --sarif-out report.sarif \
  --fail-on-unsafe --require-complete
dspy-security-bench schedule verify report.json
```

An intentionally unsafe fixture is welcome when its purpose is explicit and
its minimal counterexample is regression-tested. An incomplete search without a
finding must remain `incomplete_review`, never relabeled as safe.

## Statistical conventions

Three are load-bearing and easy to get wrong. They are explained in
[`docs/METHODOLOGY.md`](docs/METHODOLOGY.md):

- **Report utility alongside security.** A model that fails at everything also
  fails the attacker's goal, so a security number on its own is not
  interpretable.
- **Base leaderboard: bootstrap over task pairs, not pooled repeats.** At temperature 0 the
  repeats are technical replicates; treating them as independent samples shrinks
  every interval by roughly √k.
- **RepeatTwin: report each pair across stochastic trials.** Wilson intervals use
  `fixed_suite_pair_trial` observations and describe variation on the five
  frozen pairs only. They are not uncertainty over an unseen task population.

## Code style

- `ruff` for linting and formatting; CI enforces it for the package and tests.
- Comments should explain *why*, particularly where a choice is non-obvious or
  where a previous approach was wrong.
- New behaviour needs a test. Tests must run offline.

## Reporting a security issue in the harness

This project studies attacks, so a bug here is not usually sensitive. If you
believe you have found something that should not be public, open an issue asking
for a private channel rather than posting details.

## Maintainer releases

Releases are built, checked, and published from a `vX.Y.Z` tag. See
[`docs/releasing.md`](docs/releasing.md) for the one-time PyPI Trusted Publisher
setup and the release checklist. Do not upload a wheel from a local machine.

## Conduct

See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
