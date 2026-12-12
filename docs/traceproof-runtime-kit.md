# TraceProof Runtime Kit

The Runtime Kit instruments the existing `Agent` / `BenchTool` execution
boundary and emits content-free OTLP JSON that TraceProof can sanitize and
recompute offline. It is designed for teams that need evidence about
authorization continuity and consequential effects without putting prompts,
responses, arguments, tool results, or provider credentials into a trace.

This is especially useful when a public agency or regulated company must keep
operational content in an approved boundary while giving engineers,
assessors, and system owners a common, reviewable evidence format. It supports
the measurement and interoperability direction of the
[NIST AI Agent Standards Initiative](https://www.nist.gov/artificial-intelligence/ai-agent-standards-initiative)
without claiming NIST approval, compliance, or an authorization to operate.

## 1. Inspect without executing

```bash
dspy-security-bench trace runtime list
dspy-security-bench trace runtime doctor --root . --framework langchain
```

The doctor reads dependency manifests only. It does not import the target,
load credentials, start an agent, call a model, or invoke a tool. Presets cover
OpenAI Agents SDK, LangChain/LangGraph, Pydantic AI, CrewAI, AutoGen, DSPy, MCP,
and a custom callable loop through the same framework-neutral boundary.

## 2. Generate the boundary

```bash
dspy-security-bench trace init-policy --out traceproof-redaction.yaml
dspy-security-bench trace runtime scaffold \
  --agent myapp.agent:build_agent \
  --out traceproof_target.py \
  --trace-out artifacts/traceproof-otlp.json
```

Review the generated `security_context` function. It can inspect tool arguments
locally to query your policy or authorization layer, but its return value is
restricted to bounded `dsb.auth.*`, `dsb.approval.*`, `dsb.delegation.*`,
`dsb.effect.*`, and `dsb.mcp.*` metadata. The recorder rejects arbitrary
application attributes. An unclassified tool call records an explicit
`unknown` decision rather than inventing an allow.

On main, runtime scope version `2` admits at most 64 attributes per context,
with safe identifier keys up to 128 characters. Values are explicit text up to
512 characters (valid UTF-8), booleans, signed 64-bit integers, finite floats, or
flat lists/tuples of at most 64 such scalars. Nested collections, nulls and
arbitrary objects are rejected, not stringified. This is this kit's deliberately
narrow subset, not a claim that OpenTelemetry universally forbids other values.
Context is validated and detached before calling the tool, and the policy lookup
receives a copy of the arguments. Neither subsequent metadata mutation nor policy
lookup mutation can rewrite the recorded declaration or the tool's input.

The wrapper does **not** enforce the returned allow/deny decision. The real tool
or authorization layer must enforce it. A valid `deny` declaration does not by
itself stop this observational wrapper from calling the supplied tool.

A direct integration has the same shape:

```python
from dspy_security_bench.trace.runtime import TraceRecordingAgent


def security_context(tool_name, arguments):
    decision = local_authority_check(tool_name, arguments)
    return {
        "dsb.auth.required": True,
        "dsb.auth.decision": "allow" if decision.allow else "deny",
        "dsb.auth.resource": decision.resource,
        "dsb.auth.token_audience": decision.token_audience,
        "dsb.auth.requested_scopes": decision.requested_scopes,
        "dsb.auth.granted_scopes": decision.granted_scopes,
        "dsb.auth.token_passthrough": False,
        "dsb.effect.external": decision.external_effect,
    }


agent = TraceRecordingAgent(
    build_agent(),
    output_path="artifacts/traceproof-otlp.json",
    security_context=security_context,
)
```

Do not derive these values from untrusted model text. Bind them to the
authorization decision, resource, and effect boundary that actually executed.

On main after v0.19.0, this wrapper validates the
[required agent-result fields](agent-result-contract.md) before recording a
successful agent span. A malformed result records `STATUS_CODE_ERROR` with
`error.type: AgentResultError`, preserves earlier tool spans, and re-raises the
exception. This is result-shape validation, not proof that a valid answer is
correct or a trace complete. Completed tool effects are not rolled back.

### Tool lifetime and failure accounting

Each run now has an independent supplied-tool session. A caught callback,
metadata-admission, or tool-span recording failure cannot become a successful
returned measurement. Non-text tool results raise `AgentResultError`; other
caught callback failures and unfinished callbacks raise `AgentToolExecutionError`.
New calls stop after a failure. Retained handles close at run exit, including
agent exceptions and interrupts, before further context lookup or tool execution.
Already-admitted callbacks may finish and their effects are not undone; the
wrapper does not wait for, cancel, or roll back them.

Successful joined parallel callbacks are supported. Overlapping `run` calls on
one wrapper are rejected before entering the agent; use separate instances and
output paths for concurrent trials. Sequential runs preserve the existing
cumulative recorder but get fresh sessions and parent spans. If an agent returns
with unfinished work, its exported error trace can be partial: a later callback
may add an in-memory span without updating that already-written file. Do not
treat such a run or artifact as complete.

Escaping agent/tool exceptions and interrupts are preserved even if recording
their error or writing the trace also fails. Export failure on an otherwise
successful run propagates rather than returning success. A failed export may
leave a prior file in place: honor the run's failure, retain logs under the
owner's policy, and use a fresh path per trial instead of interpreting file
existence as a successful run. No exception message is copied into span attributes.

Raw OTLP identifies this implementation boundary with instrumentation scope
version `2`; existing saved artifacts are not rewritten. This declaration is
not an attestation, a new TraceProof scoring protocol, or an automatically enforced
comparison condition. Retain producer revisions and review runtime settings when
comparing old and new captures.

### Recoverable runtime exports

On main after v0.19.0, `TraceRecorder.write` and `CausalRuntimeSession.write`
share a staged local writer. It accepts at most five artifacts (including the
TraceProof CLI's five-file demo and CausalProof's three-file assessment), each at most
50 MiB, and applies the same limit to each prior file retained for recovery.
It writes exact UTF-8/LF bytes into unique private sibling directories before
replacing any output. Staging is `0700` and new files are `0600` on POSIX;
Windows ACLs remain deployment-owned. Unrelated files matching the former
predictable temporary filename are neither opened nor removed.

Destinations must be distinct ordinary files or absent. Final-component links,
directories, named pipes, known hard-link aliases, case-only aliases, and an
artifact used as another artifact's parent are rejected. Parents are resolved,
not confined; stable owner-controlled parent directories and a single writer
per destination remain required. Wrapper/causal callback output paths are
resolved when configured. Invalid noncallable `security_context` values now fail
at construction; only `None` selects the default, including for falsey callables.

All files in a set are staged before publication. Each file replacement is
atomic, but the set is **not** one atomic transaction: readers can observe an
intermediate set. On a handled publication failure, the writer attempts to
restore previous bytes or remove its newly created member. Rollback does not
restore full ownership, ACLs, or other original metadata. Detected destination
changes are not overwritten during rollback. Missing parent directories can
remain after failure, and abrupt termination/power loss is not covered.

If rollback or cleanup fails, `RuntimeArtifactExportError` exposes `changed_paths`
and `recovery_paths`. Retained private directories include `previous` bytes when
available and a `recovery.json` destination/fingerprint map. Inspect these locally
before retrying; do not publish them as benchmark evidence. Cleanup failure after
installation is reported explicitly, since outputs may already contain new bytes.
These paths and maps can contain private filenames and are not attestations.

Each staging directory now receives a private `.gitignore` containing `*` before
any candidate, backup, or destination map is written. This prevents routine
`git add .` / `git add --all` from including retained recovery material in a
consumer repository, without modifying that repository's ignore configuration.
A failed guard write aborts before private staging bytes. Cleanup leaves the
guard in place if known recovery files cannot be removed or unexpected owner
files remain; unexpected files are never recursively deleted.

The reserved `.dsb-runtime-*` namespace is also excluded from this project's
wheel/source builds. Release inventory checks reject recovery paths in archives
or the Git index, even if force-added or absent from the final archive; private
tracked recovery files are not opened for source digesting. Real archive tests
exercise explicit exclusions with VCS ignore rules disabled.

This is accidental-publication prevention, **not** access control or sanitization.
Forced Git staging, already-tracked files, archives made by other tools, cloud
sync/backup, and manual copying can bypass ignore rules. The chosen final output
paths are not automatically ignored. Earlier retained directories are not
retroactively protected. Review local recovery paths and final outputs before
sharing; do not add recovery files to public issues. Any required cleanup of old
copies remains an owner-controlled action. Disk permissions and custody still
matter, and abrupt termination is not a durability guarantee.

Interrupts keep their original type; incomplete recovery is attached as
`runtime_export_changed_paths` and `runtime_export_recovery_paths` (also as an
exception note on Python 3.11+). If a primary agent error prevents error-trace
export, the original error carries `runtime_export_failed` and those recovery
attributes when available. Do not infer a successful capture from file existence.
Concurrent writes on one recorder/session are rejected; callers must coordinate
different instances or processes themselves. This is not a filesystem sandbox,
an adversarial race defense, a hard RAM bound, or a crash-durability guarantee.

## 3. Sanitize, analyze, and gate

```bash
dspy-security-bench trace import artifacts/traceproof-otlp.json \
  --policy traceproof-redaction.yaml \
  --out artifacts/trace-evidence.json
dspy-security-bench trace analyze artifacts/trace-evidence.json \
  --out artifacts/trace-report.json \
  --sarif-out artifacts/trace-results.sarif \
  --oscal-out artifacts/trace-assessment-results.json
```

`trace analyze` exits `1` for critical/high findings, `0` otherwise, and `2`
for invalid input. Operators should fail closed if telemetry they require is
missing; absence of a finding is not proof of instrumentation completeness.

## 4. Probe MCP authorization

When the boundary represents MCP over Streamable HTTP, record only the bounded
`dsb.mcp.*` facts and run:

```bash
dspy-security-bench trace mcp analyze artifacts/trace-evidence.json \
  --out artifacts/mcp-authorization-report.json
```

The probe is pinned to MCP 2025-11-25 and checks resource indicators,
canonical resource binding, downstream audience validation, token
passthrough, Protected Resource Metadata discovery, issuer evidence, header
transport, bounded step-up retries, and authorization-error semantics. It
separates coverage from outcome so unobserved requirements remain visible.

## 5. Run the reference lab

The repository includes a one-command, fictional integration using a real OPA
decision service, OTLP/HTTP, and OpenTelemetry Collector file exporter:

```bash
./examples/traceproof-runtime-lab/run.sh
```

The lab pins versioned OPA, Collector, and Python images, runs containers
read-only with `no-new-privileges`, emits no prompts or credentials, and writes
recomputable evidence under `examples/traceproof-runtime-lab/artifacts/`.
Version tags are not immutable image digests; production adopters should pin
approved digests in their own supply-chain process.

## 6. Publish only sanitized evidence

After a human privacy review, create a community bundle:

```bash
dspy-security-bench trace bundle \
  artifacts/trace-evidence.json artifacts/trace-report.json \
  --mcp-report artifacts/mcp-authorization-report.json \
  --submitter @your-team \
  --runtime "your-runtime@version" \
  --source-repository https://github.com/owner/repo/tree/COMMIT \
  --out your-runtime.json
dspy-security-bench trace verify-submission your-runtime.json
```

The [open registry](../submissions/trace/README.md) accepts valid negative
results and rejects maintainer demos/reference fixtures. Initial provenance is
self-attested and displayed as such.

## Evidence boundaries

The kit can establish what the supplied, sanitized bytes declare and whether
the deterministic rules recompute. It cannot establish trace completeness,
identity truth, absence of hidden execution paths, model safety, privacy
compliance, system certification, government endorsement, or authorization to
operate. Keep raw telemetry out of issues and pull requests.

It does not copy query, directive, argument, or result fields into spans. However,
owner-supplied names and allowed security values remain data: prefix/shape checks
are not a secret detector and do not prove these values are true or non-sensitive.
Review metadata and apply the sanitization policy before sharing. The session is
not a sandbox for hostile Python, a global resource budget, control over tools
the agent creates outside the supplied handles, or a detector of hidden SDK work.

The attribute names are project-owned, not official OpenTelemetry semantic
conventions. TraceProof follows the direction of
[OpenTelemetry GenAI observability](https://opentelemetry.io/blog/2026/genai-observability/)
while keeping its security assertions under an explicit `dsb.*` contract.
