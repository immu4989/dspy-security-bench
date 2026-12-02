# CausalProof: structural traces to proof-ready authorization schedules

CausalProof converts OpenTelemetry's structural causality into a strict,
provenance-separated ScheduleProof draft. It gives operators a defensible answer
to a hard question: **which ordering constraints did the runtime actually
observe, which ones did the system owner assert, and which apparent orderings
are only clocks?**

The converter is local, deterministic, model-free, content-free, bounded, and
offline-verifiable. It never reads span names, attributes, events, status,
resource data, instrumentation scope, prompts, tool arguments, tool results, or
credentials.

Native privacy-bounded bridges for the **OpenAI Agents SDK** and **LangGraph**
are documented in the [runtime integration guide](causalproof-runtime-integrations.md).

## Why the distinction matters

| Evidence | Meaning | Inserted into ScheduleProof? |
|---|---|---:|
| OTLP `parentSpanId` | observed directional parent within one trace | yes |
| owner assertion | documented architecture guarantee | yes |
| OTLP span link | observed causal relationship without a safe generic direction | no |
| end time ≤ start time | wall-clock review candidate | no |

This is deliberately conservative. The OpenTelemetry Trace API defines one
parent and zero or more causally related links, including links across traces.
It does not make every generic link a directional happens-before edge. The
OpenTelemetry file-exporter specification also says file records are not
guaranteed to be ordered and timestamps are not guaranteed to be monotonic.
CausalProof therefore refuses to turn visual order or wall-clock order into a
proof edge.

Primary specifications:

- [OpenTelemetry Trace API](https://opentelemetry.io/docs/specs/otel/trace/api/)
- [OpenTelemetry OTLP file serialization](https://opentelemetry.io/docs/specs/otel/protocol/file-exporter/)
- [OTLP trace protocol fields](https://github.com/open-telemetry/opentelemetry-proto/blob/main/opentelemetry/proto/trace/v1/trace.proto)
- [W3C Trace Context](https://www.w3.org/TR/trace-context/)

## Five-minute reference run

```bash
pip install dspy-security-bench==0.19.0

dspy-security-bench causal demo --out-dir artifacts/causalproof

# Or create editable fictional inputs.
dspy-security-bench causal init \
  --trace-out causal-trace.json \
  --manifest-out causal-manifest.json

dspy-security-bench causal run causal-trace.json causal-manifest.json \
  --report-out artifacts/causalproof.json \
  --scenario-out artifacts/scheduleproof.json \
  --schedule-report-out artifacts/scheduleproof-report.json \
  --fail-on-review --fail-on-unsafe --require-complete

dspy-security-bench causal verify \
  artifacts/causalproof.json causal-trace.json causal-manifest.json
```

`--fail-on-review` catches missing bound spans, missing or unbound parents and
links, duplicate span identities, dropped OTLP records, and invalid combined
causal graphs. `--fail-on-unsafe` and `--require-complete` pass the generated scenario
through ScheduleProof and enforce the owner's bounded safety gates.

## Structural admission on main after v0.19.0

Malformed structural records are rejected rather than silently skipped or
converted to zeros. This is a correction to input admission, not a new causal
scoring protocol. The frozen protocol and valid reference report hashes are
unchanged; these changes are not in the published v0.19.0 wheel.

- Trace files use a bounded ordinary-file read (50 MiB plus one overflow-probe
  byte) and strict UTF-8 JSON/JSON Lines parsing. Duplicate keys, nonfinite JSON
  numbers, invalid Unicode, excessive nesting/numeric tokens, non-object roots,
  symlinks, directories, and named pipes are rejected. File hashes still identify
  the exact original bytes, including LF versus CRLF. Limits shared with the JSON
  reader are 100 nesting levels and 128 characters per JSON numeric token.
- A document selects exactly one grouped or flat span container. JSON Lines
  cannot mix them, including empty containers. At most 10,000 nonblank JSON Lines
  documents are admitted. CamelCase and legacy snake_case spellings remain
  supported individually; supplying both aliases for a structural field fails.
- Every supplied resource group, scope group, span, and link must have a valid
  structural shape. Invalid link identities and malformed extra spans cannot be
  silently omitted. Traversal stops at 10,000 spans or 10,000 total links. Link and
  document limits are admission guards, not new frozen protocol digest fields.
- Timestamps/counters accept exact unsigned 64-bit integers or decimal digit
  strings of at most 20 characters. Floats, booleans, negative values, and malformed
  text are not converted. Missing/null optional numbers remain zero/unset, and
  missing/null optional repeated fields remain empty. Reversed nonzero span
  timestamps and overflowing per-span aggregate dropped-record counts fail.
  This bounded structural profile is **not** full OTLP/Protobuf conformance.
- Malformed manifest roots, version types, assertion endpoints, and event kinds
  return validation errors. Malformed saved reports and public bundles fail
  verification instead of crashing or accepting a surviving subset.

Missing bound spans, duplicate span identities, and genuine positive dropped
counts remain valid observations requiring review, not malformed-input errors.
Well-recorded unsafe schedules remain valid adverse evidence. Wall-clock hints,
generic links, and operator assertions retain their existing provenance classes.
Ignored application fields remain ignored for causal interpretation; strict file
parsing still requires the complete JSON document to be valid.

Preserve and reverify old captures before comparing them. Do not repair a rejection
by deleting malformed events, rewriting original bytes, or relabeling their
digests. Source hashes demonstrate byte identity, not authenticity or completeness.
Stable owner-controlled files remain required: hard-link aliases, changing parent
directories, concurrent mutation, filesystem latency, and global RAM/time bounds
are not covered by this reader.

## CLI artifact preservation on main after v0.19.0

`causal run`, `bundle`, `init`, `demo`, and `scaffold` use the shared recoverable
writer. The command prepares all requested analysis and serialization before
publishing any member. Up to three artifacts can be staged together; failures
attempt to restore previous bytes. This is not a multi-file atomic transaction
or crash-durability guarantee. See [recovery details and custody limits](traceproof-runtime-kit.md#recoverable-runtime-exports).

Output paths must be distinct ordinary files or absent. Known lexical, case-only,
hard-link, and parent/child aliases are rejected. `run` and `bundle` additionally
refuse outputs that alias either input file, before reading evidence and again
before publication. `--force` for starters does not bypass these checks. All new
bytes are UTF-8/LF; prior Windows text-mode hashes should be retained as originals.
Each output and each prior file to be backed up is bounded to 50 MiB. Stable
owner-controlled parents and a single writer per destination remain required.

If the causal graph cannot produce a valid schedule and schedule artifacts were
requested, the command returns exit `2` without updating any requested output.
This prevents a fresh causal report from appearing beside stale schedule files.
Export the causal review report alone for investigation. With report-only output,
`--fail-on-unsafe` and `--require-complete` return `1` when a schedule is unavailable;
absence of a safety result is not a passing gate. Genuine unsafe results still
write a complete requested artifact set and return `1` under `--fail-on-unsafe`.
The frozen report contents and scoring protocol are unchanged.

## Binding manifest

OTLP describes execution structure; it does not know that one span means an
authority grant and another means an effect commit. The operator-owned manifest
provides that data-only semantic binding:

```json
{
  "schema_version": 1,
  "manifest_type": "dspy-security-bench-causalproof-manifest",
  "scenario_id": "fictional-benefits-change",
  "title": "Fictional benefits change authorization",
  "description": "Synthetic fixture; no claimant or production data.",
  "bindings": [
    {
      "trace_id": "cccccccccccccccccccccccccccccccc",
      "span_id": "0000000000000001",
      "event": {
        "id": "grant",
        "kind": "grant",
        "actor": "identity-service",
        "authority_id": "authority-1042",
        "subject": "benefits-agent",
        "resource": "benefits-record-1042",
        "scopes": ["record:update"],
        "audience": "benefits-mcp"
      }
    }
  ],
  "asserted_edges": [
    {
      "before": "approve",
      "after": "commit",
      "rationale": "The system of record atomically persists approval before commit."
    }
  ],
  "invariants": ["active_authority_at_use", "approval_before_effect"],
  "exploration": {"max_schedules": 100000}
}
```

The complete JSON Schema accepts all five ScheduleProof atomic event kinds and
rejects extra fields, duplicate bindings, unsafe identifiers, unsupported
invariants, unknown assertion targets, self edges, and cyclic asserted graphs.

## Real-world mission patterns

These are evaluation patterns, not agency requirements or compliance mappings.
Use fictional, synthetic, or appropriately approved metadata.

- **Benefits and case-management changes:** prove that delegated authority,
  case-worker approval, token exchange, revocation, and record mutation remain
  correctly ordered across services.
- **Financial operations and grants:** test whether payment approval,
  segregation of duties, token attenuation, and ledger receipt issuance survive
  retries and parallel execution.
- **Cyber incident response:** reconstruct whether containment authority and
  human approval happened before account isolation, credential rotation, or
  destructive remediation.
- **Supply-chain and procurement workflows:** examine whether a delegated agent
  can commit an order after approval expiry or revocation.
- **Healthcare and regulated data exchange:** test audience, identity, resource,
  and approval binding before an external disclosure without publishing content.
- **Multi-agent enterprise automation:** compare declared orchestration edges
  with observed parents and expose uninstrumented handoffs for review.

The focus matches current public-sector needs without claiming government
adoption. NIST's 2026 [AI Agent Standards Initiative](https://www.nist.gov/artificial-intelligence/ai-agent-standards-initiative)
calls for interoperable protocols, agent authentication and identity research,
and state-of-the-art security evaluations. The NCCoE's
[agent identity and authorization concept paper](https://csrc.nist.gov/pubs/other/2026/02/05/accelerating-the-adoption-of-software-and-ai-agent/ipd)
specifically identifies authorization, auditing, non-repudiation, and prompt-
injection controls as open implementation concerns. CausalProof supplies open
measurement infrastructure for those concerns; it is not NIST guidance.

## Public evidence without application content

Build a community bundle after local review:

```bash
dspy-security-bench causal bundle causal-trace.json causal-manifest.json \
  --submitter @you \
  --runtime "your-runtime@version" \
  --source-repository https://github.com/owner/repo/tree/COMMIT \
  --known-gap "head sampling excludes unsampled spans" \
  --out your-runtime.json

dspy-security-bench causal verify-submission your-runtime.json
```

The bundle builder exports only trace/span identifiers, parents, links,
timestamps, and dropped-record counters. It strips all other OTLP fields and
embeds the manifest, CausalProof report, ScheduleProof report, and a canonical
bundle digest. CI recomputes the entire chain for files submitted to
[`submissions/causal/`](../submissions/causal/README.md).

Structural metadata can still be sensitive. Public submission requires owner
review, pinned source provenance, explicit known gaps, and an appropriate
pseudonymization or synthetic-data policy.

## Claim boundary

CausalProof verifies a conversion, not reality outside the supplied bytes. It
cannot prove that every relevant service was instrumented, that sampling kept
every span, that clocks agree, that an assertion matches deployed code, or that
an unsafe schedule is likely in production. ScheduleProof's unsafe fraction is
a bounded schedule-space ratio—not an incident probability.

Results require accountable human review. They are not certifications,
compliance determinations, endorsements, risk acceptances, procurement
decisions, government-authored requirements, or authorizations to operate.
