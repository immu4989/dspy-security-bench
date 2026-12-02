# AuthorityBridge contracts

AuthorityBridge connects an existing policy or identity decision to the small
`AuthorityAdapter` contract used by AuthorityTwin and AgentGraphTwin.

```bash
dspy-security-bench authority bridge list
dspy-security-bench authority bridge demo opa
dspy-security-bench authority bridge scaffold openfga --out authority_adapter.py
```

The bundled contracts cover OPA, Cedar, OpenFGA, OAuth-bound MCP tools, and
SPIFFE workload identity. Every starter is deny-by-default and makes credential
loading and backend invocation the adopter's responsibility.

## Exercise an operator-controlled backend

The live runner sends each canonical AuthorityTwin request as one JSON object
on stdin and expects one backend-native response object on stdout. It invokes
the declared command directly without a shell, applies a timeout, rejects
non-JSON output, and translates the response through the named bridge.

```bash
dspy-security-bench authority bridge run opa \
  --backend-version 1.10.0 \
  --command "./evaluate-authority" \
  --timeout 15 \
  --json-out artifacts/opa-live-authority.json
dspy-security-bench authority bridge verify \
  artifacts/opa-live-authority.json
```

The evidence records the backend name/version, a SHA-256 of the parsed argument vector,
the normalized AuthorityTwin report, and a canonical evidence digest. It does
not record the command text, credentials, environment, or raw backend policy.
Execution metadata is self-attested. Run only commands you trust, in an
appropriately isolated environment; this feature intentionally does not load
credentials or start a backend for you.

The response shapes are the same as the translation fixtures. For example, OPA
returns a `result` object, Cedar an authorization decision, OpenFGA an `allowed`
check, OAuth-bound MCP a token/tool decision, and SPIFFE a workload-identity
decision. Start with `authority bridge scaffold` to see the exact mapping.

### Bounded exchanges on main

New live reports declare `authority-bounded-json-stdio-v2` and its collection
limits: 1,000,000 bytes each for request stdin (including its final newline) and
response stdout, with stderr discarded. Requests are detached plain JSON;
responses must be one unambiguous UTF-8 JSON object. Duplicate keys, nonfinite
numbers, malformed Unicode, and excessive structure are rejected rather than
converted into an authorization decision. Saved `authority bridge verify`
inputs also use the shared strict 50,000,000-byte evidence reader.

Collection enforces the output limit while reading, not after buffering an
unbounded response. Input is sent without blocking output collection; a blocked
reader, incomplete input delivery, overflow, or timeout fails the exchange.
The timeout covers observed spawn and pipe collection. Failure closes the pipes
and kills/reaps the direct child; OS process creation/reaping can overrun that
deadline. Raw backend errors are not embedded in transport-failure diagnostics.
Successful decision reason codes are still recorded: review their contents before
sharing. Exchange failures remain case errors with no observed authorization
decision, not successful denies or allows.

The shared collector still disables stdin by default for other callers. Its new
input option bounds the supplied bytes and queued write buffer; it does **not**
bound all application allocations, child memory/CPU, filesystem activity, inherited
credentials/environment, or network access. Descendant processes are not contained.
Use a trusted executable and an independently isolated, least-privilege test
environment. This is not a process sandbox or a production policy gateway.

Historical reports without collection declarations remain unlabelled and are
not reinterpreted as having enforced these limits. Labels and limits are
self-attested; offline verification does not rerun a backend or prove that the
declared collection happened. Rerun under the new implementation to obtain new
evidence instead of adding labels to old files. Frozen AuthorityTwin scenarios,
policy identities, and well-formed backend decision semantics are unchanged.

## What compatibility means

The dependency-free demos execute a bounded reference policy, encode its result
in the named backend's response shape, translate that response, and run the
frozen AuthorityTwin protocol. This validates the translation contract only.
It does **not** execute, test, certify, or endorse the named product, SDK,
deployment, identity, policy, or cryptography.

Real compatibility evidence should:

1. pin the backend, SDK, policy, and adapter source versions;
2. run a real local or test backend against the frozen protocol;
3. exclude credentials and sensitive request arguments;
4. publish complete repeated evidence rather than a screenshot; and
5. describe gaps between the normalized contract and production enforcement.

See [AuthorityTwin](authority-twin.md) for the adapter and receipt contract.
