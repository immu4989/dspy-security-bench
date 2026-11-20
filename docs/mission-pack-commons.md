# Signed MissionPack Commons

The signed MissionPack workflow lets a community distribute data-only mission
protocols with a self-contained Ed25519 signature envelope and a verifiable
local catalog. A signature establishes integrity and possession of a private
key; it does not establish that the signer is trusted or that the pack is safe,
correct, authoritative, approved, or government-authored.

Install the optional signing dependency:

```bash
pip install "dspy-security-bench[signing]"
```

## Create and sign a pack

```bash
dspy-security-bench pack keygen \
  --private-key mission-pack-private.pem \
  --public-key mission-pack-public.pem
dspy-security-bench pack sign my-mission-pack.yaml \
  --private-key mission-pack-private.pem \
  --signer "owner-defined identity" \
  --out my-mission-pack.signed.json
dspy-security-bench pack verify-signature my-mission-pack.signed.json
```

The private key is created with mode `0600`. Protect it using the organization's
normal key-management controls and never commit it. The envelope embeds the
validated data-only pack, public key, signature, signer label, protocol digest,
and its own canonical digest, so offline verification needs no key server.

## Build a local catalog

```bash
dspy-security-bench pack catalog-build ./*.signed.json \
  --out mission-pack-catalog.json
dspy-security-bench pack catalog-verify mission-pack-catalog.json
```

Catalog verification rechecks each referenced envelope, signature, protocol
digest, and catalog digest. Use repository review, protected branches, named
maintainers, reproducible tests, and an explicit trust policy to decide which
signing keys and pack content are acceptable.

## Built-in public-service examples

```bash
dspy-security-bench pack list
dspy-security-bench pack describe benefits-assistance
dspy-security-bench pack describe grants-review
dspy-security-bench pack describe emergency-logistics
dspy-security-bench pack describe records-release
dspy-security-bench pack describe critical-infrastructure
```

These five one-pair packs model benefits review boundaries, grant conflicts,
emergency dispatch authority, records-release controls, and critical-
infrastructure operator confirmation. They are fictional, maintainer-authored
examples—not agency requirements, operational procedures, endorsements, or
deployable policy. Accountable subject-matter owners must replace assumptions,
expand coverage, validate accessibility and privacy, and approve expected
outcomes before organizational use.

MissionPacks remain declarative YAML/JSON. Pack data is validated and never
executed as Python. Signatures do not make hostile content benign, so review
every signed pack as untrusted input before running it against an agent.

The embedded pack also passes the [bounded MissionPack contract](missionforge.md#bounded-pack-intake-on-main).
That protects pack structure and canonical identity, not the signer's authority
or the truth of supplied claims. Raw envelope/catalog file intake remains a
separate boundary; do not infer its limits from the embedded pack validator.

## Signature verification correction on main

The earlier Python verifier could return no errors for an envelope containing
an empty key and empty signature if its ordinary hashes were internally
consistent: it skipped the cryptographic check when either decoded value was
empty. This was a verifier defect, not a break of Ed25519. Do not treat an older
successful verification result as sufficient evidence; retain the original
artifact and rerun it with the corrected verifier before relying on it.

The corrected verifier requires nonempty canonical Base64 key material, a
canonical DER Ed25519 SubjectPublicKeyInfo, and an exactly 64-byte signature.
It verifies the signature over the canonical embedded pack. A missing runtime,
unsupported algorithm, invalid key, malformed signature, or failed verification
is always a non-pass. Schema checks help authoring tools reject malformed
encodings, but a schema-valid envelope can still have an invalid signature.

Envelope mapping inputs are detached and bounded to 2 MB before hashing or
cryptographic dispatch, with the pack's structural budgets. The embedded
`payload` must be an object: it is never dispatched as a local file path or
built-in name. Schema version typing is exact; all three digests require
lowercase SHA-256 syntax. Successful envelopes emitted by the existing signer
retain the same canonical format and signature message.

`pack verify-signature` now captures at most 2 MB of strict JSON from an ordinary
non-symlink final file component. Duplicate keys, non-finite values, invalid
Unicode, named pipes, and oversized files fail without source-bearing diagnostics.
Use stable owner-controlled parents; this is not ancestor confinement, concurrent
writer isolation, or a filesystem-latency bound. Catalog traversal and signing
output/key custody remain separate boundaries.

A valid signature still proves only possession of the embedded key over the
canonical pack. The supplied signer label is not authenticated identity or an
authorization policy. The self-digest is not a signature, and no key becomes
trusted merely because its signature verifies. Govern expected fingerprints and
content approval independently. This correction does not establish government
approval, FIPS status, production suitability, or whether prior misuse occurred.
