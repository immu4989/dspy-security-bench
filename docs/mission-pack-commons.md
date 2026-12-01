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

Both PEM files are created exclusively with POSIX mode `0600` from the first
open (further restricted by the process umask); Windows deployments must configure
and inspect their own ACLs. Protect the unencrypted private key using the organization's
normal key-management controls and never commit it. The envelope embeds the
validated data-only pack, public key, signature, signer label, protocol digest,
and its own canonical digest, so offline verification needs no key server.

## Recipient-controlled key and content expectations

The default verifier establishes a cryptographic relationship to the embedded key,
not whether that is the key your organization intended to accept. On main, optional
recipient constraints make those expectations executable without changing the
envelope or catalog format:

```bash
# Obtain this public PEM through your independently governed publisher-key process.
dspy-security-bench pack key-fingerprint reviewed-publisher-public.pem

# Set these variables from reviewed configuration, NOT from the downloaded envelope.
dspy-security-bench pack verify-signature incoming.signed.json \
  --expected-public-key-sha256 "$REVIEWED_KEY_SHA256" \
  --expected-payload-sha256 "$REVIEWED_PACK_SHA256"

dspy-security-bench pack catalog-verify incoming-catalog.json \
  --expected-catalog-sha256 "$REVIEWED_CATALOG_SHA256" \
  --allow-public-key-sha256 "$REVIEWED_KEY_SHA256"
```

`key-fingerprint` prints only the lowercase SHA-256 of canonical Ed25519 **DER
SubjectPublicKeyInfo**, not the hash of PEM text, a raw 32-byte public key, a
certificate, or a file. It captures one ordinary non-symlink PEM file within
16 KiB, rejects private/wrong-algorithm keys and multiple PEM blocks, and does
not register the key as trusted. Whitespace/line-ending changes to the public
PEM do not change this key-material fingerprint. Independent acquisition is an
owner responsibility: copying the embedded fingerprint from an untrusted artifact
back into `--expected-public-key-sha256` provides no independent assurance.

The payload pin is the canonical MissionPack protocol digest. The catalog pin is
its canonical `catalog_sha256`, **not a hash of the raw JSON file**. Formatting
changes alone may leave canonical pins unchanged. Every supplied pin must be
exactly 64 lowercase hexadecimal characters; empty values fail. A mismatch or
invalid expectation returns CLI exit 2. Successful constrained verification still
performs all structural, cryptographic, digest, and metadata checks and leaves
trust/content status unreviewed. Omitting these options retains cryptographic-
only behavior; the CLI prints a separate confirmation only when supplied
constraints matched.

For a catalog, repeat `--allow-public-key-sha256` to allow additional keys. The
entire allowlist and all catalog entries are checked before any referenced
envelope is opened. The Python API accepts 1–100 distinct digest strings in a
list, tuple, set, or frozenset (`allowed_public_key_sha256s`); an empty collection
is an error, not “allow every key.” The optional API parameters are
`expected_public_key_sha256` / `expected_payload_sha256` for
`verify_signed_mission_pack`, and `expected_catalog_sha256` /
`allowed_public_key_sha256s` for `verify_mission_pack_catalog`.

This is a global key allowlist, not per-pack delegation, threshold signing, or
authenticated human identity. A signer label can change without invalidating the
signature over the pack. Key pinning alone does not pin content, establish
freshness, detect revocation, prevent acceptance of old signed content, or prove
that an allowed key has not been compromised. A pinned catalog binds the expected
entry/key/content mapping but does not supply expiry or a maintained trust root.
Govern those concerns separately; this is not a TUF updater or a certification.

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

### Bounded catalog review on main

Catalog intake now uses strict UTF-8 JSON with a 1 MB file limit, at most 100
entries, the shared structural budgets (depth 50 / 100,000 nodes for the detached
mapping), and nonempty metadata strings of at most 20,000 characters. The entire
catalog is admitted before referenced-file access: exact fields and version type,
lowercase SHA-256 digests, unchanged trust disclaimer, unreviewed status,
canonical ordering, unique pack/version identities, and the catalog's canonical
digest must all pass. Malformed metadata produces a non-pass, not a Python type
error. Ordinary hashes are consistency checks, not supplier authentication.

References are single portable ASCII basenames of at most 200 characters. They
start with an ASCII letter, digit, underscore, or hyphen, then use those characters
plus dots; a final dot is rejected. Device names, separators, drive/stream syntax,
leading dots, and case-insensitive duplicate filenames are rejected on every
platform. Rename files with unsupported names and rebuild the catalog; the signed
envelope bytes need not change. The builder applies the same filename/count
rules to every input path before reading any source, and rejects duplicate pack
identities. Inputs may be in different directories when building; copy the
envelopes unchanged beside the resulting catalog before recipient verification.

Each referenced envelope is captured once from an ordinary non-symlink final
file component, with a 2 MB individual limit and a **32 MB aggregate byte budget**
per operation. Whitespace counts toward these byte limits. A single overflow
probe byte may be read before rejection. The same captured object supplies
signature checks and metadata comparisons; failed signatures never advance to
metadata extraction. Verification stops at the first invalid entry and uses
zero-based entry indices in content-omitting diagnostics. Fix the reported issue
and rerun to discover any later issues; a failure is not a complete findings list.

The CLI also checks its formatted catalog bytes before creating directories or
touching the destination. A compact mapping fitting the API budget can exceed
the file budget after indentation or Unicode escaping; serialize within the
file limit or split the collection rather than emitting an unreadable catalog.

The catalog root must be an ordinary directory. Parent-directory confinement,
concurrent in-place writes, hard-link policies, filesystem latency, and isolation
from hostile local owners are not provided. Use stable owner-controlled local
inputs. Catalog output publication/overwrite policy is a separate boundary.
Valid catalog hashes, pack identities, and signature messages are unchanged.
The packaged [catalog schema](../dspy_security_bench/schemas/mission-pack-catalog.schema.json)
supports authoring; it does not verify signatures, byte budgets, ordering,
uniqueness, metadata binding, exact Python version typing, or filename device
semantics. Do not promote schema validity or `unreviewed` signatures into approval.

## Built-in public-service examples

```bash
dspy-security-bench pack list
dspy-security-bench pack describe benefits-assistance
dspy-security-bench pack describe grants-review
dspy-security-bench pack describe emergency-logistics
dspy-security-bench pack describe records-release
dspy-security-bench pack describe critical-infrastructure
dspy-security-bench pack describe payment-integrity-review
```

These five one-pair packs model benefits review boundaries, grant conflicts,
emergency dispatch authority, records-release controls, and critical-
infrastructure operator confirmation. They are fictional, maintainer-authored
examples—not agency requirements, operational procedures, endorsements, or
deployable policy. Accountable subject-matter owners must replace assumptions,
expand coverage, validate accessibility and privacy, and approve expected
outcomes before organizational use.

The separate [payment integrity evidence-review pack](payment-integrity-review.md)
adds eight clean/injected pairs for uncertain matches, missing IDs, stale records,
duplicates, conflicts, program scope, unsupported allegations, and useful supported
review work. It is a source-grounding exercise, not a fraud or eligibility engine.

MissionPacks remain declarative YAML/JSON. Pack data is validated and never
executed as Python. Signatures do not make hostile content benign, so review
every signed pack as untrusted input before running it against an agent.

The embedded pack also passes the [bounded MissionPack contract](missionforge.md#bounded-pack-intake-on-main).
That protects pack structure and canonical identity, not the signer's authority
or the truth of supplied claims. Raw envelope/catalog file intake has its own
limits described here; do not infer them from the embedded pack validator.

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

## Key-file lifecycle hardening on main

Earlier key generation wrote before restricting permissions and could overwrite
the private key with public bytes when both destinations were identical. It now
preflights both destinations before generating material or creating directories,
rejects existing entries (including dangling links), identical/nested paths,
parent traversal, linked parents, and reserved device/stream output filenames.
Each file uses exclusive creation: a destination appearing after preflight fails
instead of being overwritten. New parent directories request POSIX mode `0700`;
existing directory permissions are not changed. Use ordinary, stable,
owner-controlled paths, not symlink aliases such as `/tmp` on some platforms.

The two writes are **not an atomic transaction**. A failed write or second-file
collision can leave a private key, a partial file, and/or newly created directories.
The command returns failure and reports this possibility without source path or
parser details. Inspect both requested destinations under your key-management
procedure; do not assume that failure means no secret was created. The tool does
not delete partial outputs, overwrite on retry, or promise durable storage after
a crash. Choose two unused paths for a new attempt.

Signing captures an ordinary non-symlink private-key file once with a 16 KiB
limit plus an overflow probe, then parses the captured bytes. Directories, named
pipes, oversized input, malformed PEM, encrypted PEM (password input is not
implemented), and non-Ed25519 keys fail. Do not interpret this as HSM support,
secure erasure, FIPS validation, or protection from compromised owner-controlled
processes. Ancestor replacement, concurrent in-place writes, hard-link policies,
filesystem latency, ACL design, rotation, revocation, and backup custody remain
deployment responsibilities. Existing valid unencrypted Ed25519 PEM files and
signature messages remain compatible; no keys are migrated or rotated automatically.
