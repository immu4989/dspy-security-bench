# Releasing to PyPI

The release workflow builds and validates the sdist and wheel, requires a fresh
runner to reproduce their exact bytes, creates GitHub/Sigstore provenance
attestations, and publishes the original checked artifacts with PyPI Trusted
Publishing. No long-lived PyPI token is stored in GitHub. Two runners under the
same GitHub trust domain are not independent organizational reproduction.

### Cross-platform checkout and syntax checks

The reviewed scanner configuration and release/project dependency locks have
explicit LF checkout attributes. This preserves pinned bytes even with Windows
`core.autocrlf=true`; the verifier does not normalize or accept alternate digests.
Regression tests perform actual temporary Git checkouts with three conversion
settings and an unprotected-text control. See [Git's attribute contract](https://git-scm.com/docs/gitattributes).

Release shell syntax tests use Git for Windows Bash on Windows, not the unrelated
System32 WSL launcher. Script input is UTF-8 bytes to avoid text-mode newline
translation. Missing Bash or malformed shell syntax fails the gate rather than
skipping it. This supports cross-platform source testing; the release recipe and
its independent-runner rebuild remain Linux-based. After upgrading an existing
Windows checkout, preserve local edits and use a fresh checkout if the pinned
configuration still has converted line endings; do not weaken its hash check.

## One-time repository setup

1. On PyPI, add a Trusted Publisher for project `dspy-security-bench` with
   owner `immu4989`, repository `dspy-security-bench`, workflow
   `release.yml`, and environment `pypi`.
2. In GitHub, create an environment named `pypi`. Optionally require reviewer
   approval for production releases.

## Release checklist

1. Move the release notes out of `Unreleased` in `CHANGELOG.md`.
2. Set `project.version` in `pyproject.toml` and run `uv lock`.
3. Run `pytest` and `ruff check dspy_security_bench/ tests/`.
4. Build locally with the [locked release tool environment](#locked-build-tools-and-rebuild-gate), then run
   `python scripts/check_distribution_contents.py dist`. The guard checks paths,
   links, duplicates, missing package resources, and exact source-file SHA-256
   identity against the local checkout without extracting archive members.
   In a disposable environment with locked dependencies, install the built wheel
   with `uv pip install --python PATH_TO_ENV_PYTHON --no-deps --reinstall dist/*.whl`,
   then run `PATH_TO_ENV_PYTHON scripts/smoke_installed_package.py`. This checks the
   installed CLI/resources outside the checkout, including expected policy-fail
   and tamper-rejection exit codes. It refuses editable/source-tree imports and
   blocks common Python socket calls; it is not OS network containment or a fresh
   dependency-resolution test. The release workflow performs this automatically.
5. If the ProofRun reusable workflow changed, confirm its immutable engine `ref`
   matches the release tag and run the composite-action smoke workflow.
6. Create and push a matching tag, for example `v0.19.0` for version `0.19.0`.
7. Confirm the workflow and PyPI publication succeeded, then create the GitHub
   release from the tag and attach the exact workflow-built artifacts.

The workflow rejects a tag that does not exactly match the package version. It
runs `twine check` and attests the distributions before the separately
permissioned publish job begins. Consumers can verify downloaded artifacts with
`gh attestation verify FILE -R immu4989/dspy-security-bench`; provenance links a
file to the workflow and source commit but is not a claim that the package is
free of vulnerabilities.

The distribution guard compares tracked source bytes in both archives, plus
wheel license files, to the checkout. This catches substituted code or schemas
even when the member names look correct. Generated metadata is inventory-checked
but is not compared to a source file. This is a local build consistency check,
not independent source authentication, a secret scanner, or a reproducible-build
claim. Use a reviewed, clean release checkout; attestations establish the
separate workflow/source association.

## Locked build tools and rebuild gate

Release builds use Python **3.12.13**, uv **0.12.3**, and a fresh environment
containing the exact frontend, backend, metadata checker, and transitive
dependencies in `scripts/release-tools.lock`. Installation uses required SHA-256
hashes and wheels only. A different downloaded distribution or missing compatible
wheel fails the build; it does not fall back to executing an unpinned source
build. These are release-only tools, not new runtime or development extras.
Ordinary source installation still uses the package's declared build system.

From a reviewed checkout, with the pinned uv executable available:

```bash
# Unix example: choose a new tool environment outside the release source tree.
RELEASE_TOOLS="$(mktemp -d)/tools"
uv venv --python 3.12.13 "$RELEASE_TOOLS"
uv pip sync --python "$RELEASE_TOOLS/bin/python" --require-hashes \
  --only-binary :all: scripts/release-tools.lock
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
export SOURCE_DATE_EPOCH TZ=UTC PYTHONHASHSEED=0
# Use a new output directory; preserve prior artifacts instead of mixing builds.
"$RELEASE_TOOLS/bin/python" -I -m build --no-isolation --outdir release-dist
"$RELEASE_TOOLS/bin/python" -I -m twine check --strict release-dist/*
"$RELEASE_TOOLS/bin/python" scripts/check_distribution_contents.py release-dist
```

`--no-isolation` is deliberate: the frontend uses this separately created,
hash-installed tool environment instead of creating another environment that
resolves floating backend dependencies. Dependency checking remains enabled.
`-I` ignores Python environment/path injection for the frontend; the build still
executes reviewed backend/project code and is not an OS sandbox. Do not run it
with model, signing, publishing, or production credentials.

The `rebuild` release job checks out the same commit on a fresh Ubuntu runner,
disables the shared setup-uv cache, repeats the locked build, and downloads the
original candidate. Both builds use the commit timestamp and declared timezone
and hash seed. The guard audits both against the checkout before comparing the
entire compressed archive bytes:

```bash
python scripts/check_distribution_contents.py original-dist --compare-to rebuilt-dist
```

Success prints both SHA-256 values and exits 0; invalid contents, differing bytes,
missing/extra artifacts, or comparing a directory with itself exit 1 without
printing unexpected input names. A differing gzip timestamp or ZIP comment
fails even if extracted files are equal. Identical invalid archives also fail.
Keep source and output directories stable and owner-controlled: audit and hash
reads are separate, not a filesystem snapshot or concurrent-writer defense.

Attestation and both publication paths require the rebuild job to succeed. The
release-inventory CI also requires real two-source-tree rebuild tests and
installer rejection tests with wrong hashes for both a direct tool and a
transitive dependency. A local two-tree pass establishes only the tested host,
runtime, inputs, and build recipe; the fresh-runner GitHub gate is not exercised
until the workflow runs. Neither proves compiler correctness, a trustworthy
supplier, cross-platform reproducibility, or absence of malicious source.

To update the toolchain, review the versions in `scripts/release-tools.in`, then
regenerate the closure using uv 0.12.3:

```bash
uv pip compile scripts/release-tools.in --universal --python-version 3.12 \
  --generate-hashes --only-binary :all: --output-file scripts/release-tools.lock
```

Review all transitive changes and rerun the required integration tests. The lock
contains upstream wheel/source hashes as emitted by this uv version; the install
command still permits wheels only. Hash pinning does not independently verify
upstream signatures, PyPI provenance, or vulnerability status. Python, uv, the
OS, GitHub Actions, and trusted caches remain additional toolchain assumptions.

## Archive-specific inventory evidence

The next release workflow replaces the single checkout-scoped SBOM with four
evidence files, alongside the unchanged wheel and source archive:

- `dspy-security-bench-VERSION-wheel.spdx.json`: wheel archive inventory;
- `dspy-security-bench-VERSION-sdist.spdx.json`: source archive inventory;
- `syft-release.yaml`: exact reviewed scanner configuration; and
- `release-evidence.json`: versioned scope, SHA-256 bindings, byte sizes, scanner
  version, asserted source commit, package counts, and explicit unchecked claims.

Historical releases are not regenerated. The workflow artifact name `spdx-sbom`
is retained, but consumers of the former single `.spdx.json` asset must select
the appropriate archive-specific filename. These changes are not a new public
release until a reviewed tag is published.

The guard requires SPDX 2.3 producer/subject metadata, a unique archive subject
with the exact distribution SHA-256, and the expected Python package identity
and version. A root-file-only scan is rejected. The source archive can include
lockfile development/optional dependency records; the wheel need not contain
its separately installed dependencies. Neither inventory represents a resolved
deployment, vulnerability assessment, legal license determination, full SPDX
conformance, or compliance with all government SBOM requirements.

### Generate and independently review

Use a reviewed source checkout with its locked development environment. First
build and audit the distributions using the checklist above. Install and verify
Syft **1.57.2** for your platform from its [official release](https://github.com/anchore/syft/releases/tag/v1.57.2).
CI uses a checked-in Linux x86_64 archive SHA-256 and checks it **before**
extracting the executable; it does not run a mutable remote installer. Updating
the scanner or configuration requires reviewing both pins and the real-scanner
regression tests. Other platforms require their own verified runtime.

```bash
# RELEASE_VERSION and SOURCE_COMMIT are your independently selected expectations.
# evidence/ must not exist; its parent must be an owner-controlled directory.
uv run --locked --no-sync python scripts/release_inventory.py generate \
  --dist-dir dist --evidence-dir evidence --version "$RELEASE_VERSION" \
  --source-commit "$SOURCE_COMMIT" --syft /absolute/path/to/verified/syft

# EXPECTED_MANIFEST_SHA256 must come from a separately trusted channel.
uv run --locked --no-sync python scripts/release_inventory.py verify \
  --dist-dir dist --evidence-dir evidence --version "$RELEASE_VERSION" \
  --source-commit "$SOURCE_COMMIT" \
  --expected-manifest-sha256 "$EXPECTED_MANIFEST_SHA256"
```

For downloaded releases, first verify the GitHub attestation of the manifest
and confirm its expected repository, workflow, tag, and source commit under your
review policy. Retain the SHA-256 of those authenticated manifest bytes as the
independent pin, then verify the downloaded archives and four evidence files.
Hashing an untrusted manifest and immediately trusting that hash establishes no
supplier identity. The binding tool does not verify signatures; its source
commit field alone cannot prove where the archives were built. Reviewers also
need a trusted copy of this verifier and its pinned profile.

`generate` reports its manifest digest for the producer to retain; the release
workflow immediately rechecks it against the files being distributed. `create`
can bind already prepared inventories and the exact configuration, but refuses
an existing manifest. Successful commands return JSON and exit 0. Intake,
binding, scanner, or publication failures return a content-omitting error and
exit 2. Verification does not need Syft or network access.

### Execution and identity boundaries

Generation snapshots each audited archive once into private temporary storage,
scans those snapshots, checks the complete evidence set, then publishes a new
directory. Existing destinations are refused. Archive/SBOM/manifest limits are
100 MB/20 MB/32 KB; each scan has a bounded output and 120-second process timeout.
The pinned configuration limits nested archive expansion and disables configured
remote enrichment, update checks, local dependency-cache lookup, and optional
tool execution. Ambient `SYFT_*` overrides are rejected. The scanner is trusted
code, not an OS sandbox: use audited inputs and an appropriately isolated runner.
This is not a hard resource-containment, crash-durability, hostile-filesystem
race, or atomic multi-file snapshot guarantee. Keep directories stable and
reverify if release inputs change. Scanner timestamps also mean byte-identical
SBOM regeneration is not promised.

The build job has only read permissions. A separate attestation job downloads
the completed artifacts and attests them without checking out or executing the
project or installing its dependencies. PyPI publication is gated on that job.
This reduces credential exposure to build code; it does not establish a SLSA
level, universal reproducibility, uncompromised infrastructure, or supplier trust.
The locked build/rebuild gate above is a separate, bounded check; the trusted
GitHub/action/runtime chain still requires review.
