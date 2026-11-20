# Releasing to PyPI

The release workflow builds the sdist and wheel once, validates them, creates
GitHub/Sigstore provenance attestations, and then publishes the same artifacts
with PyPI Trusted Publishing. No long-lived PyPI token is stored in GitHub.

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
4. Build locally with `uv build`, then run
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
level, reproducible builds, uncompromised infrastructure, or supplier trust.
Build tooling and the trusted GitHub/action/runtime chain still require review.
