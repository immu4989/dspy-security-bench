# Offline AI supplier portfolio review

Use this workflow when an acquisition team, security reviewer, or platform owner
has several suppliers' AI bills of materials and wants to apply the same
disclosure requirements consistently. It reduces repeated manual intake work;
it does not decide which supplier is safer or should win a contract.

## Try the reviewer without installing anything

**Can a pack have zero findings and still fail review?** Yes. An invalid
submission contributes no findings because it was never evaluated. See how
to tell those cases apart on Python 3.10+ from a trusted checkout of main:

```sh
python -I -S scripts/review_suppliers.py demo --out supplier-practice
```

Use a new directory. Open **`supplier-practice/README.md`** for three local,
fictional handoffs. Only one supplier's SPDX input changes. No API key, package
installation, remote context lookup or model execution is needed.

| Case | Evaluated | Findings | Strict decision | Exit |
| --- | ---: | ---: | --- | ---: |
| Missing a required disclosure | 2/2 | 1 | `owner_review_required` | 1 |
| Unsupported submission | 1/2 | 0 | `input_invalid` | 2 |
| Both submissions satisfy this policy | 2/2 | 0 | `requirements_met` | 0 |

From the checkout root, replay the incomplete case. **Exit 2 is expected**:
the JSON has `verified: true`, but the recipient required complete evaluation.
An altered report also returns 2, with `verified: false` and no summary.

```sh
python -I -S scripts/review_suppliers.py verify supplier-practice/packs/incomplete \
  --manifest supplier-practice/inputs/incomplete/manifest.json \
  --policy supplier-practice/inputs/policy.json \
  --source-root supplier-practice/inputs/incomplete --fail-on-findings --json
```

Change all three occurrences of `incomplete` to `satisfied` for exit 0 or
`findings` for exit 1. The reviewer rebuilds the reports from the owner inputs
and local sources, then compares every file. It does not render incoming HTML.
For real submissions, verify **before** opening a report or following enclosed instructions.

## Take one file to a disconnected machine

From a reviewed checkout or an independently verified source distribution
containing these scripts, run:

```sh
python -I -S scripts/build_supplier_reviewer.py --out reviewer.pyz
```

Retain the printed archive SHA-256 and build revision independently. Transfer
the tool separately from the evidence. Compare its digest **before execution**
using an approved utility or the following command on the receiving machine:

```sh
python -I -S -c "from pathlib import Path; import hashlib; print(hashlib.sha256(Path('reviewer.pyz').read_bytes()).hexdigest())"
```

Stop on any mismatch. A [Python zip application](https://docs.python.org/3/library/zipapp.html)
is executable code. A supplier-provided tool and matching digest do not
establish trust. Isolated Python avoids normal site packages and ambient
import paths; it is **not** a sandbox. Use a trusted interpreter, reviewer
and stable owner-controlled directories.

Run `python -I -S reviewer.pyz --help` for the three supported commands.
Use the same options with the archive or the checkout launcher:

| Portable | Installed equivalent on main | Effect |
| --- | --- | --- |
| `demo --out NEW` | — | Create the three synthetic handoffs in a fresh directory |
| `create` | `dspy-security-bench bom intake-ai-portfolio` | Evaluate original local documents and write a new review pack |
| `verify` | `dspy-security-bench bom verify-ai-portfolio` | Read-only replay against the original documents and policy |

For portable writes, use a fresh directory under an existing, unlinked
parent. New pack directories and files request owner-only POSIX permissions;
on Windows use a private folder with appropriate ACLs. Keep the tool, inputs,
outputs and independent pins separate. The demo folder includes original
source files; **do not share a real inputs directory as if it were a redacted receipt**.

[NIST's guidance on software bills of materials](https://www.nist.gov/itl/executive-order-14028-improving-nations-cybersecurity/software-supply-chain-security-guidance-20)
encourages acquirers to check received formats and required elements. This
tool checks a limited AI disclosure profile and your own policy; it is not a
complete standards validator or a determination of regulatory compliance.

## Run the fictional example

```bash
dspy-security-bench bom intake-ai-portfolio \
  --manifest examples/ai-supplier-portfolio.json \
  --policy examples/ai-bom-disclosure-policy.json \
  --source-root examples \
  --out-dir artifacts/supplier-portfolio

dspy-security-bench bom verify-ai-portfolio artifacts/supplier-portfolio \
  --manifest examples/ai-supplier-portfolio.json \
  --policy examples/ai-bom-disclosure-policy.json \
  --source-root examples
```

Open `artifacts/supplier-portfolio/review.html` for a self-contained visual review,
or `review.md` for Markdown. Both link to each supplier's
six-file intake pack. The HTML uses no scripts, remote fonts, analytics, or
external assets. It includes keyboard-accessible disclosure sections, mobile
layout, and print styles. Each section previews at most 50 findings and labels
that limit; linked evidence retains every finding. Print view omits expandable
previews, so retain the full evidence pack with any printed summary.

`portfolio.json` records the shared policy digest, each
result, input-manifest digest, summary counts, and per-file hashes. Verification
rebuilds every file rather than merely trusting those hashes.

The example uses the same fictional source pair twice under two distinct
owner-assigned labels. It demonstrates the batch mechanism, not an assessment
of two real vendors. Each pair yields four expected disclosure findings.

## Verify a received portfolio before opening the report (on main)

**Does the handoff reproduce, and did it meet the owner's requirements?**
These are separate questions. The example above reproduces exactly (exit 0)
but both submissions need owner review. Run this against the same directory:

```sh
dspy-security-bench bom verify-ai-portfolio artifacts/supplier-portfolio \
  --manifest examples/ai-supplier-portfolio.json \
  --policy examples/ai-bom-disclosure-policy.json \
  --source-root examples --fail-on-findings --json
```

Expect **exit 1**: `verified: true`, `decision: owner_review_required`,
2/2 evaluated and 8 findings. This read-only command checks every file,
including HTML, against a fresh computation. It never uses the received
summary to decide the outcome. Run it with a trusted reviewer revision.

### Bind the review to the owner's files

An exact replay alone cannot detect someone replacing the policy, supplier
roster **and** report together. Before requesting a review, retain the SHA-256
of the approved manifest and policy file bytes through a separate trusted
channel. For example, the **owner** can compute both with standard Python:

```sh
python -I -S -c "import hashlib,pathlib,sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())" examples/ai-supplier-portfolio.json
python -I -S -c "import hashlib,pathlib,sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())" examples/ai-bom-disclosure-policy.json
```

The recipient can add one or both options to either verification command:

```sh
--expected-manifest-file-sha256 "$OWNER_MANIFEST_SHA256" \
--expected-policy-file-sha256 "$OWNER_POLICY_SHA256"
```

Specify each input path and pin option only once. Duplicate options are rejected.
Supply the independently retained 64 lowercase hexadecimal digits, not values
copied from the sender's pack. These pins cover **exact file bytes**, including
newlines and whitespace. They differ from the canonical JSON digests in
`portfolio.json`. A mismatch stops before reading supplier sources or pack
files. Pins bind only the specified owner inputs; they do not authenticate a
supplier, identify a delivered model, or establish that the roster is complete.

## Prepare real submissions

Retain the owner's approved policy independently. Do not let a supplier silently
replace it; use `bom compare-ai-policy --fail-on-relaxation` when reviewing policy
updates. Assign each submission a unique lowercase slug, preferably a
pseudonymous case ID when supplier names are sensitive.
IDs become directory names, so reserved Windows device names such as `con`,
`nul`, `com1`, and `lpt1` are rejected on every platform; use `case-con` instead.
This lets the generated pack be exchanged without those directory-name failures.
See Microsoft's [file naming rules](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file).

```json
{
  "schema_version": 1,
  "manifest_type": "dspy-security-bench-ai-supplier-portfolio",
  "suppliers": [
    {
      "supplier_id": "case-001",
      "cyclonedx_source": "case-001/cyclonedx.json",
      "spdx_source": "case-001/spdx.json"
    }
  ]
}
```

Paths are relative POSIX paths beneath the explicit `--source-root`. Absolute
paths, dot segments, duplicate IDs, and unknown manifest fields are rejected.
Resolved source paths cannot escape that root, including through symbolic links.
Only regular local files are read. No URLs are fetched and no remote contexts
are resolved. Use a private, stable input directory: this is not a filesystem
sandbox against a local process concurrently replacing files.

The current workflow requires **both** a supported CycloneDX 1.7 ML-BOM and SPDX
3.0.1 AI/Dataset source for each submission. It does not infer that components
across those documents describe the same model. Limits are 25 suppliers,
2 MB per source, 15 MB per generated file, and 100 MB of generated artifacts. A malformed
common manifest or policy aborts before output creation. An invalid individual
submission is recorded while other submissions continue.

## Interpret results and CI exits

| Result | Meaning | Finding count |
| --- | --- | --- |
| `requirements_met` | Supplied structural evidence satisfies the configured requirements | 0 |
| `owner_review_required` | One or more configured disclosure requirements are missing | Positive |
| `input_invalid` | Input unavailable, invalid JSON, unsupported, or rejected by the bounded importer | `null`, not zero |

`complete` means every submission was evaluated, not that every requirement
was met. Counts are not comparable security scores. In particular, the total
finding count excludes invalid submissions; always inspect `input_invalid`.

Creation returns exit code 2 if any submission is invalid, after preserving the
partial review. With `--fail-on-findings`, a fully evaluated portfolio containing
findings returns 1. Otherwise creation returns 0. Errors validating a common
policy/manifest or writing output also return 2; such failures need not produce
a pack. Output must be a fresh directory; there is no overwrite flag. An I/O
failure may leave a partial directory, which verification rejects.

Verification checks the following conditions in order. The first applicable
row determines the exit. `--fail-on-findings` includes `--require-complete`.

| Recipient outcome | Default replay | `--require-complete` | `--fail-on-findings` |
| --- | ---: | ---: | ---: |
| Bad owner inputs, mismatched pin, unreadable or altered pack | 2 | 2 | 2 |
| Exact replay, at least one supplier not evaluated | 0 | 2 | 2 |
| Exact replay, all evaluated, findings remain | 0 | 0 | 1 |
| Exact replay, all evaluated, no findings | 0 | 0 | 0 |

With `--json`, check `verified` first. A failed replay returns
`decision: not_evaluated`, a short `reason`, and `summary: null`. A verified
replay returns an aggregate `decision` using the results above, the recomputed
`summary`, the selected `enforcement` and the actual `exit_code`. An incomplete
review is `input_invalid` even when **zero** findings were counted. `pins`
records each file's check separately. The receipt omits supplier labels,
source paths, policy contents and digest values.

Verification rejects altered reviews, missing/extra files or directories,
and symbolic links in the output.
For evaluated suppliers, original source content is bound by the nested intake
manifests. For invalid submissions, a reproduced error state does not establish
the identity of unreadable or unsupported source bytes.

## Sharing and claim boundaries

The pack does not copy original BOM documents, raw source paths, or source-error
details. It does include the owner-assigned supplier labels, policy owner label,
hashes, structural metadata, and field-presence evidence; review these before
sharing. Hashes do not provide confidentiality for guessable inputs. Keep the
manifest, policy, and original source documents separately for reproduction.

Authentication of suppliers, truth and adequacy of disclosures, model behavior,
license rights, legal compliance, procurement selection, and deployment approval
remain separate work. This tool performs none of them automatically.

Schemas: [input manifest](../dspy_security_bench/schemas/agentbom-ai-portfolio-manifest.schema.json)
and [portfolio report](../dspy_security_bench/schemas/agentbom-ai-portfolio-report.schema.json).
Runtime validation additionally enforces unique supplier IDs, path containment,
and exact source-bound reproduction; schema validation alone does not.
