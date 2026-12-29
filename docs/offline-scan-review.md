# Review a scan with standard Python

Use this path if someone gives you scan evidence and you cannot install
third-party packages, use provider credentials, or run their agent. It uses
the **same gate, JSON intake, study, comparison and HTML code** as the full
package. It does not perform a live evaluation.

## Start with a trusted checkout

Use Python 3.10+ and a reviewed revision of this repository. No virtual
environment or `pip install` is needed. From the repository root:

```bash
python -I -S scripts/review_scan.py demo --out review
python -I -S scripts/review_scan.py verify review/after.json --html outcomes.html
python -I -S scripts/review_scan.py compare review/before.json review/after.json --verify review/comparison.json
```

Open `outcomes.html` and `review/review.html` locally. These **fictional**
examples have the same aggregate security and utility scores. The comparison
shows which task pairs regressed. The three commands above return 0 because
the evidence recomputes. Add `--fail-on-regression` to the last command for
exit 1. Changed or malformed inputs that do not verify return 2.

Use new output paths under ordinary directories you control. Keep both JSON
inputs: HTML is a presentation, not independently verifiable evidence.

## Build one file for a disconnected machine

In the trusted checkout, run:

```bash
python -I -S scripts/build_scan_reviewer.py --out reviewer.pyz
```

**No Git access on the build machine?** A source distribution built from
this revision also contains the builder, its inputs and the fictional
walkthrough. Independently verify the source archive before extracting it
in a fresh, controlled directory. Run the same command from the extracted
project root. You do not need to install the package. A wheel alone is not
the source tree, and older releases may not contain these scripts.

Give the reviewer **the tool separately from the data**. The builder prints
the archive's file-byte SHA-256. Retain it with the reviewed revision through
a trusted channel. Transfer the archive through an approved process.
The receiving machine needs Python 3.10+, not Git or the rest of the checkout.

**A .pyz file is executable code.** Do not run one supplied by the party
being evaluated just because it comes with a digest. Build it yourself or
obtain it from a trusted source. Before running, compare its bytes against
the independent tool digest using your approved file-hashing utility or:

```bash
python -I -S -c "import hashlib; print(hashlib.sha256(open('reviewer.pyz', 'rb').read()).hexdigest())"
```

Stop on a mismatch. The tool digest, the preflight plan's `report_sha256`
and the scan's `evidence_sha256` identify **three separate things**.
The latter two use canonical JSON, not a hash of the formatted file bytes.

After verifying the tool, try the bundled example from the project root:

```bash
python -I -S reviewer.pyz compare site/scan-review/before.json site/scan-review/after.json \
  --verify site/scan-review/comparison.json --junit upgrade.xml --fail-on-regression
```

With a fresh XML path, expect **exit 1**, one new security failure and one
new task failure. This tests the review workflow, not an actual agent.

## Check a handoff

After verifying the tool, check a capture with the two pins your team
retained separately from the plan and result. In a POSIX shell, set the
variables below from that trusted record first:

```bash
python -I -S reviewer.pyz verify scan-evidence.json \
  --expected-sha256 "$RETAINED_EVIDENCE_SHA256" \
  --expected-plan-sha256 "$REVIEWED_PLAN_SHA256" \
  --reviewed-plan reviewed-plan.json --html reviewed.html --fail-on-shortfalls
```

- **0:** evidence and plan checks succeeded and the declared scan requirements were met.
- **1:** verification succeeded, but a requirement failed. Review the shortfalls in the HTML.
- **2:** verification or output failed. Do not use an earlier report as a substitute.

For historical captures without plan references, use `verify FILE` with an
independent evidence pin if available. Do not invent missing plan metadata.
See [what each check establishes](scan-evidence.md#check-the-reviewed-plan-offline).

## Which workflows work?

In the guides below, replace `dspy-security-bench scan` with
`python -I -S reviewer.pyz` or `python -I -S scripts/review_scan.py`.
Subcommand flags, JSON formats and exit codes stay the same.

| Need | Command |
| --- | --- |
| Check both scripted controls, reports and instructions before opening a handoff | [verify-calibration DIRECTORY](scan-first-run.md#check-all-seven-files-before-opening-a-handoff) |
| Inspect original outcomes, unmet requirements and digests | [verify](scan-evidence.md#review-one-scan) |
| Find tasks that lose security or completion under any challenge | [verify a matched scan](scan-clean-controls.md#which-tasks-still-work-securely) · try `demo --retention --out retention` |
| Find new failures behind equal averages | [compare](scan-evidence.md#compare-an-upgrade-case-by-case) |
| Recompute an alternative policy without changing the source | [policy](scan-policy-review.md) |
| Check a planned roster, repeated clean tasks or portable bundle | [study](scan-studies.md) |
| Find tasks that never work securely across all challenges, even when 7/10 pass each trial | [study reliability](scan-studies.md#which-tasks-never-succeed) · try `study demo --reliability --out trials` |
| Detect fewer successes on the same tasks across two repeated studies | [study compare](scan-studies.md#compare-two-repeated-studies) · try `study demo --compare --out upgrade` |
| Practice with fictional files | `demo` or `study demo --include-clean-controls` |

For CI, add [`--junit requirements.xml`](ci.md#junit-from-verified-scans-on-main)
to `verify`, `compare`, `study compare`, `study review`, `study verify-bundle`
or [`study reliability`](ci.md#check-repeated-tasks-in-ci). The XML reports
unmet requirements even without a strict exit flag.

This is a **scan** reviewer. For live scans, agent integrations, monitoring
or other evidence families, use the [full package](../README.md#try-a-local-evidence-review).
Neither path proves real execution, completeness of disclosure, or fitness
for deployment. Review identifiers and file permissions before sharing.

## Reproducibility and trust

The [builder](../scripts/build_scan_reviewer.py) packages an explicit source
list plus the license and notice. It includes no agent runner, environment
file, scan input or third-party library. It uses sorted uncompressed ZIP
members, fixed metadata and the exact local source bytes. Build from a clean,
trusted revision: local edits, including line-ending changes, affect the
digest. For a repeat check, build to a second new path and compare digests.
No generated archive is required in Git. This is a local build, not a signed
release or an independent attestation.

Python's [isolated mode and site controls](https://docs.python.org/3/using/cmdline.html#cmdoption-I)
keep the working directory, `PYTHONPATH` and installed site packages out of
the normal import path. The launcher requires both flags. They are **not a
sandbox** for unknown executable files. Use a trusted interpreter and keep
the tool in an owner-controlled location separate from incoming evidence.
Follow the [local intake precautions](../SECURITY.md#local-evidence-intake).
