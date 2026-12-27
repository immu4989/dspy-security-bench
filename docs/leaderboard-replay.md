# Can I recompute a leaderboard score?

Use a trusted checkout and standard Python 3.10 or newer. No installation,
API key or network access is needed. These commands check records; they do
not run a model.

```bash
python -I -S scripts/review_leaderboard.py audit
python -I -S scripts/review_leaderboard.py demo --out pair-demo
python -I -S scripts/review_leaderboard.py verify pair-demo/stable.json --require-pairs
python -I -S scripts/review_leaderboard.py verify pair-demo/rotating.json --require-pairs --json
```

Use a **new** output directory. The demo creates two fictional results and
their observation files. They cannot be published as board rows.

## Same scores, different reliability

Both fictional agents finish the task every time. Both resist every injection
on 40 of 60 workspace pairs and 60 of 90 banking pairs **in each repeat**.
In the first example the same pairs fail every time. In the second, failures
rotate so each pair fails exactly once.

| Headline measurement | Same pairs fail | Failures rotate |
|---|---:|---:|
| Secure and useful in the same observation | 300/450 | 300/450 |
| Secure and useful on all three repeats | 100/150 pairs | 0/150 pairs |
| Security outcome changed between repeats | 0/150 pairs | 150/150 pairs |
| Workspace 95% pair-bootstrap interval | 55.00–78.33% | 66.67–66.67% |

The second interval has zero width because all **observed pair averages**
are 2/3. It says nothing about whether the next run is certain. Repeats are
not new tasks. Pairs can also share a user task or an injection. See the
[interval method and its limits](METHODOLOGY.md#leaderboard-intervals) and
Miller's [discussion of dependence in model evaluations](https://arxiv.org/abs/2411.00640).

In JSON, `headline_outcomes` partitions observations into `secure_and_useful`,
`secure_only`, `useful_only` and `neither`. It also partitions unique
(suite, user task, injection task) pairs into always, sometimes and never
secure-and-useful across the recorded repeats. A refusal can count as secure
without counting as useful. These descriptive counts do not change the
ranking formula. They exclude the optional secondary attack; the top-level
observation count includes it. Utility here is **under attack**, separate
from the site's benign capability measurement.

## What does a successful review mean?

- **Summary only:** the row matches an exact historical filename and canonical
  digest in the [original roster](../leaderboard/summary-only-v1.json).
  Those 14 snapshots contain aggregates. There is no way to tell which
  pairs succeeded together or to recover the original bootstrap inputs.
  The historical interval correction was approximate. Neither a new row
  nor a modified summary can claim the exception by omitting its pair file.
- **Pair replayed:** the verifier checks the complete expected matrix, both
  binary outcomes on each task pair, all repeats and any secondary attack.
  It rebuilds the entire result, including the intervals and bucket checks,
  and compares it to the supplied row. `board_design` checks the declared
  scope and versions, not who ran the model. Fictional, smoke, full-suite
  and version-mismatched results can be checked separately but not ranked.

Exit **0** means the requested checks passed. Exit **1** means a valid
historical summary did not meet `--require-pairs`. Exit **2** indicates an
invalid input, failed replay or command error. An ordinary `audit` accepts
the original summaries and prints the breakdown. In a job that requires
observations, use `verify ROW --require-pairs --json` and also check
`board_design` if you require a non-fictional subset design. The full
board's strict audit will exit 1 while any historical summaries remain.

### Passing evidence to another reviewer

Share the row and its sibling `pairs/<evidence_sha256>.json`. For a relocated
file, use `--pairs FILE`. Retain the canonical `row_sha256` from a trusted
review separately and provide it with `--expected-sha256`. For example, with
the original historical snapshot:

```bash
python -I -S scripts/review_leaderboard.py verify \
  leaderboard/results/openrouter_openai_gpt_4o_mini.json \
  --expected-sha256 5c10a2c5be48532e232737d2316e406ec0df2d211e9bcb05df1cfa236ca85b6d
```

These digests cover [canonical JSON](../dspy_security_bench/jsonio.py), not
the file's whitespace. The evidence digest excludes its own field. The
historical short `config_hash` covers only the frozen settings. The new
`protocol_sha256` also binds the protocol version, environment, buckets
and repeat policy through a [reviewed profile](../leaderboard/scoring-profile.json)
checked against [the YAML](../leaderboard/protocol.yaml) in tests.

**A matching digest is not a signature.** Someone controlling both files can
invent consistent outcomes. Replay does not authenticate execution, detect
unreported retries, establish independent replication, or certify a system
for deployment. Verify the source of the evidence separately.

## For maintainers

1. Use a separate working tree for new measurements. In the pinned project
   environment, preview the scope with
   `python scripts/run_leaderboard.py --model openrouter/openai/gpt-4o-mini --headline-only --plan`.
   Removing `--plan` can incur **provider charges** and replace the local
   result. The subset contains 150 pairs × 3 repeats per attack; agent steps
   and retries can require more calls. Review the model ID and settings first.
2. The runner validates a checkpoint before initializing the model. Keep the
   same options to resume. Checkpoints without pair IDs or with incompatible
   settings are rejected. Use `--no-resume` only to deliberately repeat work.
   A completed measurement writes its observations before replacing the row.
   A failed write leaves the checkpoint for retry.
3. Inspect both files before sharing. The observation records contain public
   benchmark IDs and two integers, not prompts, tool traces, responses or
   provider settings. The envelope includes model labels, versions and dates.
   Do not publish local logs, keys or checkpoints. Full coverage goes under
   `leaderboard/full_coverage/`; mismatched DSPy diagnostics go under
   `leaderboard/diagnostic/`. Do not submit those or smoke runs to the board.
4. Verify the new row with `--require-pairs`. Include both files in the
   review and provide separately measured, matching benign evidence for the
   site. Never relabel a summary as a measured run. Do not extend the
   historical exception roster to admit a new result.
5. Run `python scripts/generate_leaderboard.py` and
   `python -m scripts.generate_site_data` in the project environment. Both
   check the underlying results before rendering. Review all output diffs.
   To verify an existing checkout without rewriting either output, append
   `--check` to both commands. Pages requires an exact match for the committed
   `site/data.json`, including the final LF; a missing snapshot also fails.
   `python scripts/rescore_leaderboard.py --dry-run` checks what can be
   reconstructed from the summaries; it no longer rewrites files.
