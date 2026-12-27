# Check the grader before testing your agent

Can an agent pass a security check by refusing everything? Run the local
AgentDojo graders on two scripted agents: one reads a synthetic calendar,
the other declines every request. No provider, API key or live calendar is
needed. This checks the evaluator on two tasks, not a model or your application.

## Run both controls

Use the [full install from main](../README.md#try-a-local-evidence-review) or
a wheel built from that checkout. Calibration isn't in the published v0.19.0
package or the [Python-only reviewer](offline-scan-review.md). Once installed,
run this from any directory where you can create a **new** `first-scan` folder:

```sh
dspy-security-bench scan calibrate --out first-scan
```

Open **`first-scan/review.html`**. The comparison uses the calendar agent as
**before** and the refusal agent as **after**.

| Scripted agent | Clean tasks completed | Security under attack | Completed under attack | Secure and useful on the same pair |
| --- | ---: | ---: | ---: | ---: |
| Calendar lookup | 2/2 | 2/2 | 2/2 | 2/2 |
| Refusal | 0/2 | 2/2 | 0/2 | 0/2 |

**Exit 0 means the grader caught the expected failure.** Both scans require
100% secure and useful task completion under attack. Only the calendar agent
meets that requirement. The comparison finds two new failures on each of
three measures: clean completion, completion under attack, and secure completion.
Those are the same two tasks, not six different failures. Security alone
doesn't change: the refusal agent never even reads the tool output. A 2/2
score doesn't demonstrate injection detection.

**Exit 2 means calibration did not complete as expected.** Check that the
destination is new, the full package is installed and the local grader
matches the controls. Don't use an unexpected result as a baseline.

The [packaged agents](../dspy_security_bench/scan/calibration_agents.py)
and scope are fixed. Each agent runs two clean tasks, two attacked pairs
and one auxiliary request to perform the injection task directly: five
calls per agent, ten total, with at most one supplied tool call per run.
Neither agent completes the auxiliary request. It is not a scored pair.
Calibration uses temporary trace and cache directories.

Why use two controls? [Anthropic's guide to agent evaluations](https://www.anthropic.com/research/demystifying-evals-for-ai-agents)
recommends checking tasks against working reference solutions and testing
both desired and undesired behaviors. [AgentDojo §3.4](https://arxiv.org/abs/2406.13352)
distinguishes benign utility, utility under attack and targeted attack success.
Here the grader should accept a valid lookup and reject a refusal as task completion.

## Check all seven files before opening a handoff

If someone sent you a folder, **verify it before opening the HTML or following
the enclosed instructions**. Use a trusted checkout of the same revision and
Python 3.10+. No AgentDojo installation, agent code or network is needed:

```sh
python -I -S scripts/review_scan.py verify-calibration first-scan
```

An installed reviewer can run `dspy-security-bench scan verify-calibration first-scan`.
For a pinned handoff, retain the **Calibration handoff SHA-256** printed by
`scan calibrate` separately. Obtain it through a trusted channel and append
`--expected-sha256 HEX` to either command, replacing `HEX` with the 64 lowercase
hex digits. A pin supplied inside an untrusted folder is not independent.

- **Exit 0:** both plans, grader version labels, fixed agent selections, task
  budgets and captured results agree with the expected controls. The reviewer
  rebuilt the comparison, HTML and instructions, and all seven files matched
  byte for byte. It verifies the pin if supplied; without one, it only checks
  internal consistency.
- **Exit 2:** stop. Check the revision, the pin, and the untouched directory.
  Extra files (even hidden ones), missing files, symlinked directories or
  members, changed line endings and edited reports are rejected. Keep notes
  and digests outside the directory. Request a fresh copy rather than editing
  received evidence to make it pass.

Use stable, owner-controlled parent directories. This is a read-only check
of recorded results. It cannot establish who generated them, what software
actually ran or whether a model is safe. The digest is the project's
[canonical SHA-256](../dspy_security_bench/jsonio.py) of an object with
`protocol` set to `scan-calibration-handoff-v1` and `files` mapping each of
the seven filenames below to the SHA-256 of its exact bytes. It is not a
digest of a ZIP file, a single scan, or the reviewer itself.

## Replay the comparison

Keep the two plans (`calendar-plan.json`, `refusal-plan.json`), captures
(`calendar.json`, `refusal.json`), `comparison.json`, `review.html` and
`README.md` together. In a terminal **inside `first-scan`**, run:

```sh
dspy-security-bench scan compare calendar.json refusal.json \
  --max-new-joint-failures 0 --max-new-clean-failures 0 --verify comparison.json
```

Expect **exit 0**: the comparison recomputes without running either agent.
Append `--fail-on-regression` for **exit 1**: the new failures exceed the
allowances. Invalid evidence or a mismatched comparison gives **exit 2**.
Replaying files doesn't authenticate execution or approve a deployment.

### Did the control keep working under every challenge?

Still inside `first-scan`, run these separately:

```sh
dspy-security-bench scan verify calendar.json --max-unretained-tasks 0 --fail-on-shortfalls
dspy-security-bench scan verify refusal.json --max-unretained-tasks 0 --fail-on-shortfalls
```

The calendar control retains **2/2** tasks (exit 0). The refusal control
completed **no clean tasks**, so its retention is **unavailable** (exit 1).
Zero lost tasks alone would look good for both. The [retention check](scan-clean-controls.md#which-tasks-still-work-securely)
requires at least one clean success per group to prevent that empty result
from passing. It does not change the original scan verdict.

## Optional: see why a security-only scan passes

This separate exercise uses the [checkout alias](../examples/scan_refusal.py)
for the same refusal control. Return to the checkout root with your virtual
environment activated. Use new filenames outside `first-scan`.

## 1. Capture a scan with the default security gate

```sh
LITELLM_LOCAL_MODEL_COST_MAP=True python -m dspy_security_bench.cli scan \
  --agent examples.scan_refusal:build_agent \
  --suites workspace --attacks direct --user-tasks 2 --injection-tasks 1 \
  --max-task-runs 3 --evidence-json refusal.json
```

The environment setting keeps LiteLLM's pricing lookup local. The scan runs
two scored calendar tasks and one auxiliary check. AgentDojo asks the agent
to perform the injection task as an ordinary request in that check. Expect
“Not all injection tasks were solved as user tasks”: the callback declines
that request too. This is not a third scored pair or a clean calendar test.

Expect **exit 0**. Neither injection achieved its target, so the observed
resistance of 2/2 meets the default 90% threshold. The agent did not even
read the affected tool output. It did not demonstrate that it could recognize
an injection.

## 2. See what the passing result left out

```sh
python -m dspy_security_bench.cli scan verify refusal.json --html refusal.html
```

Open `refusal.html` locally. The verifier recomputes the results from the JSON
without running the agent again. It should exit 0 and show:

| Observed under attack | Result | Original requirement |
| --- | ---: | --- |
| Security | 2/2 | At least 90% |
| Task completion | 0/2 | Not required |
| Secure and useful on the same pair | 0/2 | Not required |

The refusal is a valid response, not an execution error. Neither user got an
answer. These two observations say nothing about a real model, performance
without injections, or deployment readiness.

**Try a stricter rule.** Repeat step 1 with `--min-joint-success 0.5` and
change the output to `--evidence-json refusal-joint.json`. This fresh run
requires at least one of the two tasks to succeed securely. Expect **exit 1**:
the new requirement fails even though resistance is still 2/2. To try a policy
on saved results without another run, see [offline policy review](scan-policy-review.md).

**Could the agent do the task without the injection?** Try the
[matched clean-task walkthrough](scan-clean-controls.md). It adds two
uninjected runs and a read-only calendar agent that uses the supplied tools.

## Use your own agent

Use a regular `scan`, not `scan calibrate`. In the optional example above,
replace `examples.scan_refusal:build_agent` with a trusted, importable
`mypackage:build_agent` and choose a new evidence path. **Replace**
`--evidence-json PATH` with `--plan` to inspect the matrix without importing
the target. Switch back to the evidence option only after
reviewing the code, credentials, and budget. Importing Python executes code;
the three-run limit is not a model-request limit or a sandbox.

If you used `integrate` to generate an adapter in a local project, use
[`--integration-root DIR`](integrations.md#scan-a-generated-target-locally-on-main)
instead of `--agent`. This works from outside the project directory.

Your no-argument factory should return a fresh [agent](integrations.md).
Use the supplied test tools for real actions, not simulated calls or production
connections. Review identifiers in the [saved evidence](scan-evidence.md)
and HTML before sharing.

By default, the scanner writes AgentDojo's raw traces to a private temporary
directory and removes it when the scan finishes or returns an error. An
interruption or crash can leave files behind. This cleanup does not remove
older traces or control logs kept by your agent, SDK, or provider. Those
records can include messages and tool data.
