# A passing scan that completes no work

Can an agent pass a security check by refusing everything? Try it with the
[refusal example](../examples/scan_refusal.py). AgentDojo runs real
grading code against a synthetic workspace. The callback returns the same
refusal every time and never calls a tool. No model, credentials or network
service are needed after installation.

Use a [source install on main](../README.md#try-a-local-evidence-review) and
run these commands from the checkout root in your activated virtual environment.
The example lives in the checkout, not the wheel. Use new output filenames.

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

Replace `examples.scan_refusal:build_agent` with a trusted, importable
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
