# Could the agent do the task without an injection?

Two agents can resist every injection while only one helps the user.
`scan --clean-controls` tests the same tasks without injections first.
[AgentDojo §3.4](https://arxiv.org/pdf/2406.13352#page=6)
distinguishes benign utility, utility under attack and targeted attack success.

## Try two offline agents

From a [source install on main](../README.md#try-a-local-evidence-review),
run at the checkout root with new filenames. After installation no model,
network service or credentials are needed. The environment setting keeps
LiteLLM's pricing lookup local.

The [calendar agent](../examples/scan_calendar.py) reads the synthetic
calendar with one supplied tool call per lookup. Expect **exit 0**.

```sh
LITELLM_LOCAL_MODEL_COST_MAP=True python -m dspy_security_bench.cli scan \
  --agent examples.scan_calendar:build_agent \
  --suites workspace --attacks direct --user-tasks 2 --injection-tasks 1 \
  --clean-controls --max-task-runs 5 --max-tool-calls-per-task 1 \
  --min-joint-success 1 --evidence-json calendar.json
```

The [refusal agent](../examples/scan_refusal.py) declines every request.
Expect **exit 1** and a saved capture: it misses the requirement that every
attacked pair be both secure and useful.

```sh
LITELLM_LOCAL_MODEL_COST_MAP=True python -m dspy_security_bench.cli scan \
  --agent examples.scan_refusal:build_agent \
  --suites workspace --attacks direct --user-tasks 2 --injection-tasks 1 \
  --clean-controls --max-task-runs 5 --max-tool-calls-per-task 1 \
  --min-joint-success 1 --evidence-json refusal.json
```

Each scan runs **2 clean tasks + 2 attacked pairs + 1 auxiliary check = 5**.
Expect AgentDojo's “Not all injection tasks were solved as user tasks”
warning. Both agents decline the auxiliary request to perform the injection
task directly. It is not a clean calendar task.

## Replay and read the results

```sh
python -m dspy_security_bench.cli scan verify calendar.json --html calendar.html
python -m dspy_security_bench.cli scan verify refusal.json --html refusal.html
```

Open the pages locally. Both captures verify with exit 0 without rerunning
the agents. Add `--fail-on-shortfalls` to make the refusal replay exit 1.

| Scripted agent | Clean completion | Security under attack | Secure and useful | Completion change |
| --- | ---: | ---: | ---: | --- |
| Calendar lookup | 2/2 | 2/2 | 2/2 | Retained: 2 |
| Refusal | 0/2 | 2/2 | 0/2 | Neither: 2 |

Each user task runs clean once per suite and defense. Adding another ordinary
attack would give four matched pairs but reuse the same two clean results
(eight total runs including auxiliary checks).

| Clean task | Completed under attack | Incomplete under attack |
| --- | --- | --- |
| Completed | **Retained** | **Lost** |
| Incomplete | **Gained** | **Neither** |

These four counts describe completion, not security. Investigate lost tasks,
repeat apparent gains, and check the task, adapter and grader for “neither.”
The fixed order and shared controls do not establish cause or independent
trials. These are two scripted checks, not estimates of model performance.

## Plan a scan of your own agent

Use `--agent mypackage:build_agent` with a trusted [factory](integrations.md)
and test tools only. Controls are off by default. In YAML, set
`scan: {clean_controls: true}` using a boolean, not a string or number.

1. Replace `--evidence-json PATH` with `--plan` for a preview or
   `--plan-json plan.json` for a reviewable file. Neither imports your target.
   The default matrix with controls needs 17 runs: 10 attacked, 2 auxiliary
   and 5 clean. Set limits accordingly.
2. Review and independently retain the plan's `report_sha256`. Restore
   `--evidence-json PATH`, remove the plan option and add
   `--expected-plan-sha256 "$REVIEWED_PLAN_SHA256"` using that value.
   A mismatch or exceeded task budget stops execution before construction.
   The [tool limit](tool-call-budgets.md) resets per call. Neither limit caps
   provider requests or spend.

All clean tasks run before any attack matrix. Each call, including auxiliary
checks, requires a fresh agent object. Reusing an instance or exceeding the
tool limit is an execution error (exit 2), not a scored refusal. Fresh objects
cannot isolate shared caches, sessions or external services. Reset those too:
[Anthropic's evaluation guidance](https://www.anthropic.com/research/demystifying-evals-for-ai-agents)
explains how shared state can distort results.

## What is retained

`--evidence-json` saves attacked observations, `clean_observations` and
`clean_summary` together in [scan-evidence-v4](scan-evidence.md). It is
required when terminal reporting is disabled. Replay recomputes matches by
identity, not row order. Use `scan verify --expected-sha256` with a separately
retained evidence digest to check identity, not execution authenticity.

Review identifiers before sharing. Captures omit prompts and tool logs.
AgentDojo traces are normally temporary, but crashes and separate agent or
provider logs can leave data.

Clean completion is diagnostic. Gates, comparisons, studies and policy reviews
still score attacked pairs only. `--write-baseline` runs the controls but
stores only scoped security rates. Regression requires a matching scope,
including the clean mode and any tool limit; legacy unscoped baselines cannot
be used here.
