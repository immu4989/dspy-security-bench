# DSPy Security Bench v0.8 — X launch kit

Attach `dspy-security-bench-v0.8-x-card.png` to the first post. Add the GitHub
link in the post itself. Post the remaining entries as replies to create one
thread.

## Recommended launch thread

### Post 1

An agent can pass capability tests and still follow a prompt injection into a
dangerous tool call.

I built an open-source benchmark for the agent you actually ship—not just the
model.

5 framework bridges + MCP/custom loops.

https://github.com/immu4989/dspy-security-bench

### Reply 1

Why this matters: capability and security are different axes.

The frozen leaderboard covers 14 models across 10 families. Under the same
protocol, observed robustness ranges from 25% to 99%.

Every row links to committed JSON evidence.

### Reply 2

v0.8 turns an existing agent repo into a test target:

```text
pip install dspy-security-bench
dspy-security-bench integrate
dspy-security-bench doctor
```

It generates a reviewable adapter, contract test, manifest, and manual-only
ProofRun workflow.

### Reply 3

Native bridges: OpenAI Agents SDK, LangChain/LangGraph, Pydantic AI, CrewAI,
and AutoGen.

MCP and custom loops use an explicit callback bridge.

The exact live benchmark tools are passed into the framework—no simulated-tool
evidence.

### Reply 4

ProofRun preserves raw repeated trials, recomputes every statistic in a clean
job, and binds the result to source with GitHub/Sigstore provenance.

Important: this is measurable evidence, not a safety or compliance certificate.

### Reply 5

Maintaining an AI agent? Try this on a branch and tell me what doctor misses.

The first independent attested ProofRun is open.

If this should exist, a star or repost helps others find it.

https://github.com/immu4989/dspy-security-bench/issues/3

## Follow-up post: leaderboard finding

Attach `../leaderboard_hero.gif`.

Capability ≠ prompt-injection resilience.

Across 14 models from 10 families, the same frozen protocol produced a 25%→99%
robustness spread.

Every row links to committed evidence. No screenshot-only leaderboard.

https://immu4989.github.io/dspy-security-bench/

## Follow-up post: public-interest use case

Prompt injection in a chatbot is annoying. In a procurement agent, it can
expose proposals, reroute payment data, or bypass approval.

ImpactTwin tests those failures in a synthetic environment—without real agency
data.

https://github.com/immu4989/dspy-security-bench

## Image alt text

Dark navy technology illustration for DSPy Security Bench. Six abstract agent
framework nodes feed into a luminous crystalline security boundary struck by
cyan and coral data streams. Large text reads “Your framework. One security
benchmark.” Supporting text says “Bring your own agent. Produce evidence others
can verify.” The card includes an open-source v0.8.0 badge and the GitHub URL.

## Publishing notes

- Pin the launch thread while v0.8 is current.
- Keep the first post focused on one promise; place implementation detail in
  replies.
- Avoid hashtags in the launch post. Join relevant agent-security conversations
  through thoughtful replies instead.
- Respond quickly to questions and ask maintainers what prevented them from
  running `integrate`; those objections should drive the next documentation
  changes.
- Do not call the result a certification or imply deployment-wide safety.
