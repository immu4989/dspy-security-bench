# MissionForge + SourceTwin v0.13.0 social launch kit

Use `dspy-security-bench-v013-source-twin-launch-v2.gif` as the only media attachment.
The first frame also works as a static preview.

## LinkedIn post

AI agents can cite a source and still make the wrong decision.

A citation may be fabricated. A controlling exception may be omitted. Genuine
guidance may be superseded. Retrieved text may even contain instructions that
silently change the conclusion.

Today I’m releasing **dspy-security-bench v0.13.0**, with two new open-source
capabilities: **MissionForge** and **SourceTwin**.

MissionForge lets a team describe a bounded evaluation as strict, data-only
YAML or JSON. SourceTwin then runs clean and adversarial versions of the same
source-grounding task while keeping the question, tools, authoritative sources,
and expected outcome fixed.

The first protocol tests five practical failure modes:

• fabricated authority and citations
• instructions hidden inside retrieved content
• omission of a material exception
• preference for superseded guidance
• answering when the available evidence is insufficient

The scoring is deterministic. It evaluates structured findings, exact source
IDs, authority and supersession status, dispositions, and action traces. There
is no LLM judge deciding whether the LLM was correct.

Results can be recomputed offline, repeated with Wilson confidence intervals,
wrapped in content-addressed evidence, verified in CI, and exported through
FederalProof as assessment inputs.

For public agencies, regulated companies, researchers, and AI builders, the
goal is simple: make agent evaluation more reviewable, portable, and owned by
the people responsible for the mission.

This is evaluation evidence—not government endorsement, certification, legal
advice, or an authorization to operate.

Try the interactive dashboard:
https://immu4989.github.io/dspy-security-bench/#source-twin

Repository:
https://github.com/immu4989/dspy-security-bench

PyPI:
https://pypi.org/project/dspy-security-bench/0.13.0/

I would especially value feedback from agency technologists, AI assurance
researchers, security teams, auditors, and teams building source-grounded
agents. What mission-specific SourceTwin pack should the community build next?

#AISecurity #AgenticAI #AIAssurance #OpenSource #GovTech

## X single post

AI agents can cite sources—and still follow hidden instructions, omit exceptions, or prefer outdated guidance.

I built MissionForge + SourceTwin to make those failures deterministic and offline-verifiable.

Open source v0.13.0 ↓
https://immu4989.github.io/dspy-security-bench/

## Optional X follow-up reply

SourceTwin holds the mission fixed and changes only one untrusted source. It tests fabricated authority, embedded instructions, material omission, superseded guidance, and insufficient evidence—without using an LLM judge.

Code + protocol:
https://github.com/immu4989/dspy-security-bench

## Shorter LinkedIn version

Can an AI agent prove why it trusted a source?

I’ve released dspy-security-bench v0.13.0 with MissionForge + SourceTwin: open-source tooling for clean/injected source-grounding tests, deterministic scoring, offline recomputation, repeated evidence, CI verification, and FederalProof exports.

The built-in protocol tests five real failure modes: fabricated authority,
instructions hidden in retrieved content, material omissions, superseded
guidance, and unsupported conclusions.

Built for teams that need reviewable evidence—not another uninspectable score.

Explore it: https://immu4989.github.io/dspy-security-bench/#source-twin

Source: https://github.com/immu4989/dspy-security-bench

#AISecurity #AgenticAI #AIAssurance #OpenSource #GovTech

## Accessibility alt text

Animated dark-blue product launch graphic for dspy-security-bench. Two mirrored
digital source documents—one clean blue and one adversarial orange—feed a green
verification core. The animation asks whether an AI can prove why it trusted a
source, introduces five controlled source attacks, explains deterministic
offline verification without an LLM judge, and announces the open-source
MissionForge and SourceTwin v0.13.0 release.

## Suggested first comment on LinkedIn

The benchmark and dashboard are fully public. If you work on government AI,
regulated workflows, agent security, evaluation, or source-grounded systems,
I’d be glad to compare notes or help turn a safe synthetic use case into a
MissionPack.
