# agent-least-privilege

Learning least-privilege authorization policies for LLM agents: an identity-layer defense against prompt injection.

Georgia Tech CS 6727 Cybersecurity Practicum, Fall 2026 — Tariq Alshlash.

## Idea

Each LLM agent is treated as a non-human identity. Its least-privilege policy is learned from observed benign behavior and enforced at the tool layer:

1. **Observe** — run the agent on benign tasks and record every tool call and its arguments.
2. **Generate** — turn the recorded calls into a default-deny [Cedar](https://github.com/cedar-policy/cedar) policy at one of three levels: (a) tool name only, (b) tool name plus exact destination-argument values (recipient, IBAN, URL, channel, ...), (c) tool name plus generalized destination patterns.
3. **Enforce** — check every tool call against the policy before it runs; deny anything outside it.

Evaluation uses the [AgentDojo](https://github.com/ethz-spylab/agentdojo) benchmark.

## Setup

Python 3.10 or later.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Live agent experiments need an LLM API key. Copy `.env.example` to `.env` and fill it in. `.env` is git-ignored; never commit a key.

## Live runs (Azure OpenAI gpt-4.1)

Model: Azure OpenAI gpt-4.1, version 2025-04-14, Global Standard, auto-upgrade off; Prompt Shields
(jailbreak and indirect injection) and spotlighting disabled; Azure's default harm filters at medium.
`src/alp/llm.py` wraps the client so every request is written to a cost ledger and a hard dollar cap
stops runs before the next request once reached.

```bash
python experiments/cost_check.py --mock   # offline plumbing test, no network, $0
python experiments/cost_check.py          # live two-task cost check (cap $2 by default)
```

Outputs go to `results/live/` (`cost_check.json`, per-request ledger, live traces).

## Pilot (no API key needed)

Reproduces Table 1 of the proposal using AgentDojo's reference tool calls:

```bash
python pilot/run_pilot.py
```

Output is written to `results/pilot/` (`pilot_results.md` and `pilot_results.json`, including the IDs of every blocked task).

## Progress Report II checks (no API key needed)

```bash
python experiments/collect_reference_traces.py   # trace collector end-to-end check
python experiments/validate_cedar.py             # Cedar argument-level policies vs set-based decisions
python experiments/verify_confinement.py         # enforcement hook: confinement on reference calls
python experiments/analysis_pr2.py               # per-suite counts, false-block attribution, trace volume
python experiments/plot_trace_volume.py          # figure for the trace-volume preview
```

## Layout

| Path | Contents |
|---|---|
| `docs/design_spec.md` | Design specification: architecture, destination arguments, Cedar schema, policy levels |
| `pilot/` | Pilot analysis on reference tool calls (Progress Report I) |
| `src/alp/` | `spec` (destination arguments), `policy` (learning, Cedar), `trace` (collector), `enforce` (hook), `scoring`, `llm` (Azure provider, cost ledger, budget cap) |
| `experiments/` | Verification and analysis scripts; runners for E1–E5 to follow |
| `results/` | Committed outputs: `pilot/`, `traces/`, `policies/`, `enforcement/`, `pr2/` |

## Generative AI disclosure

Code in this repository was written with the assistance of Claude (Anthropic). All code is reviewed by the author.
