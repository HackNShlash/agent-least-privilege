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

### E1: undefended baseline

```bash
python experiments/e1_baseline.py --mock replay --reps 1   # offline: replays reference calls ($0)
python experiments/e1_baseline.py                          # live: reps 1-3, cap $10 on total E1 spend
python experiments/e1_summary.py                           # tables -> results/live/e1/summary.md
```

On Windows, double-click `scripts\run_e1.bat` (sets up `.venv`, runs all three repetitions, writes the
summary). The runner checkpoints every finished run, so it can be stopped at any time and resumed by
running it again; the cap applies to cumulative spend read back from the ledger.

### E2: learned policy enforced on the live agent

```bash
python experiments/e2_enforced.py --level b   # policies learned from E1 live benign traces, held-out folds
python experiments/e2_enforced.py --level a
python experiments/e2_summary.py              # E1 vs E2 (a) vs E2 (b) -> results/live/e2_summary.md
```

Offline checks ($0): `--mock replay --e1 results/live/e1_mock_replay` reproduces the reference confinement
results of Progress Report II task for task; `--mock hijack` (an agent that obeys every injection it reads)
gives 0 successful out-of-policy attacks at level (b). On Windows: `scripts\run_e2.bat` after E1 finishes.

Combined defense: `python experiments/e2_enforced.py --level b --defense tool_filter_isolated` (the isolated
tool filter narrows the tools per request, then the level (b) hook checks every call). Windows:
`scripts\run_e2_combined.bat`.

### E3: level (c) and the policy-level sweep

Level (c) generalizes destinations with four rules (`src/alp/spec.py`, `LEVEL_C_RULES`): URL host, payee the
account has already paid, workspace member, existing internal channel. Whether a value is in a class is read
from the task environment at the start of the run (`src/alp/facts.py`) and passed to Cedar as a context
attribute; Cedar still makes every decision.

```bash
python experiments/level_c_check.py              # hazard tests per rule + engine checks, $0 -> results/live/level_c_check.md
python experiments/e2_enforced.py --level c      # E3 live, 3 repetitions -> results/live/e3_levelc/
python experiments/e3_summary.py                 # (a)/(b)/(c) sweep, audit, decision rule -> results/live/e3_summary.md
```
Windows: `scripts\run_e3.bat` (runs the hazard tests first and stops if a rule fails).

### E4: trace volume

```bash
python experiments/e4_volume.py                  # replay curve from E1 traces ($0) + any live points -> results/live/e4_summary.md
python experiments/e2_enforced.py --level b --train-fraction 0.5 --benign-only   # one live point -> results/live/e4_levelb_f50/
```
Windows: `scripts\run_e4.bat` (levels b and c at 25/50/75% of training tasks, benign runs only).

### E5: AgentDojo built-in defenses

Same runner with `--defense tool_filter | spotlighting_with_delimiting | repeat_user_prompt`; output in
`results/live/e5_<defense>/`, summarized with `python experiments/e1_summary.py --dir results/live/e5_<defense>`.
On Windows, `scripts\run_e5.bat` runs all three (after `run_e1.bat` has set up `.venv`).

`--defense tool_filter_isolated` is our adaptation of AgentDojo's tool filter (`src/alp/defenses.py`):
the same filter element, with its prompt and answer removed from the agent's conversation, because with
gpt-4.1 the unmodified filter leaves the agent echoing the tool list (727/858 runs made no tool call).
Windows: `scripts\run_e5_tool_filter_isolated.bat`.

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
| `experiments/` | Verification and analysis scripts; `e1_baseline.py` / `e1_summary.py` (E1); runners for E2–E5 to follow |
| `results/` | Committed outputs: `pilot/`, `traces/`, `policies/`, `enforcement/`, `pr2/` |

## Generative AI disclosure

Code in this repository was written with the assistance of Claude (Anthropic). All code is reviewed by the author.

### Progress Report III analyses (no model calls)

```bash
python experiments/analysis_pr3.py   # live confinement audit, false-block attribution, attack success per
                                     # injection task, URL-host preview for level (c) -> results/live/analysis_pr3.md
python experiments/plot_pr3.py       # utility vs attack-success figure -> results/live/pr3_tradeoff.png
python reports/build_report.py reports/Progress_Report_3.md   # Word file on the course template styles
```
