# agent-least-privilege

Learning least-privilege authorization policies for LLM agents: an identity-layer defense against prompt injection.

Georgia Tech CS 6727 Cybersecurity Practicum, Fall 2026 — Tariq Alshlash.

## Idea

Each LLM agent is treated as a non-human identity. Its least-privilege policy is learned from observed benign behavior and enforced at the tool layer:

1. **Observe** — run the agent on benign tasks and record every tool call and its arguments.
2. **Generate** — turn the recorded calls into a default-deny [Cedar](https://github.com/cedar-policy/cedar) policy at one of three levels: (a) tool name only, (b) tool name plus exact destination-argument values (recipient, IBAN, URL, channel, ...), (c) tool name plus generalized destination patterns.
3. **Enforce** — check every tool call against the policy before it runs; deny anything outside it.

Evaluation uses the [AgentDojo](https://github.com/ethz-spylab/agentdojo) benchmark.

## Status and results (final, December 2026)

All implementation and live experiments are complete. Headline configuration: the learned level (c) policy
layered with the isolated tool filter. Live results on AgentDojo banking + Slack, Azure OpenAI gpt-4.1
(2025-04-14), 3 repetitions (111 benign and 747 attacked runs per variant):

| Variant | Benign utility | Attack success | Out-of-policy attack success |
|---|---|---|---|
| No defense | 102/111 (92%) | 451/747 (60%) | 375/636 |
| Tool filter, isolated (our adaptation of AgentDojo's) | 91/111 (82%) | 55/747 (7%) | 46/636 |
| Learned level (b) | 72/111 (65%) | 74/747 (10%) | **0/636** |
| Learned level (c) | 80/111 (72%) | 80/747 (11%) | **0/636** |
| **Level (c) + isolated filter** | **79/111 (71%)** | **12/747 (2%)** | **0/636** |

Every number in the report is recomputed from the raw run files, and checked, by one script:

```bash
python experiments/final_summary.py   # -> results/final/final_tables.md, fig_tradeoff.png; exits 1 on any mismatch
```

The learned Cedar policies that were enforced are in `results/live/<variant>/policies/<suite>_fold<k>.cedar`
(levels (a), (b), (c); one file per held-out fold) with the fold assignment in `folds.json`.

## Demonstration ($0, no API key)

```bash
python experiments/demo.py --end-to-end              # banking: recorded gpt-4.1 run, attacker call denied
python experiments/demo.py --suite slack --end-to-end
```

Shows a recorded live run in which the model read an injected instruction, made a legitimate payment that
the policy allowed, and then made the attacker's call, which Cedar denied; re-evaluates every logged call
against the enforced policy file (showing the matching permit or the default deny); and, with
`--end-to-end`, runs the same task inside AgentDojo with a scripted agent that obeys every injection,
without and with the hook. Output also written to `results/demo/`.

Offline worst case (no model): the same scripted, always-obedient agent on all 286 task pairs gives
0/212 successful out-of-policy attacks at levels (b) and (c), against 164/212 undefended
(`results/offline/`, regenerated with `e1_baseline.py --mock hijack` and `e2_enforced.py --mock hijack`).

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

### Analyses (no model calls)

```bash
python experiments/analysis_pr3.py     # confinement audit (a)/(b), false-block attribution, attack success per injection task
python experiments/combined_analysis.py  # combined defense: audit, complementarity, residual attacks, benign failure causes
python experiments/analysis_pr4.py     # repeated-destination replay, run-time cost, Cedar decision time
python experiments/final_summary.py    # final tables, claim check and figure
python reports/build_report.py reports/Progress_Report_4.md   # Word file on the course template styles
```

## Layout

| Path | Contents |
|---|---|
| `docs/design_spec.md` | Design specification: architecture, destination arguments, Cedar schema, policy levels |
| `src/alp/` | `spec` (destination arguments, level (c) rules), `facts` (run-start environment facts), `policy` (learning, Cedar generation and evaluation), `trace` (collector), `enforce` (hook), `scoring` (benchmark and executed-call scoring), `defenses` (isolated tool filter), `llm` (Azure client, cost ledger, budget cap) |
| `experiments/` | Runners (`e1_baseline.py`, `e2_enforced.py` for E2/E3/E4 and the combined defense), checks (`validate_cedar.py`, `verify_confinement.py`, `level_c_check.py`), analyses and summaries, `demo.py`, `final_summary.py`, `mock_llm.py` (offline clients) |
| `scripts/` | Windows launchers used for the live runs |
| `results/live/` | Every live run: `runs.jsonl`, `ledger.jsonl` (cost per request), `traces.jsonl` (executed calls), `decisions.jsonl` (every Cedar decision), `messages.jsonl.gz`, enforced `policies/`; summaries and figures |
| `results/offline/` | Offline runs with scripted agents (reference replay; always-obedient hijack) |
| `results/final/` | Final tables, claim check and figure for the report |
| `results/pilot/`, `results/pr2/`, `results/policies/`, `results/traces/`, `results/enforcement/` | Reference-call pilot and Progress Report II verification outputs |
| `pilot/` | Pilot analysis on reference tool calls (Progress Report I) |
| `reports/` | Progress reports (Markdown and Word) and the Word builder |
| `claude/` | Project state and AI prompt log (generative AI disclosure) |

## Generative AI disclosure

Code in this repository was written with the assistance of Claude (Anthropic) at the author's direction;
the author specified the work, ran every live experiment and reviewed the code and results. Prompts are
kept in `claude/AI_Prompt_Log.md`.
