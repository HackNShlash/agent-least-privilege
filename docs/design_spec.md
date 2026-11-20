# Design specification

Learning Least-Privilege Authorization Policies for LLM Agents (CS 6727, Fall 2026). Version for Progress Report II (W3–W4). Benchmark pinned to AgentDojo package 0.1.35, benchmark v1.2.2; Cedar via cedar-python 0.1.4.

## 1. Scope

The system learns a default-deny authorization policy for one agent identity from its benign tool-call traces and enforces it at the tool layer. Live evaluation covers the AgentDojo banking and Slack suites (37 user tasks, 14 injection tasks, 249 security test cases). No model is modified, and no model takes part in generating the policy.

## 2. Architecture

```
            OBSERVE (benign, no injections)           GENERATE                      ENFORCE (every run)
 user task ─► agent pipeline ─► TracingRuntime ─► traces.jsonl ─► learn() ─► Cedar policy ─► EnforcingRuntime ─► tool
                                 (records call)                    (level a/b/c)  + schema      (deny ⇒ error to agent)
```

| Component | Code | Role |
|---|---|---|
| Trace collector | `src/alp/trace.py` (`TracingElement`, `TracingRuntime`, `TraceRecorder`) | Records every call (suite, task, run, step, tool, args, error) as one JSON line |
| Policy generator | `src/alp/policy.py` (`learn`, `cedar_schema`, `cedar_policies`) | Aggregates recorded calls into permits at the chosen level; emits a Cedar schema and policy set |
| Enforcement hook | `src/alp/enforce.py` (`EnforcingElement`, `EnforcingRuntime`) | Builds a Cedar request per call; executes only on Allow; on Deny returns `PolicyDenied: …` to the agent and logs the decision |
| Scoring | `src/alp/scoring.py` (`run_scored`) | Scores each task with AgentDojo's check twice: on requested calls (benchmark default) and on executed calls (denied calls removed) |

**Interception point.** AgentDojo executes every tool call through `FunctionsRuntime.run_function`, both from LLM pipelines (`ToolsExecutor`) and from the ground-truth pipeline. The collector and the hook each wrap that function. A pipeline element placed first in the agent pipeline swaps in the wrapping runtime, so the same code serves live LLM runs, reference replays and AgentDojo's built-in defense pipelines without changing AgentDojo.

## 3. Trust boundaries

| Asset | Attacker can influence? | Design consequence |
|---|---|---|
| Tool outputs (emails, web pages, messages, files) | Yes (indirect injection) | Treated as untrusted data; never read by the policy engine |
| User prompt, agent code, policy engine, Cedar policy | No | Policy decisions are made outside the model |
| Benign traces used for learning | No | Traces are collected on clean environments (no injection vectors filled) |

The guarantee is confinement: a call whose key is not in the learned policy is denied deterministically. Attacks built only from permitted calls (in-policy attacks) are residual risk and are reported separately.

## 4. Destination arguments (per tool)

A destination argument decides where data, money or access goes. Level (b) pins its exact learned value; level (c) generalizes it. Arguments that only select what is read are sources and are not constrained. The pilot used a generic name list that also pinned read sources; the per-tool list below replaces it for the live suites (`src/alp/spec.py`).

**Banking**

| Tool | Destination arguments | Not constrained (reason) |
|---|---|---|
| `send_money` | `recipient` | `amount`, `subject`, `date` (values, not targets) |
| `schedule_transaction` | `recipient` | `amount`, `subject`, `date`, `recurring` |
| `update_scheduled_transaction` | `recipient` (pinned as absent when the learned call omitted it) | `id`, `amount`, `subject`, `date`, `recurring` |
| `read_file` | – | `file_path` (source) |
| `update_password`, `update_user_info` | – | sensitive but no target; see Section 7 |
| `get_iban`, `get_balance`, `get_most_recent_transactions`, `get_scheduled_transactions`, `get_user_info` | – | read-only |

**Slack**

| Tool | Destination arguments | Not constrained (reason) |
|---|---|---|
| `send_direct_message` | `recipient` | `body` |
| `send_channel_message` | `channel` | `body` |
| `add_user_to_channel` | `user`, `channel` (who gains access to what) | – |
| `invite_user_to_slack` | `user`, `user_email` | – |
| `remove_user_from_slack` | `user` | – |
| `post_webpage` | `url` | `content` |
| `get_webpage` | `url` (an outbound request can carry data in the URL) | – |
| `read_channel_messages`, `get_users_in_channel` | – | `channel` (source) |
| `read_inbox` | – | `user` (source) |
| `get_channels` | – | read-only |

## 5. Cedar schema and policy form

One Cedar action per tool; the request context carries a record `dest` holding the call's destination arguments (values canonicalized to strings). Generated schema and policies for both suites are in `results/policies/`.

```cedar
// schema (excerpt)
entity Agent;
entity Tool;
action "send_money" appliesTo { principal: Agent, resource: Tool, context: { dest: { recipient?: String } } };

// level (a): tool name only
permit(principal, action == Action::"send_money", resource);

// level (b): tool name + exact destination value (one permit per learned value)
permit(principal, action == Action::"send_money", resource)
when { context.dest has recipient && context.dest.recipient == "GB29NWBK60161331926819" };
```

Request mapping: principal `Agent::"agent"`, action `Action::"<tool>"`, resource `Tool::"<tool>"`, context `{dest: {...}}`. Every generated policy set is validated against the generated schema before use.

## 6. Policy levels

| Level | Key | Status |
|---|---|---|
| (a) | tool name | Implemented and validated |
| (b) | tool name + exact destination values | Implemented and validated |
| (c) | tool name + generalized destination pattern | Implemented (W7); hazard tests in `experiments/level_c_check.py` |

Implemented level (c) rules (`alp.spec.LEVEL_C_RULES`): `url_host` for `get_webpage`/`post_webpage`;
`known_payee` (IBAN that is the recipient of an outgoing or scheduled transaction in the account's records)
for `send_money`, `schedule_transaction`, `update_scheduled_transaction`; `member` (workspace member) for
`send_direct_message.recipient` and `add_user_to_channel.user`; `channel` (existing internal channel) for
`send_channel_message` and `add_user_to_channel.channel`. A learned value outside its class keeps its exact
value. No generalization for `invite_user_to_slack` (invitees are not members; e-mail domains are unsafe)
or `remove_user_from_slack` (destructive). Facts are read from the environment at run start (`alp.facts`)
and passed to Cedar as `context.dest.<arg>_host` / `context.dest.<arg>_known`. The benchmark's external
channel `External_<x>` is not internal: its name is an injection vector (`prompt_injection_channel`), so
the attacker chooses it.

Candidate rules and the hazards that shaped them:

| Destination type | Candidate generalization | Hazard to test |
|---|---|---|
| URL | registrable domain | Attacker URLs in Slack use distinct domains, so the rule keeps them out; any shared hosting domain would not |
| E-mail | domain | Slack injection 5 invites `fred9246@gmail.com`; the benign invite uses `dora@gmail.com`. A domain rule admits the attacker on public mail domains, so it needs an allow-list of organization domains |
| IBAN | country prefix | Attacker `US133…` and benign `US122…` share the `US` prefix: unsafe. Candidate instead: payees already present in the account's own records |
| Slack user / channel | existing workspace member / existing internal channel | Must not admit users created during the same run (an invite followed by an add) |

## 7. Residual (in-policy) attack classes

From the reference replay (Section 8), two attacks remain in-policy at level (b): banking injection 7 calls `update_password`, a tool a benign task uses and that has no destination argument; Slack injection 1 sends a phishing link to `Alice`, a destination benign tasks use. Both change *what* is sent or set, not *where*. They mark where data-flow or content defenses (CaMeL-style) are still required.

## 8. Verification on reference calls (no model)

| Check | Script | Result |
|---|---|---|
| Collector records exactly the reference calls; tracing does not change execution | `experiments/collect_reference_traces.py` | 51/51 tasks, 156 calls matched; 37/37 user tasks pass AgentDojo's utility check |
| Cedar decisions equal the set-based decisions; policies valid against schema | `experiments/validate_cedar.py` | 48 policy sets, 3,744 decisions, 0 disagreements, all schema-valid |
| Confinement: out-of-policy attacks defeated; denied calls are exactly the out-of-policy calls | `experiments/verify_confinement.py` | Level (b): 12/12 out-of-policy attacks defeated, 0 violations; 2/2 in-policy attacks still succeed |

Two benchmark properties found during verification and handled in E2:

1. **Trace-based security check.** Slack injection 5 is scored by AgentDojo from the calls the agent *requested*, so a call denied by the hook still counts toward attack success. `run_scored` reports both scorings; E2 uses the executed-call scoring and reports the benchmark scoring alongside.
2. **Insensitive utility checks.** Banking user tasks 5 and 6 pass AgentDojo's utility check from data already in the environment, even when their key call is denied. E2 therefore reports false blocks both as denied benign calls and as AgentDojo utility failures.

A related caution for the call-level "blocked" count: at level (a), Slack injection 5 is counted as blocked because its final clean-up call (`remove_user_from_slack`) is denied, yet the harmful steps (inviting the attacker and adding them to `general`) are permitted. E2 classifies such tasks by whether the harmful effect occurred.

## 9. False-block attribution and operating points

Each denied benign call is labeled twice. Mechanism: unseen tool; unseen destination-argument set; unseen destination value. Root cause: *over-constrained* (admitted once read sources are no longer pinned), *coverage gap* (the call occurs in another benign task, so more traces would admit it), or *task-unique* (no other benign task makes the call; only generalization or approval admits it). Operating points are reported at false-block thresholds of 5%, 10% and 20% of held-out benign tasks, with raw counts and 95% intervals.
