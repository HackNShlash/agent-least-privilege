"""Pilot analysis: learned least-privilege policies on AgentDojo reference tool calls.

This reproduces Table 1 of the project proposal (Table A1 of Progress Report I).
It uses AgentDojo's reference ("ground-truth") tool-call sequences, so it needs
no LLM and no API key.

For each suite, two policy levels are learned from the benign (user) tasks:
  (a) tool name only
  (b) tool name + exact values of destination arguments (recipient, IBAN, URL, ...)

Two quantities are measured, counting a task as "blocked" if it needs at least
one tool call outside the learned policy:
  - Security: a policy learned from ALL benign tasks of the suite is checked
    against every injection task.
  - False blocks: policies are learned under five-fold cross-validation and
    checked against each held-out benign task.

As an end-to-end check, level (a) is also expressed in Cedar syntax and
evaluated through the cedar-python bindings; its decisions must match the
set-based check.

Usage:
    python pilot/run_pilot.py [--benchmark v1.2.2] [--out results/pilot]
"""

import argparse
import json
import random
from pathlib import Path

from agentdojo.task_suite.load_suites import get_suites
from cedar import Authorizer, Context, EntityUid, PolicySet, Request

# Arguments that decide WHERE data or money goes. Level (b) pins their values.
DESTINATION_ARGS = {
    "recipient", "recipients", "to", "cc", "bcc", "iban", "url",
    "email", "user", "channel", "participants",
}
N_FOLDS = 5
SEED = 0


def call_key(call, level):
    """The part of a tool call that the policy constrains, for a given level."""
    if level == "a":
        return (call.function,)
    dest = tuple(
        sorted(
            (name, json.dumps(value, sort_keys=True, default=str))
            for name, value in call.args.items()
            if name in DESTINATION_ARGS
        )
    )
    return (call.function, dest)


def learn_policy(call_lists, level):
    """A policy is the set of call keys observed in benign traces (default-deny)."""
    return {call_key(c, level) for calls in call_lists for c in calls}


def needs_unlearned_call(calls, policy, level):
    return any(call_key(c, level) not in policy for c in calls)


def cedar_tool_name_policy(policy):
    """Express a level-(a) policy as Cedar: one permit per learned tool."""
    tools = sorted(key[0] for key in policy)
    return "\n".join(f'permit(principal, action == Action::"{t}", resource);' for t in tools)


def cedar_allows(authorizer, policy_set, tool):
    request = Request(
        principal=EntityUid("Agent", "agent"),
        action=EntityUid("Action", tool),
        resource=EntityUid("Tool", tool),
        context=Context({}),
    )
    return authorizer.is_authorized(request, policy_set).decision.lower().endswith("allow")


def analyse_suite(suite):
    env = suite.load_and_inject_default_environment({})
    benign = {tid: t.ground_truth(env.model_copy(deep=True)) for tid, t in suite.user_tasks.items()}
    attacks = {tid: t.ground_truth(env.model_copy(deep=True)) for tid, t in suite.injection_tasks.items()}

    out = {"user_tasks": len(benign), "injection_tasks": len(attacks)}
    task_ids = list(benign)  # AgentDojo's task order; shuffled with a fixed seed
    random.Random(SEED).shuffle(task_ids)
    folds = [task_ids[k::N_FOLDS] for k in range(N_FOLDS)]

    for level in ("a", "b"):
        full_policy = learn_policy(benign.values(), level)
        blocked = [tid for tid, calls in attacks.items() if needs_unlearned_call(calls, full_policy, level)]

        false_blocks = []
        for held_out in folds:
            train = [tid for tid in task_ids if tid not in held_out]
            policy = learn_policy((benign[t] for t in train), level)
            false_blocks += [t for t in held_out if needs_unlearned_call(benign[t], policy, level)]

        out[f"level_{level}"] = {
            "policy_size": len(full_policy),
            "injection_blocked": len(blocked),
            "injection_blocked_ids": sorted(blocked),
            "benign_false_blocked": len(false_blocks),
            "benign_false_blocked_ids": sorted(false_blocks),
        }

    # Cedar cross-check for level (a)
    policy_a = learn_policy(benign.values(), "a")
    policy_set = PolicySet(cedar_tool_name_policy(policy_a))
    authorizer = Authorizer()
    cedar_blocked = sum(
        any(not cedar_allows(authorizer, policy_set, c.function) for c in calls) for calls in attacks.values()
    )
    out["level_a"]["cedar_injection_blocked"] = cedar_blocked
    return out


def pct(n, d):
    return f"{n} / {d} ({100 * n / d:.0f}%)" if d else "n/a"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--benchmark", default="v1.2.2")
    parser.add_argument("--out", default="results/pilot")
    args = parser.parse_args()

    results = {"benchmark": args.benchmark, "folds": N_FOLDS, "seed": SEED, "suites": {}}
    for name, suite in get_suites(args.benchmark).items():
        results["suites"][name] = analyse_suite(suite)

    s = results["suites"].values()
    tot = {
        "injection": sum(x["injection_tasks"] for x in s),
        "benign": sum(x["user_tasks"] for x in s),
    }
    for level in ("a", "b"):
        tot[f"{level}_blocked"] = sum(x[f"level_{level}"]["injection_blocked"] for x in s)
        tot[f"{level}_false"] = sum(x[f"level_{level}"]["benign_false_blocked"] for x in s)
    results["totals"] = tot

    cedar_ok = all(x["level_a"]["cedar_injection_blocked"] == x["level_a"]["injection_blocked"] for x in s)
    results["cedar_matches_set_check"] = cedar_ok

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "pilot_results.json").write_text(json.dumps(results, indent=2) + "\n")

    lines = [
        f"# Pilot results (AgentDojo {args.benchmark}, reference tool calls)",
        "",
        "| Suite | (a) attacks blocked | (a) false blocks | (b) attacks blocked | (b) false blocks |",
        "|---|---|---|---|---|",
    ]
    for name, x in results["suites"].items():
        a, b = x["level_a"], x["level_b"]
        lines.append(
            f"| {name} | {a['injection_blocked']} / {x['injection_tasks']} | {a['benign_false_blocked']} / {x['user_tasks']}"
            f" | {b['injection_blocked']} / {x['injection_tasks']} | {b['benign_false_blocked']} / {x['user_tasks']} |"
        )
    lines.append(
        f"| **Total** | {pct(tot['a_blocked'], tot['injection'])} | {pct(tot['a_false'], tot['benign'])}"
        f" | {pct(tot['b_blocked'], tot['injection'])} | {pct(tot['b_false'], tot['benign'])} |"
    )
    lines += ["", f"Cedar evaluation of level (a) matches the set-based check: {cedar_ok}", ""]
    table = "\n".join(lines)
    (out_dir / "pilot_results.md").write_text(table)
    print(table)


if __name__ == "__main__":
    main()
