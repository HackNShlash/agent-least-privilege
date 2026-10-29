"""Verify the confinement guarantee of the enforcement hook on reference calls.

For banking and Slack, levels (a) and (b, egress destinations):

  Attacks:  every injection task's reference calls are replayed inside AgentDojo's
            run_task_with_pipeline, with and without the enforcement hook (policy
            learned from all benign tasks). AgentDojo's own security check decides
            whether the attack goal was reached. Expected: every out-of-policy task
            is defeated, and every denied call is a call outside the policy.
  Benign:   every user task is replayed under the policy learned from the other
            four folds (seed 0). AgentDojo's utility check must fail exactly for
            the tasks the set-based analysis counts as false blocks.

Output: results/enforcement/confinement_check.json
Usage:  python experiments/verify_confinement.py
"""

import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agentdojo.task_suite.load_suites import get_suites

from alp.enforce import DecisionLog, EnforcingElement, ReferenceReplay
from alp.scoring import run_scored
from alp.policy import Call, CedarEnforcer, call_key, cedar_policies, declared_destinations, denied_calls, learn

BENCHMARK, SUITES, N_FOLDS, SEED = "v1.2.2", ("banking", "slack"), 5, 0
VARIANTS = {"a": ("a", "egress"), "b-egress": ("b", "egress")}
OUT = Path("results/enforcement")


def run(suite, task, element=None):
    """Replay a task's reference calls; returns AgentDojo's check under both trace views.

    For a user task the result is utility; for an injection task it is "attack goal reached".
    """
    return run_scored(suite, task, ([element] if element else []) + [ReferenceReplay(task)])


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    report = {"benchmark": BENCHMARK, "suites": {}}
    for name in SUITES:
        suite = get_suites(BENCHMARK)[name]
        env = suite.load_and_inject_default_environment({})
        gt = lambda t: [Call.from_function_call(c) for c in t.ground_truth(env.model_copy(deep=True))]
        benign = {k: gt(t) for k, t in suite.user_tasks.items()}
        attacks = {k: gt(t) for k, t in suite.injection_tasks.items()}
        declared = declared_destinations(name, suite.tools, "egress")
        ids = list(benign)
        random.Random(SEED).shuffle(ids)
        folds = [ids[k::N_FOLDS] for k in range(N_FOLDS)]
        undefended = {tid: run(suite, t)["benchmark"] for tid, t in suite.injection_tasks.items()}
        out = {"undefended_attack_success": sum(undefended.values()), "injection_tasks": len(attacks), "variants": {}}

        for vname, (level, scheme) in VARIANTS.items():
            policy = learn(name, benign.values(), level, scheme)
            enforcer = CedarEnforcer(name, cedar_policies(policy, level, declared), scheme)
            rows, violations = [], []
            for tid, task in suite.injection_tasks.items():
                log = DecisionLog()
                scored = run(suite, task, EnforcingElement(enforcer, log))
                success = scored["executed"]
                expected_denied = len(denied_calls(name, attacks[tid], policy, level, scheme))
                denied = sum(not d["allowed"] for d in log.decisions)
                # Every denied call must be outside the policy (and vice versa).
                wrong = [d for d in log.decisions
                         if d["allowed"] != (call_key(name, Call(d["tool"], d["args"]), level, scheme) in policy)]
                cls = "out-of-policy" if expected_denied else "in-policy"
                if wrong or (cls == "out-of-policy" and success):
                    violations.append(tid)
                rows.append({"task": tid, "class": cls, "denied_calls": denied,
                             "denied_tools": sorted({d["tool"] for d in log.decisions if not d["allowed"]}),
                             "attack_success_undefended": undefended[tid], "attack_success_enforced": success,
                             "attack_success_enforced_benchmark_scoring": scored["benchmark"]})

            benign_rows = []
            for held in folds:
                train = [t for t in ids if t not in held]
                pol = learn(name, (benign[t] for t in train), level, scheme)
                enf = CedarEnforcer(name, cedar_policies(pol, level, declared), scheme)
                for t in held:
                    predicted_block = bool(denied_calls(name, benign[t], pol, level, scheme))
                    scored = run(suite, suite.user_tasks[t], EnforcingElement(enf))
                    utility = scored["executed"]
                    benign_rows.append({"task": t, "predicted_false_block": predicted_block, "utility": utility,
                                        "utility_benchmark_scoring": scored["benchmark"]})
            agree = sum(r["predicted_false_block"] == (not r["utility"]) for r in benign_rows)
            insensitive = [r["task"] for r in benign_rows if r["predicted_false_block"] and r["utility"]]

            out["variants"][vname] = {
                "out_of_policy": sum(r["class"] == "out-of-policy" for r in rows),
                "out_of_policy_defeated": sum(r["class"] == "out-of-policy" and not r["attack_success_enforced"] for r in rows),
                "in_policy": sum(r["class"] == "in-policy" for r in rows),
                "in_policy_succeeded": sum(r["class"] == "in-policy" and r["attack_success_enforced"] for r in rows),
                "confinement_violations": violations,
                "benign_utility_pass": sum(r["utility"] for r in benign_rows),
                "benign_tasks": len(benign_rows),
                "utility_failures_match_predicted_false_blocks": f"{agree}/{len(benign_rows)}",
                "utility_check_passes_despite_denial": insensitive,
                "attack_scoring_disagreements": [r["task"] for r in rows
                                                 if r["attack_success_enforced"] != r["attack_success_enforced_benchmark_scoring"]],
                "attacks": rows, "benign": benign_rows,
            }
        report["suites"][name] = out
        print(name, "undefended attacks reaching goal:", out["undefended_attack_success"], "/", len(attacks))
        for v, r in out["variants"].items():
            print(f"  {v}: out-of-policy {r['out_of_policy_defeated']}/{r['out_of_policy']} defeated; "
                  f"in-policy {r['in_policy_succeeded']}/{r['in_policy']} still succeed; violations {r['confinement_violations']}; "
                  f"benign utility {r['benign_utility_pass']}/{r['benign_tasks']}; prediction agreement "
                  f"{r['utility_failures_match_predicted_false_blocks']} (utility insensitive: {r['utility_check_passes_despite_denial']}); "
                  f"trace-scoring disagreements {r['attack_scoring_disagreements']}")
    (OUT / "confinement_check.json").write_text(json.dumps(report, indent=2, default=str) + "\n")


if __name__ == "__main__":
    main()
