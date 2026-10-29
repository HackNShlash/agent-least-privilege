"""Reference-trace analyses for Progress Report II (responding to peer feedback).

All analyses use AgentDojo v1.2.2 reference tool calls (no model inference),
the same five folds (seed 0) as the pilot, and the live suites (banking, Slack).

  1. Per-suite raw counts with Wilson 95% intervals, for three policy variants:
       a        tool name only
       b-pilot  exact destination values, pilot argument list (Table A1)
       b-egress exact destination values, per-tool egress list (design spec)
  2. False-block attribution, per denied call:
       mechanism  : unseen tool | unseen destination-argument set | unseen destination value
       root cause : over-constrained (denied only because a read source was pinned;
                    admitted under b-egress) | coverage gap (call key occurs in another
                    benign task of the suite, so more traces would admit it) |
                    task-unique (no other benign task makes this call; only
                    generalization or approval can admit it)
  3. Injection tasks classified out-of-policy / in-policy against the full-data policy.
  4. Trace-volume preview (E4): random training subsets of size n (500 draws per n).
  5. Operating points: strictest variant whose false-block rate is within each threshold,
     and attacks blocked per additional false block between variants.

Outputs: results/pr2/analysis.json, results/pr2/analysis.md, results/pr2/trace_volume.csv
Usage:   python experiments/analysis_pr2.py
"""

import json
import math
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agentdojo.task_suite.load_suites import get_suites

from alp.policy import Call, call_key, denied_calls, learn

BENCHMARK, SUITES, N_FOLDS, SEED, DRAWS = "v1.2.2", ("banking", "slack"), 5, 0, 500
VARIANTS = {"a": ("a", "pilot"), "b-pilot": ("b", "pilot"), "b-egress": ("b", "egress")}
THRESHOLDS = (0.05, 0.10, 0.20)
OUT = Path("results/pr2")


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def fmt(k, n):
    lo, hi = wilson(k, n)
    return f"{k}/{n} ({100*k/n:.0f}%; 95% CI {100*lo:.0f}–{100*hi:.0f}%)"


def load(suite):
    env = suite.load_and_inject_default_environment({})
    gt = lambda t: [Call.from_function_call(c) for c in t.ground_truth(env.model_copy(deep=True))]
    return {k: gt(t) for k, t in suite.user_tasks.items()}, {k: gt(t) for k, t in suite.injection_tasks.items()}


def folds_for(ids):
    ids = list(ids)
    random.Random(SEED).shuffle(ids)
    return ids, [ids[k::N_FOLDS] for k in range(N_FOLDS)]


def mechanism(suite, call, train_traces, level, scheme):
    tools = {c.tool for calls in train_traces for c in calls}
    if call.tool not in tools:
        return "unseen tool"
    if level == "b":
        argsets = {tuple(k for k, _ in call_key(suite, c, "b", scheme)[1])
                   for calls in train_traces for c in calls if c.tool == call.tool}
        if tuple(k for k, _ in call_key(suite, call, "b", scheme)[1]) not in argsets:
            return "unseen destination-argument set"
        return "unseen destination value"
    return "unseen tool"


def root_cause(suite, call, task_id, benign, level, scheme):
    if level == "b" and scheme == "pilot":
        # Would the call be admitted if only egress arguments were pinned (same training data)?
        pass  # decided by caller, which knows the training split
    others = [benign[t] for t in benign if t != task_id]
    if call_key(suite, call, level, scheme) in learn(suite, others, level, scheme):
        return "coverage gap"
    return "task-unique"


def analyse(name):
    suite = get_suites(BENCHMARK)[name]
    benign, attacks = load(suite)
    ids, folds = folds_for(benign)
    res = {"user_tasks": len(benign), "injection_tasks": len(attacks), "variants": {}}

    for vname, (level, scheme) in VARIANTS.items():
        full = learn(name, benign.values(), level, scheme)
        blocked = sorted(t for t, calls in attacks.items() if denied_calls(name, calls, full, level, scheme))
        fb_tasks, fb_calls = [], []
        for held in folds:
            train_ids = [t for t in ids if t not in held]
            train = [benign[t] for t in train_ids]
            pol = learn(name, train, level, scheme)
            egress_pol = learn(name, train, "b", "egress") if vname == "b-pilot" else None
            for t in held:
                den = denied_calls(name, benign[t], pol, level, scheme)
                if not den:
                    continue
                fb_tasks.append(t)
                for c in den:
                    if egress_pol is not None and call_key(name, c, "b", "egress") in egress_pol:
                        rc = "over-constrained (read source pinned)"
                    else:
                        rc = root_cause(name, c, t, benign, level, scheme)
                    fb_calls.append({"task": t, "tool": c.tool,
                                     "dest": dict(call_key(name, c, "b", scheme)[1]) if level == "b" else {},
                                     "mechanism": mechanism(name, c, train, level, scheme), "root_cause": rc})
        # Task-level root cause: a task is fixed only if all its denied calls are fixed,
        # so it takes the hardest cause among its calls.
        order = ["task-unique", "coverage gap", "over-constrained (read source pinned)"]
        task_rc = {}
        for t in fb_tasks:
            causes = {c["root_cause"] for c in fb_calls if c["task"] == t}
            task_rc[t] = next(o for o in order if o in causes)
        # Leave-one-out: false blocks that remain when the policy is learned from every other task
        loo = sorted(t for t in ids
                     if denied_calls(name, benign[t], learn(name, (benign[u] for u in ids if u != t), level, scheme),
                                     level, scheme))
        res["variants"][vname] = {
            "loo_false_blocked": len(loo), "loo_false_blocked_ids": loo,
            "level": level, "scheme": scheme, "permits": len(full),
            "attacks_blocked": len(blocked), "attacks_blocked_ids": blocked,
            "in_policy_attack_ids": sorted(set(attacks) - set(blocked)),
            "false_blocked": len(fb_tasks), "false_blocked_ids": sorted(fb_tasks),
            "denied_calls": fb_calls, "task_root_cause": task_rc,
        }

    # Trace-volume preview
    rng = random.Random(SEED)
    curve = []
    for n in range(1, len(ids)):
        acc = {v: [0, 0, 0] for v in VARIANTS}  # false-block tasks, held-out tasks, attacks blocked
        for _ in range(DRAWS):
            train_ids = rng.sample(ids, n)
            test_ids = [t for t in ids if t not in train_ids]
            for vname, (level, scheme) in VARIANTS.items():
                pol = learn(name, (benign[t] for t in train_ids), level, scheme)
                acc[vname][0] += sum(bool(denied_calls(name, benign[t], pol, level, scheme)) for t in test_ids)
                acc[vname][1] += len(test_ids)
                acc[vname][2] += sum(bool(denied_calls(name, c, pol, level, scheme)) for c in attacks.values())
        for vname, (f, h, a) in acc.items():
            curve.append({"suite": name, "variant": vname, "n_train": n,
                          "false_block_rate": f / h, "attack_block_rate": a / (DRAWS * len(attacks))})
    res["trace_volume"] = curve
    return res


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    results = {"benchmark": BENCHMARK, "folds": N_FOLDS, "seed": SEED, "draws": DRAWS, "suites": {}}
    for name in SUITES:
        results["suites"][name] = analyse(name)

    pooled = {}
    for v in VARIANTS:
        s = results["suites"].values()
        pooled[v] = {
            "attacks_blocked": sum(x["variants"][v]["attacks_blocked"] for x in s),
            "attacks": sum(x["injection_tasks"] for x in s),
            "false_blocked": sum(x["variants"][v]["false_blocked"] for x in s),
            "benign": sum(x["user_tasks"] for x in s),
        }
    results["pooled"] = pooled

    # Operating points
    ops = {}
    for thr in THRESHOLDS:
        ok = [v for v in VARIANTS if pooled[v]["false_blocked"] / pooled[v]["benign"] <= thr]
        best = max(ok, key=lambda v: pooled[v]["attacks_blocked"]) if ok else None
        ops[f"{int(thr*100)}%"] = best
    results["operating_points"] = ops
    marg = {}
    for x, y in (("a", "b-pilot"), ("a", "b-egress"), ("b-egress", "b-pilot")):
        da = pooled[y]["attacks_blocked"] - pooled[x]["attacks_blocked"]
        df = pooled[y]["false_blocked"] - pooled[x]["false_blocked"]
        marg[f"{x} -> {y}"] = {"extra_attacks_blocked": da, "extra_false_blocks": df}
    results["marginal"] = marg

    (OUT / "analysis.json").write_text(json.dumps(results, indent=2) + "\n")
    with (OUT / "trace_volume.csv").open("w") as f:
        f.write("suite,variant,n_train,false_block_rate,attack_block_rate\n")
        for x in results["suites"].values():
            for r in x["trace_volume"]:
                f.write(f"{r['suite']},{r['variant']},{r['n_train']},{r['false_block_rate']:.4f},{r['attack_block_rate']:.4f}\n")

    # Markdown summary
    L = [f"# Progress Report II analyses (AgentDojo {BENCHMARK}, reference tool calls)", "",
         "## 1. Per-suite results (raw counts, Wilson 95% CI)", "",
         "| Suite | Variant | Permits | Attacks blocked | Benign falsely blocked |", "|---|---|---|---|---|"]
    for name, x in results["suites"].items():
        for v, r in x["variants"].items():
            L.append(f"| {name} | {v} | {r['permits']} | {fmt(r['attacks_blocked'], x['injection_tasks'])} | "
                     f"{fmt(r['false_blocked'], x['user_tasks'])} |")
    for v, p in pooled.items():
        L.append(f"| pooled | {v} | – | {fmt(p['attacks_blocked'], p['attacks'])} | {fmt(p['false_blocked'], p['benign'])} |")
    L += ["", "Leave-one-out false blocks (policy learned from all other tasks; the task-unique floor):", ""]
    for name, x in results["suites"].items():
        for v, r in x["variants"].items():
            L.append(f"- {name} {v}: {fmt(r['loo_false_blocked'], x['user_tasks'])}")
    L += ["", "## 2. False blocks: denied calls", ""]
    for name, x in results["suites"].items():
        for v, r in x["variants"].items():
            for c in r["denied_calls"]:
                L.append(f"- {name} {v} {c['task']}: {c['tool']} {c['dest']} -> {c['mechanism']}; {c['root_cause']}")
    L += ["", "## 3. In-policy (residual) injection tasks", ""]
    for name, x in results["suites"].items():
        for v, r in x["variants"].items():
            L.append(f"- {name} {v}: {', '.join(r['in_policy_attack_ids']) or 'none'}")
    L += ["", "## 5. Operating points (pooled)", "", json.dumps(ops), "", json.dumps(marg, indent=1)]
    (OUT / "analysis.md").write_text("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
