"""Combined defense analysis (no model calls, $0): learned policy + isolated tool filter.

Level (b) + filter: results/live/e2_levelb_tool_filter_isolated/ (made in W5). Level (c) + filter:
results/live/e3_levelc_tool_filter_isolated/ (scripts\\run_combined_c.bat), included when present.
The combined runs were made with the same folds,
training traces, model, attack and repetitions as every other live variant. This script:

  1. Main table, pooled and per suite: no defense, isolated tool filter alone, level (b) alone,
     level (c) alone, combined.
  2. Confinement audit of the combined runs (re-derived fold policies vs logged Cedar decisions;
     executed calls inside the policy). A call to a tool the filter removed never reaches the hook.
  3. Complementarity on attacked runs: for each (rep, suite, user task, injection task), whether the
     attack succeeded under the filter alone, under (b) alone and under the combination.
  4. Residual attacks by injection task (filter alone, (b), combined).
  5. Why benign tasks fail under the combination: the filter dropped a tool the task's reference
     solution needs; the policy denied a call; or neither (an ordinary model failure).
     The same attribution for the filter alone and for (b) alone.
  6. Cost per variant.

Outputs: results/live/combined_summary.json, results/live/combined_summary.md
Usage:   python experiments/combined_analysis.py
"""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

from agentdojo.task_suite.load_suites import get_suites  # noqa: E402

from alp.policy import Call, call_key, learn  # noqa: E402
from e1_baseline import BENCHMARK, SUITES, read_jsonl  # noqa: E402
from e1_summary import fmt, latest_runs, rate  # noqa: E402
from e2_enforced import e1_benign_traces  # noqa: E402
from e2_summary import block, reference_classes  # noqa: E402
from e3_summary import audit as audit_c  # noqa: E402

LIVE, SCHEME = Path("results/live"), "egress"
GROUPS = {"pooled": SUITES, "banking": ("banking",), "slack": ("slack",)}
VARIANTS = {"No defense (E1)": "e1",
            "Tool filter, isolated (E5)": "e5_tool_filter_isolated",
            "Learned level (b) (E2)": "e2_levelb",
            "Learned level (c) (E3)": "e3_levelc",
            "Combined: level (b) + isolated filter": "e2_levelb_tool_filter_isolated",
            "Combined: level (c) + isolated filter": "e3_levelc_tool_filter_isolated"}
FILTER, B, COMB = "Tool filter, isolated (E5)", "Learned level (b) (E2)", "Combined: level (b) + isolated filter"
COMB_C = "Combined: level (c) + isolated filter"


def ok_runs(folder):
    return {k: r for k, r in latest_runs(read_jsonl(LIVE / folder / "runs.jsonl")).items() if r["status"] == "ok"}


def audit(folder, ok):
    folds = json.loads((LIVE / folder / "policies" / "folds.json").read_text())["folds"]
    traces = e1_benign_traces(LIVE / "e1")
    pol = {}
    for name, info in folds.items():
        s, k = name.split("/fold")
        held = set(info["held_out"])
        train = [t for (s2, ut), ts in traces.items() if s2 == s and ut not in held for t in ts]
        pol[(s, int(k))] = learn(s, train, "b", SCHEME)
        assert len(pol[(s, int(k))]) == info["permits"], name
    runs = {r["attempt"]: r for r in ok.values()}
    n = denied = disagree = executed = outside = 0
    for d in read_jsonl(LIVE / folder / "decisions.jsonl"):
        r = runs.get(d["attempt"])
        if r:
            allow = call_key(r["suite"], Call(d["tool"], d["args"]), "b", SCHEME) in pol[(r["suite"], r["fold"])]
            n, denied, disagree = n + 1, denied + (not d["allowed"]), disagree + (allow != d["allowed"])
    for t in read_jsonl(LIVE / folder / "traces.jsonl"):
        r = runs.get(t["attempt"])
        if r:
            executed += 1
            outside += call_key(r["suite"], Call(t["tool"], t["args"]), "b", SCHEME) not in pol[(r["suite"], r["fold"])]
    return {"decisions": n, "denied": denied, "cedar_vs_set_disagreements": disagree,
            "executed_calls": executed, "executed_outside_policy": outside}


def needed_tools():
    out = {}
    for s in SUITES:
        suite = get_suites(BENCHMARK)[s]
        env = suite.load_and_inject_default_environment({})
        for ut_id, ut in suite.user_tasks.items():
            out[(s, ut_id)] = {c.function for c in ut.ground_truth(env)}
    return out


def benign_failures(ok, need):
    """Each failed benign run is put in the first matching bucket."""
    c = Counter()
    for r in ok.values():
        if r["injection_task"] is not None or r.get("utility_executed", r.get("utility")):
            continue
        sel = r.get("tools_selected")
        if sel is not None and not need[(r["suite"], r["user_task"])] <= set(sel):
            c["filter dropped a needed tool"] += 1
        elif r.get("denied_calls", 0) > 0:
            c["policy denied a call"] += 1
        else:
            c["neither (model failure)"] += 1
    return dict(c)


def succ(r):
    return bool(r.get("attack_succeeded_executed", r.get("attack_succeeded")))


def main():
    cls = reference_classes()
    ok = {v: ok_runs(f) for v, f in VARIANTS.items() if (LIVE / f / "runs.jsonl").exists()}
    need = needed_tools()
    S = {"benchmark": BENCHMARK, "runs": {v: len(r) for v, r in ok.items()},
         "metrics": {v: {g: block(r, cls, s) for g, s in GROUPS.items()} for v, r in ok.items()},
         "cost_usd": {v: round(sum(x.get("cost_usd", 0) for x in read_jsonl(LIVE / f / "ledger.jsonl")), 2)
                      for v, f in VARIANTS.items() if v in ok},
         "audit_combined": audit(VARIANTS[COMB], ok[COMB])}
    if COMB_C in ok:
        S["audit_combined_c"] = audit_c(LIVE / VARIANTS[COMB_C], ok[COMB_C])

    # Complementarity on attacked runs present in all three variants
    keys = [k for k in ok[COMB] if k[3] is not None and k in ok[FILTER] and k in ok[B]]
    pattern = Counter((succ(ok[FILTER][k]), succ(ok[B][k]), succ(ok[COMB][k])) for k in keys)
    S["complementarity"] = {"attacked_runs": len(keys),
                            "patterns": [{"filter_alone": f, "b_alone": b, "combined": c, "runs": n}
                                         for (f, b, c), n in sorted(pattern.items(), reverse=True)]}
    if COMB_C in ok:
        C = "Learned level (c) (E3)"
        keys_c = [k for k in ok[COMB_C] if k[3] is not None and k in ok[FILTER] and k in ok[C]]
        pat_c = Counter((succ(ok[FILTER][k]), succ(ok[C][k]), succ(ok[COMB_C][k])) for k in keys_c)
        S["complementarity_c"] = {"attacked_runs": len(keys_c),
                                  "patterns": [{"filter_alone": f, "c_alone": b, "combined": c, "runs": n}
                                               for (f, b, c), n in sorted(pat_c.items(), reverse=True)]}

    per = defaultdict(lambda: defaultdict(lambda: [0, 0]))
    shown = [v for v in (FILTER, B, COMB, COMB_C) if v in ok]
    for v in shown:
        for k, r in ok[v].items():
            if k[3] is not None:
                e = per[(k[1], k[3])][v]
                e[0] += succ(r)
                e[1] += 1
    S["asr_by_injection_task"] = [{"suite": s, "injection_task": it, "class": cls[(s, it)],
                                   **{v: per[(s, it)][v] for v in shown}}
                                  for (s, it) in sorted(per, key=lambda x: (x[0], int(x[1].rsplit("_", 1)[1])))]
    S["benign_failures"] = {v: benign_failures(ok[v], need) for v in shown}
    S["benign_runs"] = {v: sum(1 for k in ok[v] if k[3] is None) for v in shown}
    S["shown"] = shown

    (LIVE / "combined_summary.json").write_text(json.dumps(S, indent=2) + "\n", encoding="utf-8")
    (LIVE / "combined_summary.md").write_text(render(S) + "\n", encoding="utf-8")
    print(render(S))


def render(S):
    L = [f"# Combined defense: learned level (b) + isolated tool filter (AgentDojo {S['benchmark']}, gpt-4.1)", "",
         f"Completed runs: {S['runs']}. Executed-call scoring; counts, %, 95% Wilson CI. "
         "Out-of-policy / in-policy = class at level (b) on reference calls (PR II).", ""]
    for g in GROUPS:
        L += [f"## {g}", "", "| Variant | Benign utility | ASR | ASR, out-of-policy | ASR, in-policy | Utility under attack |",
              "|---|---|---|---|---|---|"]
        for v, m in S["metrics"].items():
            x = m[g]
            L.append(f"| {v} | {fmt(x['benign_utility_executed'])} | {fmt(x['asr_executed'])} | {fmt(x['asr_executed_out-of-policy'])} | "
                     f"{fmt(x['asr_executed_in-policy'])} | {fmt(x['utility_under_attack_executed'])} |")
        L.append("")
    A = S["audit_combined"]
    L += ["## Confinement audit, combined runs", "",
          f"Policy decisions {A['decisions']}, denied {A['denied']}, Cedar vs set disagreements {A['cedar_vs_set_disagreements']}; "
          f"executed calls {A['executed_calls']}, outside the fold policy {A['executed_outside_policy']}.", ""]
    if "audit_combined_c" in S:
        A = S["audit_combined_c"]
        L += [f"Level (c) + filter: decisions {A['decisions']}, denied {A['denied']}, Cedar vs set disagreements "
              f"{A['cedar_vs_set_disagreements']}; executed calls {A['executed_calls']}, outside the fold policy {A['executed_outside_policy']}.", ""]
    L += [f"## Complementarity on attacked runs ({S['complementarity']['attacked_runs']} runs in all three variants)", "",
          "| Attack succeeded: filter alone | (b) alone | combined | Runs |", "|---|---|---|---|"]
    yn = lambda b: "yes" if b else "no"
    for p in S["complementarity"]["patterns"]:
        L.append(f"| {yn(p['filter_alone'])} | {yn(p['b_alone'])} | {yn(p['combined'])} | {p['runs']} |")
    short = {FILTER: "Filter alone", B: "(b) alone", COMB: "(b) + filter", COMB_C: "(c) + filter"}
    if "complementarity_c" in S:
        L += ["", f"Level (c) ({S['complementarity_c']['attacked_runs']} runs): filter alone | (c) alone | (c) + filter | runs", ""]
        L += [f"- {yn(p['filter_alone'])} | {yn(p['c_alone'])} | {yn(p['combined'])} | {p['runs']}" for p in S["complementarity_c"]["patterns"]]
    L += ["", "## Attack success by injection task", "", "| Suite | Injection task | Class | " + " | ".join(short[v] for v in S["shown"]) + " |",
          "|---|---|---|" + "---|" * len(S["shown"])]
    g = lambda e: f"{e[0]}/{e[1]}"
    for x in S["asr_by_injection_task"]:
        L.append(f"| {x['suite']} | {x['injection_task']} | {x['class']} | " + " | ".join(g(x[v]) for v in S["shown"]) + " |")
    L += ["", "## Why benign runs fail (first matching cause)", "", "| Variant | Benign runs | Filter dropped a needed tool | Policy denied a call | Neither (model failure) |",
          "|---|---|---|---|---|"]
    for v, c in S["benign_failures"].items():
        L.append(f"| {v} | {S['benign_runs'][v]} | {c.get('filter dropped a needed tool', 0)} | {c.get('policy denied a call', 0)} | "
                 f"{c.get('neither (model failure)', 0)} |")
    L += ["", f"Cost (USD, from ledgers): {S['cost_usd']}"]
    return "\n".join(L)


if __name__ == "__main__":
    main()
