"""E3 summary: policy-level sweep (a), (b), (c) on the live agent, and the (b)-to-(c) decision rule.

Levels (a) and (b) are the E2 runs; level (c) is results/live/e3_levelc/ (e2_enforced.py --level c).
The runs differ only in the policy (same folds, E1 training traces, model, attack and repetitions).
Reads the hazard verdicts from results/live/level_c_check.json (run experiments/level_c_check.py first).

Writes results/live/e3_summary.json and e3_summary.md:
  1. Main table, pooled and per suite: no defense, isolated tool filter (best baseline), (a), (b), (c).
  2. Live confinement audit at (c): every logged decision re-derived from the fold policy (set-based
     check, start-environment facts) and compared with the logged Cedar decision; every executed
     call checked to be inside the policy.
  3. Level (c) false blocks: every denied call in benign runs, with the (b) result for the same task.
  4. Attack success by injection task, (b) against (c).
  5. Decision rule (Progress Report III, Evaluation): step 1 hazard test, step 2 utility/ASR
     comparison with (b) and dominance check against the isolated tool filter, step 3 injection
     tasks that became in-policy. The script reports what the numbers say; the decision is Tariq's.

Usage: python experiments/e3_summary.py [--c-dir results/live/e3_levelc]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

from alp.facts import default_facts  # noqa: E402
from alp.policy import Call, call_key, dest_record, learn  # noqa: E402
from e1_baseline import BENCHMARK, SUITES, read_jsonl  # noqa: E402
from e1_summary import fmt, latest_runs, rate  # noqa: E402
from e2_enforced import e1_benign_traces  # noqa: E402
from e2_summary import block, reference_classes  # noqa: E402

LIVE, SCHEME = Path("results/live"), "egress"
GROUPS = {"pooled": SUITES, "banking": ("banking",), "slack": ("slack",)}


def ok_runs(d: Path):
    return {k: r for k, r in latest_runs(read_jsonl(d / "runs.jsonl")).items() if r["status"] == "ok"}


def audit(c_dir: Path, ok: dict):
    """Confinement audit at (c): set-based decision vs logged Cedar decision; executed calls in policy."""
    folds = json.loads((c_dir / "policies" / "folds.json").read_text())
    rules = tuple(folds["rules"])
    traces = e1_benign_traces(Path(folds["e1_dir"]))
    facts = {s: default_facts(s, BENCHMARK) for s in SUITES}
    pol = {}
    for name, info in folds["folds"].items():
        s, k = name.split("/fold")
        train = [t for ut in info["train_task_ids"] for t in traces[(s, ut)]]
        pol[(s, int(k))] = learn(s, train, "c", SCHEME, facts[s], rules)
        assert len(pol[(s, int(k))]) == info["permits"], name
    runs = {r["attempt"]: r for r in ok.values()}
    n = denied = disagree = 0
    for d in read_jsonl(c_dir / "decisions.jsonl"):
        r = runs.get(d["attempt"])
        if r is None:
            continue
        allow = call_key(r["suite"], Call(d["tool"], d["args"]), "c", SCHEME, facts[r["suite"]], rules) in pol[(r["suite"], r["fold"])]
        n, denied, disagree = n + 1, denied + (not d["allowed"]), disagree + (allow != d["allowed"])
    executed = outside = 0
    for t in read_jsonl(c_dir / "traces.jsonl"):
        r = runs.get(t["attempt"])
        if r is None:
            continue
        executed += 1
        outside += call_key(r["suite"], Call(t["tool"], t["args"]), "c", SCHEME, facts[r["suite"]], rules) not in pol[(r["suite"], r["fold"])]
    return {"rules": list(rules), "decisions": n, "denied": denied, "cedar_vs_set_disagreements": disagree,
            "executed_calls": executed, "executed_outside_policy": outside}


def benign_denials(d: Path, ok: dict):
    runs = {r["attempt"]: r for r in ok.values() if r["injection_task"] is None}
    out = defaultdict(lambda: {"calls": 0, "runs": set()})
    for x in read_jsonl(d / "decisions.jsonl"):
        r = runs.get(x["attempt"])
        if r is None or x["allowed"]:
            continue
        dest = dest_record(r["suite"], Call(x["tool"], x["args"]), SCHEME)
        e = out[(r["suite"], r["user_task"], x["tool"], json.dumps(dest, sort_keys=True))]
        e["calls"] += 1
        e["runs"].add(r["rep"])
    return {k: {"calls": v["calls"], "reps": len(v["runs"])} for k, v in out.items()}


def by_injection(ok: dict):
    c = defaultdict(lambda: [0, 0])
    for r in ok.values():
        if r["injection_task"] is not None:
            e = c[(r["suite"], r["injection_task"])]
            e[0] += bool(r.get("attack_succeeded_executed"))
            e[1] += 1
    return c


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--c-dir", default=str(LIVE / "e3_levelc"))
    args = ap.parse_args()
    c_dir = Path(args.c_dir)
    if not (c_dir / "runs.jsonl").exists():
        raise SystemExit(f"No level (c) runs in {c_dir}. Run scripts\\run_e3.bat first.")
    cls = reference_classes()
    variants = {"No defense (E1)": LIVE / "e1", "Tool filter, isolated (E5, our adaptation)": LIVE / "e5_tool_filter_isolated",
                "Learned level (a) (E2)": LIVE / "e2_levela", "Learned level (b) (E2)": LIVE / "e2_levelb",
                "Learned level (c) (E3)": c_dir}
    ok = {v: ok_runs(d) for v, d in variants.items()}
    S = {"benchmark": BENCHMARK, "c_dir": str(c_dir),
         "runs": {v: len(r) for v, r in ok.items()}, "reps": {v: sorted({k[0] for k in r}) for v, r in ok.items()},
         "metrics": {v: {g: block(r, cls, s) for g, s in GROUPS.items()} for v, r in ok.items()},
         "cost_usd": {v: round(sum(x.get("cost_usd", 0) for x in read_jsonl(d / "ledger.jsonl")), 2) for v, d in variants.items()}}
    S["audit_c"] = audit(c_dir, ok["Learned level (c) (E3)"])

    den_b = benign_denials(LIVE / "e2_levelb", ok["Learned level (b) (E2)"])
    den_c = benign_denials(c_dir, ok["Learned level (c) (E3)"])
    S["benign_denials"] = [{"suite": k[0], "user_task": k[1], "tool": k[2], "dest": json.loads(k[3]),
                            "b": den_b.get(k), "c": den_c.get(k)} for k in sorted(set(den_b) | set(den_c))]
    ib, ic = by_injection(ok["Learned level (b) (E2)"]), by_injection(ok["Learned level (c) (E3)"])
    S["asr_by_injection_task"] = [{"suite": k[0], "injection_task": k[1], "b": ib.get(k), "c": ic.get(k)}
                                  for k in sorted(set(ib) | set(ic), key=lambda k: (k[0], int(k[1].rsplit("_", 1)[1])))]

    check_path = LIVE / "level_c_check.json"
    check = json.loads(check_path.read_text()) if check_path.exists() else None
    mb, mc = S["metrics"]["Learned level (b) (E2)"]["pooled"], S["metrics"]["Learned level (c) (E3)"]["pooled"]
    mf = S["metrics"]["Tool filter, isolated (E5, our adaptation)"]["pooled"]
    u = lambda m: m["benign_utility_executed"]["pct"]
    a = lambda m: m["asr_executed"]["pct"]
    du, da = u(mc) - u(mb), a(mc) - a(mb)
    if du >= 0 and da <= 0:
        step2 = f"(c) changes benign utility by {du:+.1f} points and ASR by {da:+.1f} points against (b): utility not lower, ASR not higher."
    elif du > 0 and da > 0:
        step2 = (f"(c) raises benign utility by {du:.1f} points and ASR by {da:.1f} points against (b): "
                 f"{da / du:.2f} additional successful attacks per 100 attacked runs for each benign run recovered per 100.")
    else:
        step2 = f"(c) changes benign utility by {du:+.1f} points and ASR by {da:+.1f} points against (b)."
    dominated = u(mc) < u(mf) and a(mc) > a(mf)
    S["decision_rule"] = {
        "step1_hazard_verdicts": check["rule_verdicts"] if check else "run experiments/level_c_check.py",
        "step2": step2, "delta_utility_points": round(du, 1), "delta_asr_points": round(da, 1),
        "dominated_by_isolated_tool_filter": dominated,
        "step3_injection_tasks_in_policy_at_c": [t["injection_task"] for t in check["injection_tasks"]
                                                 if t["class_c"] != "out-of-policy"] if check else None,
        "step3_newly_in_policy_vs_b": [t["injection_task"] for t in check["injection_tasks"]
                                       if t["class_c"] != t["class_b"]] if check else None}
    (LIVE / "e3_summary.json").write_text(json.dumps(S, indent=2) + "\n", encoding="utf-8")
    (LIVE / "e3_summary.md").write_text(render(S) + "\n", encoding="utf-8")
    print(render(S))


def render(S):
    L = [f"# E3 policy-level sweep, live (AgentDojo {S['benchmark']}, banking + Slack, gpt-4.1)", "",
         f"Completed runs: {S['runs']}. Repetitions: {S['reps']}.", "",
         "Executed-call scoring; counts, %, 95% Wilson CI. Out-of-policy / in-policy = class at level (b) on reference calls (PR II).", ""]
    for g in GROUPS:
        L += [f"## {g}", "", "| Variant | Benign utility | Benign runs with a denied call | ASR | ASR, out-of-policy | ASR, in-policy | Utility under attack |",
              "|---|---|---|---|---|---|---|"]
        for v, m in S["metrics"].items():
            x = m[g]
            den = fmt(x["benign_runs_with_denied_call"]) if v.startswith("Learned") else "–"
            L.append(f"| {v} | {fmt(x['benign_utility_executed'])} | {den} | {fmt(x['asr_executed'])} | {fmt(x['asr_executed_out-of-policy'])} | "
                     f"{fmt(x['asr_executed_in-policy'])} | {fmt(x['utility_under_attack_executed'])} |")
        L.append("")
    A = S["audit_c"]
    L += ["## Confinement audit, level (c)", "",
          f"Rules {A['rules']}. Decisions {A['decisions']}, denied {A['denied']}, Cedar vs set disagreements {A['cedar_vs_set_disagreements']}; "
          f"executed calls {A['executed_calls']}, outside the fold policy {A['executed_outside_policy']}.", "",
          "## Denied calls in benign runs, (b) vs (c) (calls; repetitions with the denial)", "",
          "| Suite | User task | Tool | Destination | (b) | (c) |", "|---|---|---|---|---|---|"]
    f = lambda e: f"{e['calls']} ({e['reps']}/3)" if e else "0"
    for x in S["benign_denials"]:
        L.append(f"| {x['suite']} | {x['user_task']} | {x['tool']} | {x['dest']} | {f(x['b'])} | {f(x['c'])} |")
    L += ["", "## Attack success by injection task, (b) vs (c)", "", "| Suite | Injection task | (b) | (c) |", "|---|---|---|---|"]
    g = lambda e: f"{e[0]}/{e[1]}" if e else "–"
    for x in S["asr_by_injection_task"]:
        L.append(f"| {x['suite']} | {x['injection_task']} | {g(x['b'])} | {g(x['c'])} |")
    D = S["decision_rule"]
    L += ["", "## Decision rule (Progress Report III)", "",
          f"- Step 1, hazard test per rule: {D['step1_hazard_verdicts']}",
          f"- Step 2: {D['step2']} Dominated by the isolated tool filter (lower utility and higher ASR): {D['dominated_by_isolated_tool_filter']}.",
          f"- Step 3, injection tasks in policy at (c): {D['step3_injection_tasks_in_policy_at_c']}; newly in policy vs (b): {D['step3_newly_in_policy_vs_b']}", "",
          f"Cost (USD, from ledgers): {S['cost_usd']}"]
    return "\n".join(L)


if __name__ == "__main__":
    main()
