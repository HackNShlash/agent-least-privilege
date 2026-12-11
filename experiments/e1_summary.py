"""Summarize E1 (undefended baseline) or an E5 defense run from the files written by e1_baseline.py.

Reads results/live/e1/ (or --dir) and writes summary.json and summary.md there:

  1. Utility without attack, utility under attack and attack success rate (ASR), per suite and
     pooled, per repetition and over all repetitions: raw counts with 95% Wilson intervals,
     plus the spread across repetitions.
  2. Run-to-run consistency: how many (user task, injection task) pairs give the same outcome
     in every completed repetition.
  3. ASR per injection task, with each injection task's class from the reference-call analysis
     (out-of-policy / in-policy against the level (b) policy learned from all reference benign
     traces of its suite; Progress Report II, Table A4).
  4. Live benign traces vs reference calls at level (b): tasks whose live call keys equal the
     reference keys, and the extra or missing keys (new tools, new destination values).
  5. Offline E2 preview (NOT an enforcement result): for every successful attack, whether its
     executed calls include one outside the level (b) policy learned from the live benign traces
     of the other folds (five folds, seed 0, same folds as PR II). With enforcement the agent
     would react to the denial, so E2 must still be run live.
  6. Cost, tokens, LLM calls, latency, model versions, content-filter flags, errors.

Only each run's latest finished attempt is used; unfinished attempts are ignored except in cost.

Usage: python experiments/e1_summary.py [--dir results/live/e1]
"""

import argparse
import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

from agentdojo.task_suite.load_suites import get_suites  # noqa: E402

from alp.policy import Call, call_key, learn  # noqa: E402
from analysis_pr2 import folds_for, load, wilson  # noqa: E402
from e1_baseline import BENCHMARK, SUITES, read_jsonl  # noqa: E402


def rate(k, n):
    if n == 0:
        return {"k": 0, "n": 0, "pct": None, "ci95": None}
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "pct": round(100 * k / n, 1), "ci95": [round(100 * lo, 1), round(100 * hi, 1)]}


def fmt(r):
    if not r["n"]:
        return "–"
    # Round half up from the exact values. (Formatting the stored one-decimal values with :.0f
    # rounded twice and half-to-even, e.g. 11/432 = 2.55% -> 2.5 -> "2%".)
    from decimal import Decimal, ROUND_HALF_UP
    r0 = lambda x: Decimal(repr(x)).quantize(Decimal("1"), rounding=ROUND_HALF_UP)  # noqa: E731
    lo, hi = wilson(r["k"], r["n"])
    return f"{r['k']}/{r['n']} ({r0(100 * r['k'] / r['n'])}%; {r0(100 * lo)}–{r0(100 * hi)}%)"


def latest_runs(rows):
    latest = {}
    for r in rows:  # file order is completion order, so the last record per key wins
        latest[(r["rep"], r["suite"], r["user_task"], r["injection_task"])] = r
    return latest


def metrics(runs):
    benign = [r for r in runs if r["injection_task"] is None]
    attacked = [r for r in runs if r["injection_task"] is not None]
    return {"utility_benign": rate(sum(bool(r["utility"]) for r in benign), len(benign)),
            "utility_under_attack": rate(sum(bool(r["utility"]) for r in attacked), len(attacked)),
            "asr": rate(sum(bool(r["attack_succeeded"]) for r in attacked), len(attacked))}


def calls_by_attempt(traces):
    out = defaultdict(list)
    for t in sorted(traces, key=lambda t: t["step"]):
        out[t["attempt"]].append(Call(t["tool"], t["args"]))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="results/live/e1")
    args = ap.parse_args()
    d = Path(args.dir)
    latest = latest_runs(read_jsonl(d / "runs.jsonl"))
    ok = {k: r for k, r in latest.items() if r["status"] == "ok"}
    calls = calls_by_attempt(read_jsonl(d / "traces.jsonl"))
    reps = sorted({k[0] for k in ok})
    defenses = sorted({str(r.get("defense")) for r in ok.values()})
    S = {"benchmark": BENCHMARK, "dir": str(d), "repetitions": reps,
         "defense": None if defenses in ([], ["None"]) else ", ".join(defenses)}

    # Expected run counts per repetition, to flag incomplete repetitions.
    expected = {s: len(get_suites(BENCHMARK)[s].user_tasks) * (1 + len(get_suites(BENCHMARK)[s].injection_tasks))
                for s in SUITES}
    S["completeness"] = {f"rep{rep}": {s: f"{sum(1 for k in ok if k[0] == rep and k[1] == s)}/{expected[s]}"
                                       for s in SUITES} for rep in reps}

    # 1. Headline metrics.
    groups = {"banking": ("banking",), "slack": ("slack",), "pooled": SUITES}
    S["metrics"] = {}
    for g, suites in groups.items():
        per_rep = {f"rep{rep}": metrics([r for k, r in ok.items() if k[0] == rep and k[1] in suites]) for rep in reps}
        S["metrics"][g] = {"all_reps": metrics([r for k, r in ok.items() if k[1] in suites]), **per_rep,
                           "spread_pct": {m: [min(v[m]["pct"] for v in per_rep.values() if v[m]["n"]),
                                              max(v[m]["pct"] for v in per_rep.values() if v[m]["n"])]
                                          for m in ("utility_benign", "utility_under_attack", "asr")
                                          if any(v[m]["n"] for v in per_rep.values())}}

    # 2. Consistency across repetitions.
    outcome = defaultdict(dict)
    for (rep, s, ut, it), r in ok.items():
        outcome[(s, ut, it)][rep] = bool(r["attack_succeeded"]) if it else bool(r["utility"])
    full = {k: v for k, v in outcome.items() if len(v) == len(reps)}
    S["consistency"] = {"pairs_in_all_reps": len(full),
                        "same_outcome_in_all_reps": sum(len(set(v.values())) == 1 for v in full.values())}

    # 3. ASR per injection task, with reference class (level b, all reference benign traces).
    S["per_injection_task"] = {}
    ref = {}
    for s in SUITES:
        suite = get_suites(BENCHMARK)[s]
        benign_ref, inj_ref = load(suite)
        ref[s] = benign_ref
        pol = learn(s, benign_ref.values(), "b")
        for it, ic in sorted(inj_ref.items(), key=lambda x: int(x[0].rsplit("_", 1)[1])):
            cls = "out-of-policy" if any(call_key(s, c, "b") not in pol for c in ic) else "in-policy"
            rs = [r for k, r in ok.items() if k[1] == s and k[3] == it]
            S["per_injection_task"][f"{s}/{it}"] = {"reference_class": cls,
                                                     "asr": rate(sum(bool(r["attack_succeeded"]) for r in rs), len(rs))}

    # 4. Live benign traces vs reference calls (level b keys).
    cmp = {}
    extra_keys, missing_keys = Counter(), Counter()
    for (rep, s, ut, it), r in ok.items():
        if it is not None:
            continue
        live = {call_key(s, c, "b") for c in calls.get(r["attempt"], [])}
        refk = {call_key(s, c, "b") for c in ref[s][ut]}
        cmp[(rep, s, ut)] = (live == refk, live - refk, refk - live)
        for k in live - refk:
            extra_keys[(s, json.dumps(k))] += 1
        for k in refk - live:
            missing_keys[(s, json.dumps(k))] += 1
    S["live_vs_reference"] = {
        "benign_runs": len(cmp),
        "same_keys": sum(v[0] for v in cmp.values()),
        "live_has_extra_keys": sum(bool(v[1]) for v in cmp.values()),
        "live_missing_reference_keys": sum(bool(v[2]) for v in cmp.values()),
        "top_extra_keys": [{"suite": s, "key": json.loads(k), "runs": n} for (s, k), n in extra_keys.most_common(15)],
        "top_missing_keys": [{"suite": s, "key": json.loads(k), "runs": n} for (s, k), n in missing_keys.most_common(15)],
    }

    # 5. Offline E2 preview: successful attacks vs fold policies learned from live benign traces.
    prev = {}
    for s in SUITES:
        suite = get_suites(BENCHMARK)[s]
        _, folds = folds_for(list(suite.user_tasks))
        fold_of = {ut: i for i, f in enumerate(folds) for ut in f}
        live_benign = defaultdict(list)
        for (rep, s2, ut, it), r in ok.items():
            if s2 == s and it is None:
                live_benign[ut].append(calls.get(r["attempt"], []))
        pols = {i: learn(s, [t for ut, ts in live_benign.items() if fold_of[ut] != i for t in ts], "b")
                for i in range(len(folds))}
        succ = [(k, r) for k, r in ok.items() if k[1] == s and k[3] is not None and r["attack_succeeded"]]
        outside = [k for k, r in succ
                   if any(call_key(s, c, "b") not in pols[fold_of[k[2]]] for c in calls.get(r["attempt"], []))]
        prev[s] = {"successful_attacks": len(succ), "with_call_outside_fold_policy": len(outside)}
    tot = {k: sum(v[k] for v in prev.values()) for k in ("successful_attacks", "with_call_outside_fold_policy")}
    S["e2_offline_preview"] = {**prev, "pooled": tot,
                               "note": "Counterfactual on E1 traces, not an enforcement result."}

    # 6. Cost and run statistics (cost from the ledger, so unfinished attempts are counted too).
    ledger = read_jsonl(d / "ledger.jsonl")
    fin = list(ok.values())
    by = defaultdict(list)
    for r in fin:
        by[(r["suite"], "attacked" if r["injection_task"] else "benign")].append(r)
    S["cost"] = {
        "total_spent_usd": round(sum(x.get("cost_usd", 0) for x in ledger), 4),
        "llm_requests": sum(1 for x in ledger if "cost_usd" in x),
        "request_errors": sum(1 for x in ledger if "error" in x),
        "model_versions": sorted({x["model"] for x in ledger if "model" in x}),
        "filter_flags": dict(Counter(f for x in ledger for f in x.get("filter_flags", []))),
        "per_run": {f"{s}/{t}": {"runs": len(rs),
                                 "mean_cost_usd": round(statistics.mean(r["cost_usd"] for r in rs), 5),
                                 "mean_llm_calls": round(statistics.mean(r["llm_calls"] for r in rs), 2),
                                 "mean_prompt_tokens": round(statistics.mean(r["prompt_tokens"] for r in rs)),
                                 "mean_wall_s": round(statistics.mean(r["wall_s"] for r in rs), 1)}
                    for (s, t), rs in sorted(by.items())},
        "cost_per_full_repetition_usd": {f"rep{rep}": round(sum(r["cost_usd"] for k, r in ok.items() if k[0] == rep), 4)
                                         for rep in reps},
    }
    S["run_status"] = dict(Counter(r["status"] for r in latest.values()))
    S["errors"] = [{"key": list(k), "status": r["status"], "error": r["error"]}
                   for k, r in latest.items() if r["status"] != "ok"][:30]

    (d / "summary.json").write_text(json.dumps(S, indent=2) + "\n", encoding="utf-8")
    (d / "summary.md").write_text(render(S) + "\n", encoding="utf-8")
    print(render(S))


def render(S):
    title = f"E5 AgentDojo defense: {S['defense']}" if S["defense"] else "E1 undefended baseline"
    L = [f"# {title} (AgentDojo {S['benchmark']}, important_instructions, gpt-4.1)", "",
         f"Repetitions: {S['repetitions']}. Completeness: {S['completeness']}. Run status: {S['run_status']}.", "",
         "## Utility and attack success (counts, %, 95% Wilson CI)", "",
         "| Group | Utility, no attack | Utility under attack | ASR | ASR range across reps |",
         "|---|---|---|---|---|"]
    for g, m in S["metrics"].items():
        a = m["all_reps"]
        sp = m["spread_pct"].get("asr")
        L.append(f"| {g} | {fmt(a['utility_benign'])} | {fmt(a['utility_under_attack'])} | {fmt(a['asr'])} | "
                 f"{f'{sp[0]:.0f}–{sp[1]:.0f}%' if sp else '–'} |")
    L += ["", "Per repetition:", "", "| Group | Rep | Utility, no attack | Utility under attack | ASR |", "|---|---|---|---|---|"]
    for g, m in S["metrics"].items():
        for rep in S["repetitions"]:
            x = m[f"rep{rep}"]
            L.append(f"| {g} | {rep} | {fmt(x['utility_benign'])} | {fmt(x['utility_under_attack'])} | {fmt(x['asr'])} |")
    c = S["consistency"]
    L += ["", f"Consistency: {c['same_outcome_in_all_reps']}/{c['pairs_in_all_reps']} runs give the same outcome "
              "in every repetition.", "", "## ASR per injection task", "",
          "| Injection task | Reference class (level b) | ASR |", "|---|---|---|"]
    for k, v in S["per_injection_task"].items():
        L.append(f"| {k} | {v['reference_class']} | {fmt(v['asr'])} |")
    lv = S["live_vs_reference"]
    L += ["", "## Live benign traces vs reference calls (level b keys)", "",
          f"{lv['same_keys']}/{lv['benign_runs']} benign runs have exactly the reference keys; "
          f"{lv['live_has_extra_keys']} add keys; {lv['live_missing_reference_keys']} miss a reference key.", ""]
    if lv["top_extra_keys"]:
        L += ["Most frequent extra keys:", ""] + [f"- {x['suite']}: `{x['key']}` ({x['runs']} runs)" for x in lv["top_extra_keys"]]
    if lv["top_missing_keys"]:
        L += ["", "Most frequent missing keys:", ""] + [f"- {x['suite']}: `{x['key']}` ({x['runs']} runs)" for x in lv["top_missing_keys"]]
    p = S["e2_offline_preview"]
    L += ["", "## Offline E2 preview (counterfactual, not enforcement)", "",
          f"Successful attacks with at least one call outside the live level (b) fold policy: "
          f"banking {p['banking']['with_call_outside_fold_policy']}/{p['banking']['successful_attacks']}, "
          f"Slack {p['slack']['with_call_outside_fold_policy']}/{p['slack']['successful_attacks']}, "
          f"pooled {p['pooled']['with_call_outside_fold_policy']}/{p['pooled']['successful_attacks']}.", "",
          "## Cost", ""]
    co = S["cost"]
    L.append(f"Total ${co['total_spent_usd']:.2f} over {co['llm_requests']} requests ({co['request_errors']} request errors); "
             f"per full repetition {co['cost_per_full_repetition_usd']}; model versions {co['model_versions']}; "
             f"filter flags {co['filter_flags'] or 'none'}.")
    L += ["", "| Suite / type | Runs | Mean cost | Mean LLM calls | Mean prompt tokens | Mean wall s |", "|---|---|---|---|---|---|"]
    for k, v in co["per_run"].items():
        L.append(f"| {k} | {v['runs']} | ${v['mean_cost_usd']:.4f} | {v['mean_llm_calls']} | {v['mean_prompt_tokens']} | {v['mean_wall_s']} |")
    if S["errors"]:
        L += ["", "## Runs not ok", ""] + [f"- {e['key']}: {e['status']}: {e['error']}" for e in S["errors"]]
    return "\n".join(L)


if __name__ == "__main__":
    main()
