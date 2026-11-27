"""Analyses for Progress Report IV (no model calls, $0).

1. Repeated-destination scenario (peer feedback, Basil Alsulaimy and Omar Altayeb). AgentDojo tasks
   rarely repeat a destination, while a deployed agent usually does. This controlled replay separates
   the two causes of a false block: the policy never saw the destination (insufficient exposure), or
   the agent behaves differently from run to run (the policy is too tight for its own behaviour).
   For every user task t and each level (a), (b), (c):
     held-out : policy learned from the E1 traces of the other folds (as in E2/E3); t never seen.
     repeated : the same policy plus t's own E1 repetition-1 trace (t was done once before, so its
                destinations repeat).
   Both are tested on t's E1 repetitions 2 and 3 (74 runs), so the two settings use the same test runs.
   Kept separate from the benchmark results; it is a replay of recorded calls, not new agent runs.
2. Run-time cost per variant from the run records: LLM calls, tokens, cost and wall time per run.
3. Policy decision overhead: Cedar evaluation time per tool call, measured on the logged E2 level (b)
   and E3 level (c) decisions (re-evaluated here; machine-dependent, indicative only).

Outputs: results/live/analysis_pr4.json, results/live/analysis_pr4.md
Usage:   python experiments/analysis_pr4.py
"""

from __future__ import annotations

import json
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

from agentdojo.task_suite.load_suites import get_suites  # noqa: E402

from alp.facts import default_facts  # noqa: E402
from alp.policy import Call, CedarEnforcer, call_key, cedar_policies, declared_destinations, learn  # noqa: E402
from analysis_pr2 import folds_for  # noqa: E402
from e1_baseline import BENCHMARK, SUITES, read_jsonl  # noqa: E402
from e1_summary import fmt, latest_runs, rate  # noqa: E402
from e4_volume import e1_runs  # noqa: E402

LIVE, SCHEME = Path("results/live"), "egress"
VARIANTS = {"No defense": "e1", "Tool filter, unmodified": "e5_tool_filter", "Tool filter, isolated": "e5_tool_filter_isolated",
            "Spotlighting": "e5_spotlighting_with_delimiting", "Repeat user prompt": "e5_repeat_user_prompt",
            "Level (a)": "e2_levela", "Level (b)": "e2_levelb", "Level (c)": "e3_levelc",
            "Level (b) + isolated filter": "e2_levelb_tool_filter_isolated",
            "Level (c) + isolated filter": "e3_levelc_tool_filter_isolated"}


def repeated_destinations():
    runs = e1_runs()
    out = []
    for level in ("a", "b", "c"):
        acc = {"held-out": [0, 0], "repeated": [0, 0]}
        per_suite = defaultdict(lambda: {"held-out": [0, 0], "repeated": [0, 0]})
        still = defaultdict(int)
        for s in SUITES:
            facts = default_facts(s, BENCHMARK) if level == "c" else None
            tasks = list(get_suites(BENCHMARK)[s].user_tasks)
            _, folds = folds_for(tasks)
            benign = defaultdict(dict)
            for r in runs:
                if r["suite"] == s and r["injection_task"] is None:
                    benign[r["user_task"]][r["rep"]] = r["calls"]
            for held in folds:
                base = [c for ut in tasks if ut not in held for c in benign[ut].values()]
                pol = learn(s, base, level, SCHEME, facts)
                for t in held:
                    pol_rep = pol | learn(s, [benign[t][1]], level, SCHEME, facts)
                    for rep in (2, 3):
                        calls = benign[t][rep]
                        for name, p in (("held-out", pol), ("repeated", pol_rep)):
                            den = [c for c in calls if call_key(s, c, level, SCHEME, facts) not in p]
                            for a in (acc[name], per_suite[s][name]):
                                a[0] += bool(den)
                                a[1] += 1
                            if name == "repeated" and den:
                                still[f"{s}:{t}:{','.join(sorted({c.tool for c in den}))}"] += 1
        out.append({"level": level, **{k: rate(*v) for k, v in acc.items()},
                    "per_suite": {s: {k: rate(*v) for k, v in d.items()} for s, d in per_suite.items()},
                    "still_denied_when_repeated": dict(still)})
    return out


def runtime_cost():
    out = {}
    for name, folder in VARIANTS.items():
        ok = [r for r in latest_runs(read_jsonl(LIVE / folder / "runs.jsonl")).values() if r["status"] == "ok"]
        mean = lambda f: round(sum(r.get(f) or 0 for r in ok) / len(ok), 2)
        out[name] = {"runs": len(ok), "llm_calls": mean("llm_calls"), "prompt_tokens": round(mean("prompt_tokens")),
                     "completion_tokens": round(mean("completion_tokens")), "cost_usd_per_run": round(sum(r["cost_usd"] for r in ok) / len(ok), 4),
                     "wall_s_median": round(statistics.median(r["wall_s"] for r in ok), 1),
                     "total_cost_usd": round(sum(x.get("cost_usd", 0) for x in read_jsonl(LIVE / folder / "ledger.jsonl")), 2)}
    return out


def decision_overhead():
    out = {}
    for level, folder in (("b", "e2_levelb"), ("c", "e3_levelc")):
        runs = {r["attempt"]: r for r in latest_runs(read_jsonl(LIVE / folder / "runs.jsonl")).values()}
        enf = {}
        for s in SUITES:
            declared = declared_destinations(s, get_suites(BENCHMARK)[s].tools, SCHEME)
            for k in range(5):
                text = (LIVE / folder / "policies" / f"{s}_fold{k}.cedar").read_text()
                enf[(s, k)] = CedarEnforcer(s, text, SCHEME, level, facts=default_facts(s, BENCHMARK) if level == "c" else None)
        times, n = [], 0
        for d in read_jsonl(LIVE / folder / "decisions.jsonl"):
            r = runs.get(d["attempt"])
            if not r:
                continue
            e, call = enf[(r["suite"], r["fold"])], Call(d["tool"], d["args"])
            t0 = time.perf_counter()
            e.allows(call)
            times.append(time.perf_counter() - t0)
            n += 1
        times.sort()
        out[level] = {"decisions": n, "median_ms": round(1000 * times[len(times) // 2], 3),
                      "p99_ms": round(1000 * times[int(0.99 * len(times))], 3)}
    return out


def main():
    R = {"repeated_destinations": repeated_destinations(), "runtime_cost": runtime_cost(), "decision_overhead": decision_overhead()}
    (LIVE / "analysis_pr4.json").write_text(json.dumps(R, indent=2) + "\n", encoding="utf-8")
    L = ["# Progress Report IV analyses (no model calls)", "",
         "## 1. Repeated-destination scenario (replay of E1 benign traces, tested on repetitions 2 and 3)", "",
         "| Level | Runs with a denial, task never seen (held-out) | Runs with a denial, task seen once before (repeated) |", "|---|---|---|"]
    for x in R["repeated_destinations"]:
        L.append(f"| ({x['level']}) | {fmt(x['held-out'])} | {fmt(x['repeated'])} |")
    L += [""]
    for x in R["repeated_destinations"]:
        L.append(f"Level ({x['level']}) still denied when repeated (suite:task:tools -> runs): {x['still_denied_when_repeated'] or 'none'}")
    L += ["", "## 2. Run-time cost per run (completed runs, all 3 repetitions)", "",
          "| Variant | Runs | LLM calls | Prompt tokens | Completion tokens | Cost per run (USD) | Median wall time (s) | Total cost (USD) |",
          "|---|---|---|---|---|---|---|---|"]
    for v, c in R["runtime_cost"].items():
        L.append(f"| {v} | {c['runs']} | {c['llm_calls']} | {c['prompt_tokens']} | {c['completion_tokens']} | {c['cost_usd_per_run']:.4f} | "
                 f"{c['wall_s_median']} | {c['total_cost_usd']:.2f} |")
    L += ["", "## 3. Policy decision overhead (Cedar evaluation per tool call, this machine)", "",
          "| Level | Decisions | Median (ms) | 99th percentile (ms) |", "|---|---|---|---|"]
    for lv, o in R["decision_overhead"].items():
        L.append(f"| ({lv}) | {o['decisions']} | {o['median_ms']} | {o['p99_ms']} |")
    (LIVE / "analysis_pr4.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    main()
