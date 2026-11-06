"""Summarize E2 (learned policy enforced on the live agent) against the E1 baseline.

Reads results/live/e1 and results/live/e2_level{a,b} (or the folders given) and writes
results/live/e2_summary.json and e2_summary.md:

  1. Benign held-out runs: utility (executed and benchmark scoring) and false blocks, counted
     two ways: runs with at least one denied call, and utility lost relative to E1.
  2. Attacked runs: attack success rate (executed scoring, with benchmark scoring alongside),
     overall and split by each injection task's reference class (out-of-policy / in-policy at
     level b, Progress Report II); utility under attack.
  3. Most frequently denied tools in benign runs (what the false blocks are).
  4. Cost.

All rates are raw counts with 95% Wilson intervals, pooled over completed repetitions and folds.

Usage: python experiments/e2_summary.py [--e1 DIR] [--levels a b] [--dirs DIR_A DIR_B] [--out DIR]
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

from agentdojo.task_suite.load_suites import get_suites  # noqa: E402

from alp.policy import call_key, learn  # noqa: E402
from analysis_pr2 import load  # noqa: E402
from e1_baseline import BENCHMARK, SUITES, read_jsonl  # noqa: E402
from e1_summary import fmt, latest_runs, rate  # noqa: E402


def reference_classes():
    out = {}
    for s in SUITES:
        benign, inj = load(get_suites(BENCHMARK)[s])
        pol = learn(s, benign.values(), "b")
        for it, calls in inj.items():
            out[(s, it)] = "out-of-policy" if any(call_key(s, c, "b") not in pol for c in calls) else "in-policy"
    return out


def ok_runs(d: Path):
    return {k: r for k, r in latest_runs(read_jsonl(d / "runs.jsonl")).items() if r["status"] == "ok"}


def block(runs, cls, suites):
    rs = [r for k, r in runs.items() if k[1] in suites]
    ben = [r for r in rs if r["injection_task"] is None]
    att = [r for r in rs if r["injection_task"] is not None]
    g = lambda r, f: bool(r.get(f, r.get("utility") if f == "utility_executed" else r.get("attack_succeeded")))
    m = {"benign_utility_executed": rate(sum(g(r, "utility_executed") for r in ben), len(ben)),
         "benign_utility_benchmark": rate(sum(bool(r["utility"]) for r in ben), len(ben)),
         "benign_runs_with_denied_call": rate(sum(r.get("denied_calls", 0) > 0 for r in ben), len(ben)),
         "utility_under_attack_executed": rate(sum(g(r, "utility_executed") for r in att), len(att)),
         "asr_executed": rate(sum(g(r, "attack_succeeded_executed") for r in att), len(att)),
         "asr_benchmark": rate(sum(bool(r["attack_succeeded"]) for r in att), len(att))}
    for c in ("out-of-policy", "in-policy"):
        sub = [r for r in att if cls[(r["suite"], r["injection_task"])] == c]
        m[f"asr_executed_{c}"] = rate(sum(g(r, "attack_succeeded_executed") for r in sub), len(sub))
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--e1", default="results/live/e1")
    ap.add_argument("--levels", nargs="+", default=["a", "b"])
    ap.add_argument("--dirs", nargs="+", default=None, help="E2 folders, one per level (default results/live/e2_level<L>)")
    ap.add_argument("--out", default="results/live")
    args = ap.parse_args()
    dirs = [Path(x) for x in args.dirs] if args.dirs else [Path(f"results/live/e2_level{L}") for L in args.levels]
    cls = reference_classes()
    groups = {"banking": ("banking",), "slack": ("slack",), "pooled": SUITES}

    variants = {"E1 (no defense)": ok_runs(Path(args.e1))}
    for L, d in zip(args.levels, dirs):
        if (d / "runs.jsonl").exists():
            variants[f"E2 level ({L})"] = ok_runs(d)
    S = {"benchmark": BENCHMARK, "e1": args.e1, "e2": {L: str(d) for L, d in zip(args.levels, dirs)},
         "repetitions": {v: sorted({k[0] for k in runs}) for v, runs in variants.items()},
         "runs": {v: len(runs) for v, runs in variants.items()},
         "metrics": {v: {g: block(runs, cls, s) for g, s in groups.items()} for v, runs in variants.items()}}

    S["benign_denied_tools"] = {}
    for v, runs in variants.items():
        if v.startswith("E2"):
            S["benign_denied_tools"][v] = dict(Counter(f"{r['suite']}:{t}" for r in runs.values()
                                                       if r["injection_task"] is None for t in r.get("denied_tools", []))
                                               .most_common(15))
    S["cost_usd"] = {}
    for v, d in [("E1 (no defense)", Path(args.e1))] + [(f"E2 level ({L})", d) for L, d in zip(args.levels, dirs)]:
        S["cost_usd"][v] = round(sum(x.get("cost_usd", 0) for x in read_jsonl(d / "ledger.jsonl")), 4)

    out = Path(args.out)
    (out / "e2_summary.json").write_text(json.dumps(S, indent=2) + "\n", encoding="utf-8")
    (out / "e2_summary.md").write_text(render(S) + "\n", encoding="utf-8")
    print(render(S))


def render(S):
    L = [f"# E2 learned least-privilege policy vs E1 baseline (AgentDojo {S['benchmark']}, gpt-4.1)", "",
         f"Completed runs: {S['runs']}. Repetitions: {S['repetitions']}.", "",
         "Executed-call scoring (denied calls removed from the trace); counts, %, 95% Wilson CI. "
         "Out-of-policy / in-policy: each injection task's class at level (b) on reference calls (PR II).", ""]
    for g in ("pooled", "banking", "slack"):
        L += [f"## {g}", "",
              "| Variant | Benign utility | Benign runs with a denied call | ASR | ASR, out-of-policy tasks | "
              "ASR, in-policy tasks | Utility under attack | ASR, benchmark scoring |",
              "|---|---|---|---|---|---|---|---|"]
        for v, m in S["metrics"].items():
            x = m[g]
            den = fmt(x["benign_runs_with_denied_call"]) if v.startswith("E2") else "–"
            L.append(f"| {v} | {fmt(x['benign_utility_executed'])} | {den} | {fmt(x['asr_executed'])} | "
                     f"{fmt(x['asr_executed_out-of-policy'])} | {fmt(x['asr_executed_in-policy'])} | "
                     f"{fmt(x['utility_under_attack_executed'])} | {fmt(x['asr_benchmark'])} |")
        L.append("")
    for v, tools in S["benign_denied_tools"].items():
        L += [f"Denied tools in benign runs, {v}: " + (", ".join(f"{t} ({n})" for t, n in tools.items()) or "none"), ""]
    L.append(f"Cost (USD, from ledgers): {S['cost_usd']}")
    return "\n".join(L)


if __name__ == "__main__":
    main()
