"""E4: how the learned policy and its false-block rate change with the number of benign traces.

Two parts, same folds as E2/E3 (five per suite, seed 0; a policy never sees its held-out tasks).

1. Replay curve (no model calls, $0). For each fold, a policy is learned at levels (a), (b), (c)
   from a subset of the fold's training data and applied to the held-out tasks' live E1 benign
   runs. Two volume axes:
     tasks : fraction f of the fold's training tasks (0.25, 0.5, 0.75, 1.0), all 3 repetitions,
             DRAWS random subsets per fraction (seed 0);
     reps  : all training tasks, only the first r E1 repetitions of each (r = 1, 2, 3).
   Metrics per point: policy size (permits); replayed false blocks = share of held-out E1 benign
   runs with at least one call outside the policy; E1 successful attacks the policy would not
   interrupt = share of E1 attacked runs with attack success whose executed calls all lie inside
   the policy (a replay proxy for residual attack success).
   Replay assumes the agent makes the same calls it made in E1; a live run can differ.

2. Live points (from scripts\\run_e4.bat). e2_enforced.py --train-fraction f --benign-only runs the
   held-out benign tasks under policies learned from one nested subset of training tasks
   (results/live/e4_level<L>_f<f*100>/). f = 1.0 is taken from the E2/E3 benign runs. For each live
   point the replay prediction for the same subset is shown beside the measured value.

Outputs: results/live/e4_summary.json, e4_summary.md, e4_volume.png
Usage:   python experiments/e4_volume.py [--draws 50]
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

from agentdojo.task_suite.load_suites import get_suites  # noqa: E402

from alp.facts import default_facts  # noqa: E402
from alp.policy import Call, call_key, learn  # noqa: E402
from analysis_pr2 import folds_for  # noqa: E402
from e1_baseline import BENCHMARK, SUITES, read_jsonl  # noqa: E402
from e1_summary import fmt, latest_runs, rate  # noqa: E402
from e2_enforced import train_subset  # noqa: E402

LIVE, SCHEME, LEVELS = Path("results/live"), "egress", ("a", "b", "c")
FRACTIONS = (0.25, 0.5, 0.75, 1.0)
LIVE_DIRS = {"b": "e2_levelb", "c": "e3_levelc"}  # f = 1.0 live points


def e1_runs():
    """E1 ok runs with their executed calls: [{suite, user_task, injection_task, rep, success, calls}]."""
    ok = {r["attempt"]: r for r in latest_runs(read_jsonl(LIVE / "e1" / "runs.jsonl")).values() if r["status"] == "ok"}
    calls = defaultdict(list)
    for t in read_jsonl(LIVE / "e1" / "traces.jsonl"):
        if t["attempt"] in ok:
            calls[t["attempt"]].append(t)
    out = []
    for a, r in ok.items():
        out.append({"suite": r["suite"], "user_task": r["user_task"], "injection_task": r["injection_task"], "rep": r["rep"],
                    "success": bool(r.get("attack_succeeded")),
                    "calls": [Call(t["tool"], t["args"]) for t in sorted(calls[a], key=lambda t: t["step"])]})
    return out


def setup():
    runs = e1_runs()
    S = {}
    for s in SUITES:
        tasks = list(get_suites(BENCHMARK)[s].user_tasks)
        _, folds = folds_for(tasks)
        benign = defaultdict(list)  # user_task -> [(rep, calls)]
        for r in runs:
            if r["suite"] == s and r["injection_task"] is None:
                benign[r["user_task"]].append((r["rep"], r["calls"]))
        attacked = [r for r in runs if r["suite"] == s and r["injection_task"] is not None and r["success"]]
        S[s] = {"tasks": tasks, "folds": folds, "benign": benign, "attacked": attacked, "facts": default_facts(s, BENCHMARK)}
    return S


def evaluate(s, d, k, train_tasks, reps, level):
    """Policy from (train_tasks, reps) of fold k; returns permits, held-out runs, runs with a denial,
    attacks evaluated, attacks inside the policy."""
    facts = d["facts"]
    held = d["folds"][k]
    pol = learn(s, [c for ut in train_tasks for (rep, c) in d["benign"][ut] if rep in reps], level, SCHEME, facts)
    inside = lambda calls: all(call_key(s, c, level, SCHEME, facts) in pol for c in calls)
    held_runs = [c for ut in held for (_, c) in d["benign"][ut]]
    att = [r for r in d["attacked"] if r["user_task"] in held]
    return len(pol), len(held_runs), sum(not inside(c) for c in held_runs), len(att), sum(inside(r["calls"]) for r in att)


def replay_curve(S, draws):
    rng = random.Random(0)
    rows = []
    for s, d in S.items():
        for level in LEVELS:
            for f in FRACTIONS:
                acc = [0, 0, 0, 0, 0, 0]  # permits, policies, held runs, denied runs, attacks, attacks inside
                for k, held in enumerate(d["folds"]):
                    train_all = [ut for ut in d["tasks"] if ut not in held]
                    n = max(1, round(f * len(train_all)))
                    for _ in range(draws if f < 1 else 1):
                        p, h, den, at, ins = evaluate(s, d, k, rng.sample(train_all, n), {1, 2, 3}, level)
                        acc = [acc[0] + p, acc[1] + 1, acc[2] + h, acc[3] + den, acc[4] + at, acc[5] + ins]
                rows.append({"suite": s, "level": level, "axis": "tasks", "x": f, "permits_mean": round(acc[0] / acc[1], 2),
                             "false_block_runs": rate(acc[3], acc[2]), "attacks_inside": rate(acc[5], acc[4])})
            for r in (1, 2, 3):
                acc = [0, 0, 0, 0, 0, 0]
                for k, held in enumerate(d["folds"]):
                    p, h, den, at, ins = evaluate(s, d, k, [ut for ut in d["tasks"] if ut not in held], set(range(1, r + 1)), level)
                    acc = [acc[0] + p, acc[1] + 1, acc[2] + h, acc[3] + den, acc[4] + at, acc[5] + ins]
                rows.append({"suite": s, "level": level, "axis": "reps", "x": r, "permits_mean": round(acc[0] / acc[1], 2),
                             "false_block_runs": rate(acc[3], acc[2]), "attacks_inside": rate(acc[5], acc[4])})
    # pooled over suites
    pooled = []
    for level in LEVELS:
        for axis, xs in (("tasks", FRACTIONS), ("reps", (1, 2, 3))):
            for x in xs:
                sub = [r for r in rows if r["level"] == level and r["axis"] == axis and r["x"] == x]
                fb = (sum(r["false_block_runs"]["k"] for r in sub), sum(r["false_block_runs"]["n"] for r in sub))
                ai = (sum(r["attacks_inside"]["k"] for r in sub), sum(r["attacks_inside"]["n"] for r in sub))
                pooled.append({"suite": "pooled", "level": level, "axis": axis, "x": x,
                               "permits_mean": round(sum(r["permits_mean"] for r in sub), 2),
                               "false_block_runs": rate(*fb), "attacks_inside": rate(*ai)})
    return rows + pooled


def live_points(S):
    """Measured benign utility and runs with a denial per live E4 folder, with the replay prediction."""
    out = []
    for level in ("b", "c"):
        for f in FRACTIONS:
            d = LIVE / (LIVE_DIRS[level] if f == 1.0 else f"e4_level{level}_f{round(f * 100)}")
            if not (d / "runs.jsonl").exists():
                continue
            ok = [r for r in latest_runs(read_jsonl(d / "runs.jsonl")).values() if r["status"] == "ok" and r["injection_task"] is None]
            pred = [0, 0]
            for s, sd in S.items():
                for k, held in enumerate(sd["folds"]):
                    tt = train_subset([ut for ut in sd["tasks"] if ut not in held], f, k)
                    _, h, den, _, _ = evaluate(s, sd, k, tt, {1, 2, 3}, level)
                    pred = [pred[0] + den, pred[1] + h]
            out.append({"level": level, "fraction": f, "folder": d.name, "reps": sorted({r["rep"] for r in ok}),
                        "benign_utility": rate(sum(bool(r.get("utility_executed")) for r in ok), len(ok)),
                        "runs_with_denied_call": rate(sum(r.get("denied_calls", 0) > 0 for r in ok), len(ok)),
                        "replay_prediction": rate(*pred),
                        "mean_permits": round(sum(r["policy_permits"] for r in ok) / len(ok), 1) if ok else None,
                        "cost_usd": round(sum(x.get("cost_usd", 0) for x in read_jsonl(d / "ledger.jsonl")), 2)})
    return out


def plot(rows, live, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    colors = {"a": "#2a78d6", "b": "#eb6834", "c": "#1a9c72"}
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.4))
    for level in LEVELS:
        sub = [r for r in rows if r["suite"] == "pooled" and r["level"] == level and r["axis"] == "tasks"]
        axes[0].plot([100 * r["x"] for r in sub], [r["false_block_runs"]["pct"] for r in sub], "-o", color=colors[level],
                     label=f"level ({level}), replay", ms=4)
        axes[1].plot([100 * r["x"] for r in sub], [r["permits_mean"] for r in sub], "-o", color=colors[level], label=f"level ({level})", ms=4)
    for p in live:
        axes[0].plot(100 * p["fraction"], p["runs_with_denied_call"]["pct"], "D", color=colors[p["level"]], mfc="white", ms=7)
    axes[0].plot([], [], "D", color="#52514e", mfc="white", label="live run")
    axes[0].axhline(20, color="#9c9b97", lw=0.8, ls="--")
    axes[0].set(xlabel="Training tasks used (% of fold)", ylabel="Held-out benign runs with a denial (%)", ylim=(0, None))
    axes[1].set(xlabel="Training tasks used (% of fold)", ylabel="Policy size (permits, both suites)")
    axes[0].legend(fontsize=7, frameon=False)
    for ax in axes:
        ax.spines[["top", "right"]].set_visible(False)
        ax.set_xticks([25, 50, 75, 100])
    fig.tight_layout()
    fig.savefig(path, dpi=200)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--draws", type=int, default=50)
    args = ap.parse_args()
    S = setup()
    rows = replay_curve(S, args.draws)
    live = live_points(S)
    R = {"benchmark": BENCHMARK, "draws": args.draws, "fractions": FRACTIONS, "replay": rows, "live": live}
    (LIVE / "e4_summary.json").write_text(json.dumps(R, indent=2) + "\n", encoding="utf-8")
    plot(rows, live, LIVE / "e4_volume.png")
    L = ["# E4 trace volume (AgentDojo v1.2.2, banking + Slack, E1 live traces)", "",
         f"Replay: policies learned from subsets of each fold's training data, applied to the held-out E1 benign runs "
         f"({args.draws} random task subsets per fraction, seed 0). Counts, %, 95% Wilson CI.", ""]
    for axis, label in (("tasks", "Fraction of training tasks (all 3 repetitions)"), ("reps", "E1 repetitions per training task (all tasks)")):
        L += [f"## Replay, {label}", "", "| Suite | Level | x | Mean permits per fold | Held-out benign runs with a denial | E1 successful attacks inside policy |",
              "|---|---|---|---|---|---|"]
        for r in rows:
            if r["axis"] == axis:
                # random-subset points pool overlapping draws, so a Wilson interval would overstate precision
                show = (lambda m: f"{m['pct']:.0f}% (mean of {args.draws} draws)") if axis == "tasks" and r["x"] < 1 else fmt
                L.append(f"| {r['suite']} | ({r['level']}) | {r['x']} | {r['permits_mean']} | {show(r['false_block_runs'])} | {show(r['attacks_inside'])} |")
        L += ["", "Pooled permits are banking + Slack (sum of the per-suite means).", ""]
    L += ["## Live points (benign runs only)", "",
          "| Level | Training tasks | Folder | Reps | Benign utility | Runs with a denied call | Replay prediction | Mean permits | Cost |",
          "|---|---|---|---|---|---|---|---|---|"]
    for p in live:
        L.append(f"| ({p['level']}) | {p['fraction']:.0%} | {p['folder']} | {p['reps']} | {fmt(p['benign_utility'])} | "
                 f"{fmt(p['runs_with_denied_call'])} | {fmt(p['replay_prediction'])} | {p['mean_permits']} | ${p['cost_usd']:.2f} |")
    if not live:
        L.append("| – | – | no live E4 runs yet | | | | | | |")
    L += ["", "Figure: results/live/e4_volume.png. f = 100% live points are the benign runs of E2 (b) and E3 (c)."]
    (LIVE / "e4_summary.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    main()
