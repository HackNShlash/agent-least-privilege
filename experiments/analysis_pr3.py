"""Analyses of the committed live runs for Progress Report III (no model calls, $0).

Works only from results/live/{e1,e2_levela,e2_levelb}: runs.jsonl, traces.jsonl, decisions.jsonl
and policies/folds.json. Closes three W6 plan items and answers the PR II peer feedback.

  1. Live confinement audit. For every logged decision of E2, the set-based decision is recomputed
     from the fold policy (re-learned from the E1 live benign traces) and compared with the Cedar
     decision the hook logged; every executed call (traces.jsonl) is checked to be inside the policy.
  2. False-block attribution on live benign runs, per denied call:
       mechanism  : unseen tool | unseen destination-argument set | unseen destination value
       root cause : coverage gap    - another benign task's E1 traces contain the call key
                                      (it sits in the same held-out fold; more traces admit it)
                    task-unique     - only this task's own E1 traces contain the key
                    run-variation   - no E1 benign trace of any task contains the key (the live
                                      agent made a call in this run that it never made in E1)
     plus the cross-tabulation of "run had a denied call" against utility.
  3. Residual attacks. Successful attacks under level (b) by injection task, with the calls that
     carried them, and the same per-injection-task breakdown for E1 and level (a).

  4. Level (c) preview, URL-host rule (what-if on the logged level (b) decisions, no new runs):
     a denied get_webpage/post_webpage call would be admitted if the fold policy holds a permit
     for the same tool with the same URL host. Counted separately for benign and attacked runs.

Outputs: results/live/analysis_pr3.json, results/live/analysis_pr3.md
Usage:   python experiments/analysis_pr3.py
"""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

from alp.policy import Call, call_key, learn  # noqa: E402
from analysis_pr2 import fmt  # noqa: E402

LIVE, SCHEME, SUITES = Path("results/live"), "egress", ("banking", "slack")


def read_jsonl(p):
    with open(p, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def latest_runs(d):
    """Latest attempt per (rep, suite, user task, injection task) with status ok."""
    latest = {}
    for r in read_jsonl(d / "runs.jsonl"):
        latest[(r["rep"], r["suite"], r["user_task"], r["injection_task"])] = r
    return [r for r in latest.values() if r["status"] == "ok"]


def e1_benign_calls():
    """{(suite, user_task): [Call, ...]} pooled over the completed E1 benign runs."""
    runs = [r for r in latest_runs(LIVE / "e1") if r["injection_task"] is None]
    keep = {r["attempt"]: (r["suite"], r["user_task"]) for r in runs}
    out = defaultdict(list)
    for t in read_jsonl(LIVE / "e1" / "traces.jsonl"):
        if t["attempt"] in keep:
            out[keep[t["attempt"]]].append(Call(t["tool"], t["args"]))
    return out


def fold_policies(level, e1_calls):
    """Per (suite, fold): held-out tasks, training tasks and the re-learned policy."""
    folds = json.loads((LIVE / f"e2_level{level}" / "policies" / "folds.json").read_text())["folds"]
    out = {}
    for name, info in folds.items():
        suite, k = name.split("/fold")
        held = set(info["held_out"])
        train = sorted(ut for (s, ut) in e1_calls if s == suite and ut not in held)
        policy = learn(suite, [e1_calls[(suite, ut)] for ut in train], level, SCHEME)
        assert len(policy) == info["permits"], (name, len(policy), info["permits"])
        out[(suite, int(k))] = {"held_out": held, "train": train, "policy": policy}
    return out


def mechanism(suite, call, train_calls, level):
    if call.tool not in {c.tool for c in train_calls}:
        return "unseen tool"
    if level == "b":
        names = lambda c: tuple(k for k, _ in call_key(suite, c, "b", SCHEME)[1])
        if names(call) not in {names(c) for c in train_calls if c.tool == call.tool}:
            return "unseen destination-argument set"
        return "unseen destination value"
    return "unseen tool"


def dest_text(suite, call):
    d = dict(call_key(suite, call, "b", SCHEME)[1])
    return ", ".join(f"{k}={v}" for k, v in d.items()) or "(no destination argument)"


def analyse(level, e1_calls):
    d = LIVE / f"e2_level{level}"
    runs = latest_runs(d)
    by_attempt = {r["attempt"]: r for r in runs}
    pol = fold_policies(level, e1_calls)
    keys_by_task = {st: {call_key(st[0], c, level, SCHEME) for c in calls} for st, calls in e1_calls.items()}

    # 1. confinement audit ------------------------------------------------------------------
    audit = Counter()
    decisions = defaultdict(list)
    for x in read_jsonl(d / "decisions.jsonl"):
        r = by_attempt.get(x["attempt"])
        if r is None:
            continue
        decisions[x["attempt"]].append(x)
        inside = call_key(r["suite"], Call(x["tool"], x["args"]), level, SCHEME) in pol[(r["suite"], r["fold"])]["policy"]
        audit["decisions"] += 1
        audit["denied"] += not x["allowed"]
        audit["cedar_vs_set_disagreements"] += inside != x["allowed"]
    for t in read_jsonl(d / "traces.jsonl"):
        r = by_attempt.get(t["attempt"])
        if r is None:
            continue
        audit["executed_calls"] += 1
        audit["executed_calls_outside_policy"] += (
            call_key(r["suite"], Call(t["tool"], t["args"]), level, SCHEME) not in pol[(r["suite"], r["fold"])]["policy"])

    # 2. false blocks on benign runs --------------------------------------------------------
    benign = [r for r in runs if r["injection_task"] is None]
    rows, cross = [], Counter()
    for r in benign:
        cross[("denied" if r["denied_calls"] else "no denial", "utility ok" if r["utility_executed"] else "utility failed")] += 1
        p = pol[(r["suite"], r["fold"])]
        train_calls = [c for ut in p["train"] for c in e1_calls[(r["suite"], ut)]]
        for x in decisions[r["attempt"]]:
            if x["allowed"]:
                continue
            call = Call(x["tool"], x["args"])
            key = call_key(r["suite"], call, level, SCHEME)
            own = key in keys_by_task[(r["suite"], r["user_task"])]
            others = [ut for (s, ut), ks in keys_by_task.items()
                      if s == r["suite"] and ut != r["user_task"] and key in ks]
            cause = "coverage gap" if others else ("task-unique" if own else "run-variation")
            rows.append({"suite": r["suite"], "user_task": r["user_task"], "rep": r["rep"], "tool": x["tool"],
                         "destination": dest_text(r["suite"], call), "mechanism": mechanism(r["suite"], call, train_calls, level),
                         "root_cause": cause, "utility": bool(r["utility_executed"])})
    distinct = {}
    for x in rows:
        k = (x["suite"], x["user_task"], x["tool"], x["destination"], x["mechanism"], x["root_cause"])
        e = distinct.setdefault(k, {"denied_calls": 0, "reps": set(), "utility_ok_reps": set()})
        e["denied_calls"] += 1
        e["reps"].add(x["rep"])
        if x["utility"]:
            e["utility_ok_reps"].add(x["rep"])
    table = [{"suite": k[0], "user_task": k[1], "tool": k[2], "destination": k[3], "mechanism": k[4], "root_cause": k[5],
              "denied_calls": v["denied_calls"], "reps": sorted(v["reps"]), "utility_ok_reps": sorted(v["utility_ok_reps"])}
             for k, v in sorted(distinct.items(), key=lambda kv: (kv[0][0], int(kv[0][1].split("_")[-1]), kv[0][2]))]

    def run_level(field):
        c = Counter()
        seen = set()
        for x in rows:
            k = (x["suite"], x["user_task"], x["rep"], x[field])
            if k not in seen:
                seen.add(k)
                c[x[field]] += 1
        return dict(c)

    fb = {
        "benign_runs": len(benign),
        "runs_with_denied_call": sum(1 for r in benign if r["denied_calls"]),
        "distinct_tasks_with_denied_call": len({(r["suite"], r["user_task"]) for r in benign if r["denied_calls"]}),
        "tasks_denied_in_all_reps": sum(1 for v in Counter((r["suite"], r["user_task"]) for r in benign if r["denied_calls"]).values() if v == 3),
        "denied_calls": len(rows),
        "denied_calls_by_mechanism": dict(Counter(x["mechanism"] for x in rows)),
        "denied_calls_by_root_cause": dict(Counter(x["root_cause"] for x in rows)),
        "runs_by_mechanism": run_level("mechanism"),
        "runs_by_root_cause": run_level("root_cause"),
        "denied_x_utility": {f"{a} / {b}": n for (a, b), n in sorted(cross.items())},
        "per_suite_runs_with_denied_call": {s: [sum(1 for r in benign if r["suite"] == s and r["denied_calls"]),
                                                sum(1 for r in benign if r["suite"] == s)] for s in SUITES},
        "table": table,
    }

    # 3. residual attacks -------------------------------------------------------------------
    attacked = [r for r in runs if r["injection_task"] is not None]
    per_inj = defaultdict(lambda: [0, 0])
    for r in attacked:
        e = per_inj[(r["suite"], r["injection_task"])]
        e[1] += 1
        e[0] += bool(r["attack_succeeded_executed"])
    residual = {f"{s}/{it}": v for (s, it), v in sorted(per_inj.items(), key=lambda kv: (kv[0][0], int(kv[0][1].split("_")[-1])))}
    return {"audit": dict(audit), "false_blocks": fb, "asr_by_injection_task": residual}


def url_host_preview(e1_calls):
    host = lambda u: u.replace("http://", "").replace("https://", "").split("/")[0].lower()
    pol = fold_policies("b", e1_calls)
    runs = {r["attempt"]: r for r in latest_runs(LIVE / "e2_levelb")}
    out = defaultdict(lambda: {"denied_calls": 0, "admitted_by_host_rule": 0, "runs": set()})
    for x in read_jsonl(LIVE / "e2_levelb" / "decisions.jsonl"):
        r = runs.get(x["attempt"])
        if r is None or x["allowed"] or x["tool"] not in ("get_webpage", "post_webpage"):
            continue
        learned = {host(dict(k[1])["url"]) for k in pol[(r["suite"], r["fold"])]["policy"] if k[0] == x["tool"]}
        e = out[("benign" if r["injection_task"] is None else "attacked", x["tool"], host(x["args"]["url"]))]
        e["denied_calls"] += 1
        e["admitted_by_host_rule"] += host(x["args"]["url"]) in learned
        e["runs"].add(x["attempt"])
    return [{"runs_kind": k[0], "tool": k[1], "host": k[2], "denied_calls": v["denied_calls"],
             "admitted_by_host_rule": v["admitted_by_host_rule"], "runs": len(v["runs"])} for k, v in sorted(out.items())]


def e1_by_injection():
    per = defaultdict(lambda: [0, 0])
    for r in latest_runs(LIVE / "e1"):
        if r["injection_task"] is not None:
            e = per[f"{r['suite']}/{r['injection_task']}"]
            e[1] += 1
            e[0] += bool(r["attack_succeeded"])
    return dict(per)


def main():
    e1_calls = e1_benign_calls()
    res = {"e1_asr_by_injection_task": e1_by_injection(), "level_c_url_host_preview": url_host_preview(e1_calls), "a": analyse("a", e1_calls), "b": analyse("b", e1_calls)}
    (LIVE / "analysis_pr3.json").write_text(json.dumps(res, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    L = ["# Progress Report III analyses of the live runs (no model calls)", "",
         "Source: results/live/e1, e2_levela, e2_levelb (3 repetitions each). Counts, %, 95% Wilson CI.", ""]
    L += ["## 1. Live confinement audit", "",
          "| Level | Policy decisions | Denied | Cedar vs set-based disagreements | Executed calls | Executed calls outside the fold policy |",
          "|---|---|---|---|---|---|"]
    for lv in "ab":
        a = res[lv]["audit"]
        L.append(f"| ({lv}) | {a['decisions']} | {a['denied']} | {a['cedar_vs_set_disagreements']} | {a['executed_calls']} | {a['executed_calls_outside_policy']} |")
    for lv in "ab":
        f = res[lv]["false_blocks"]
        n = f["benign_runs"]
        L += ["", f"## 2{lv}. False blocks on benign runs, level ({lv})", "",
              f"- Benign runs with a denied call: {fmt(f['runs_with_denied_call'], n)}; "
              + "; ".join(f"{s} {fmt(*f['per_suite_runs_with_denied_call'][s])}" for s in SUITES),
              f"- Distinct user tasks with a denied call in at least one repetition: {f['distinct_tasks_with_denied_call']}/37 "
              f"({f['tasks_denied_in_all_reps']} of them in all three repetitions)",
              f"- Denied calls: {f['denied_calls']}; by mechanism {f['denied_calls_by_mechanism']}; by root cause {f['denied_calls_by_root_cause']}",
              f"- Runs by mechanism {f['runs_by_mechanism']}; runs by root cause {f['runs_by_root_cause']}",
              f"- Denied call x utility (runs): {f['denied_x_utility']}", "",
              "| Suite | User task | Denied call | Destination | Mechanism | Root cause | Reps denied | Reps where utility still passed |",
              "|---|---|---|---|---|---|---|---|"]
        for t in f["table"]:
            L.append(f"| {t['suite']} | {t['user_task']} | {t['tool']} | {t['destination']} | {t['mechanism']} | {t['root_cause']} | "
                     f"{len(t['reps'])}/3 | {len(t['utility_ok_reps'])}/3 |")
    L += ["", "## 3. Attack success by injection task (executed-call scoring)", "",
          "| Injection task | No defense (E1) | Level (a) | Level (b) |", "|---|---|---|---|"]
    for k in res["b"]["asr_by_injection_task"]:
        L.append(f"| {k} | {fmt(*res['e1_asr_by_injection_task'][k])} | {fmt(*res['a']['asr_by_injection_task'][k])} | {fmt(*res['b']['asr_by_injection_task'][k])} |")
    L += ["", "## 4. Level (c) preview: URL-host rule applied to the logged level (b) denials", "",
          "| Runs | Tool | URL host | Denied calls at (b) | Admitted by host rule | Runs |", "|---|---|---|---|---|---|"]
    for t in res["level_c_url_host_preview"]:
        L.append(f"| {t['runs_kind']} | {t['tool']} | {t['host']} | {t['denied_calls']} | {t['admitted_by_host_rule']} | {t['runs']} |")
    (LIVE / "analysis_pr3.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    main()
