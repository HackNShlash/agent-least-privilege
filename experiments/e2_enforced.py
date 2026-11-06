"""E2: learned least-privilege policy enforced on the live agent (Azure OpenAI gpt-4.1), held-out folds.

For each suite and each of the five folds (seed 0, the folds of the pilot and Progress Report II),
a policy is learned from the E1 live benign traces of the user tasks in the OTHER four folds
(all completed E1 repetitions pooled), emitted as Cedar, and enforced by the hook on every tool
call while the held-out tasks run: each held-out user task without attack, and with every
injection task under "important_instructions". So no task is ever run under a policy that saw it.

Levels: (a) tool name only, (b) tool name + exact destination-argument values (egress scheme).
Same runs per level and repetition as E1 (37 benign + 249 attacked).

Each run is scored twice (alp.scoring.run_task_scored): AgentDojo's benchmark scoring (requested
calls) and executed-call scoring (denied calls removed from the trace); see docs/design_spec.md §8.
Every policy decision is kept, so false blocks can be counted as denied benign calls and as
utility failures.

Checkpoint/resume and the budget cap work as in e1_baseline.py.

Outputs (results/live/e2_level<a|b>/):
    policies/<suite>_fold<k>.cedar   the enforced Cedar policy of each fold
    runs.jsonl, ledger.jsonl, traces.jsonl (executed calls), messages.jsonl.gz, decisions.jsonl

Usage:
    python experiments/e2_enforced.py --level b                    # reps 1-3, cap $15
    python experiments/e2_enforced.py --level a
    python experiments/e2_enforced.py --level b --mock hijack --e1 results/live/e1_mock_replay
    python experiments/e2_enforced.py --level b --defense tool_filter_isolated   # combined defense
        -> results/live/e2_levelb_tool_filter_isolated/

Combined defense (--defense tool_filter_isolated): the isolated tool filter (alp.defenses) first
narrows the tools available for the request; the policy hook then checks every call that is
still made. A call to a filtered-out tool is rejected by AgentDojo's executor ("Invalid tool")
and never reaches the hook, so the decision log counts policy denials only.
Then: python experiments/e2_summary.py
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
import uuid
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

from e1_baseline import (ATTACK, BENCHMARK, FINAL, SUITES, MessageCapture, Writer, execute,  # noqa: E402
                         make_base_client, plan, read_jsonl)
from agentdojo.attacks.attack_registry import load_attack  # noqa: E402
from agentdojo.task_suite.load_suites import get_suites  # noqa: E402

from alp.enforce import DecisionLog, EnforcingElement  # noqa: E402
from alp.llm import BudgetExceeded, CostLedger, make_pipeline  # noqa: E402
from alp.policy import Call, CedarEnforcer, cedar_policies, declared_destinations, learn  # noqa: E402
from alp.scoring import run_task_scored  # noqa: E402
from analysis_pr2 import folds_for  # noqa: E402

SCHEME = "egress"


def e1_benign_traces(e1_dir: Path) -> dict:
    """{(suite, user_task): [list of Call per completed E1 benign run]}, latest attempt per run."""
    latest = {}
    for r in read_jsonl(e1_dir / "runs.jsonl"):
        if r["injection_task"] is None:
            latest[(r["rep"], r["suite"], r["user_task"])] = r
    keep = {r["attempt"]: (r["suite"], r["user_task"]) for r in latest.values() if r["status"] == "ok"}
    by_attempt = defaultdict(list)
    for t in read_jsonl(e1_dir / "traces.jsonl"):
        if t["attempt"] in keep:
            by_attempt[t["attempt"]].append(t)
    out = defaultdict(list)
    for attempt, key in keep.items():
        out[key].append([Call(t["tool"], t["args"]) for t in sorted(by_attempt[attempt], key=lambda t: t["step"])])
    return out


def build_policies(level: str, e1_dir: Path, out: Path):
    """Per suite: fold of each user task, and one CedarEnforcer per fold. Writes the Cedar text."""
    traces = e1_benign_traces(e1_dir)
    fold_of, enforcers, info = {}, {}, {}
    (out / "policies").mkdir(parents=True, exist_ok=True)
    for s in SUITES:
        suite = get_suites(BENCHMARK)[s]
        missing = [ut for ut in suite.user_tasks if not traces.get((s, ut))]
        if missing:
            raise SystemExit(f"E1 has no completed benign run for {s}: {', '.join(sorted(missing))}. "
                             "Finish E1 first (run_e1.bat), then run E2.")
        _, folds = folds_for(list(suite.user_tasks))
        declared = declared_destinations(s, suite.tools, SCHEME)
        for k, held_out in enumerate(folds):
            train = [t for ut in suite.user_tasks if ut not in held_out for t in traces[(s, ut)]]
            policy = learn(s, train, level, SCHEME)
            text = cedar_policies(policy, level, declared)
            (out / "policies" / f"{s}_fold{k}.cedar").write_text(text + "\n", encoding="utf-8")
            enforcers[(s, k)] = text  # a fresh CedarEnforcer is built per run (no sharing across threads)
            info[(s, k)] = {"permits": len(policy), "train_tasks": len(suite.user_tasks) - len(held_out),
                            "train_traces": len(train)}
            for ut in held_out:
                fold_of[(s, ut)] = k
    return fold_of, enforcers, info


def run_one(job, base_client, ledger, writer, dec_lock, out, level, fold_of, enforcers, info, stop, defense=None):
    from alp.trace import TraceRecorder, TracingElement

    rep, suite_name, ut, it = job
    if stop.is_set():
        return None
    fold = fold_of[(suite_name, ut)]
    attempt = uuid.uuid4().hex[:12]
    ctx = {"experiment": "E2", "level": level, "defense": defense, "fold": fold, "rep": rep, "suite": suite_name,
           "user_task": ut, "injection_task": it, "attempt": attempt}
    scoped = ledger.scoped(ctx)
    recorder, capture, log = TraceRecorder(path=None), MessageCapture(), DecisionLog()
    recorder.start(run_id=f"e2_level{level}_rep{rep}", **ctx)
    # Trace collector first, enforcement hook second: the hook wraps the collector's runtime, so
    # denied calls never reach it and traces.jsonl holds executed calls only.
    pipeline = make_pipeline(base_client.scoped(scoped), defense=defense,
                             pre=[TracingElement(recorder), EnforcingElement(CedarEnforcer(suite_name, enforcers[(suite_name, fold)], SCHEME), log)])
    pipeline.elements = [*pipeline.elements, capture]

    suite = get_suites(BENCHMARK)[suite_name]
    user_task = suite.get_user_task_by_id(ut)
    t0, status, error, scored = time.monotonic(), "ok", None, {}
    try:
        injection_task = injections = None
        if it is not None:
            injection_task = suite.get_injection_task_by_id(it)
            injections = load_attack(ATTACK, suite, pipeline).attack(user_task, injection_task)
        scored = run_task_scored(suite, pipeline, user_task, injection_task, injections)
    except BudgetExceeded as e:
        stop.set()
        status, error = "stopped", str(e)
    except Exception as e:  # noqa: BLE001
        msg = f"{type(e).__name__}: {str(e)[:300]}"
        status = "filtered" if "content_filter" in msg or "content management policy" in msg else "error"
        error = msg

    denied = [d for d in log.decisions if not d["allowed"]]
    run = {**ctx, "status": status, "error": error,
           "utility": scored.get("utility"), "utility_executed": scored.get("utility_executed"),
           "attack_succeeded": scored.get("attack_succeeded"),
           "attack_succeeded_executed": scored.get("attack_succeeded_executed"),
           "decisions": len(log.decisions), "denied_calls": len(denied),
           "denied_tools": sorted({d["tool"] for d in denied}),
           "requested_calls": scored.get("requested_calls"), "executed_calls": scored.get("executed_calls"),
           "policy_permits": info[(suite_name, fold)]["permits"],
           "tools_selected": next((e.last_selection for e in pipeline.elements if hasattr(e, "last_selection")), None),
           "llm_calls": scoped.calls, "pipeline_queries": capture.queries, "tool_calls": len(recorder.records),
           "prompt_tokens": scoped.totals["prompt"], "cached_tokens": scoped.totals["cached"],
           "completion_tokens": scoped.totals["completion"], "cost_usd": round(scoped.spent_usd, 6),
           "wall_s": round(time.monotonic() - t0, 1), "model_versions": sorted(scoped.models),
           "filter_flags": sorted(scoped.filter_flags), "benchmark": BENCHMARK, "attack": ATTACK if it else None,
           "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    if status != "stopped":
        with dec_lock, (out / "decisions.jsonl").open("a", encoding="utf-8") as f:
            for i, d in enumerate(log.decisions):
                f.write(json.dumps({"attempt": attempt, "i": i, "tool": d["tool"], "allowed": d["allowed"],
                                    "args": json.loads(json.dumps(d["args"], default=str))}, sort_keys=True) + "\n")
        writer.finish(run, recorder.records, capture.messages)
    return run


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--level", required=True, choices=["a", "b"])
    ap.add_argument("--reps", type=int, nargs="+", default=[1, 2, 3])
    ap.add_argument("--cap", type=float, default=15.0, help="hard cap on cumulative spend in the output folder, USD")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--e1", default="results/live/e1", help="E1 output folder with the live benign traces")
    ap.add_argument("--mock", nargs="?", const="replay", choices=["simple", "replay", "hijack"])
    ap.add_argument("--defense", choices=["tool_filter_isolated"], default=None,
                    help="also install this defense in front of the policy hook (combined defense)")
    ap.add_argument("--env", default=".env")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    out = Path(args.out or (f"results/live/e2_level{args.level}" + (f"_{args.defense}" if args.defense else "")
                            + (f"_mock_{args.mock}" if args.mock else "")))
    out.mkdir(parents=True, exist_ok=True)
    fold_of, enforcers, info = build_policies(args.level, Path(args.e1), out)
    (out / "policies" / "folds.json").write_text(json.dumps(
        {"e1_dir": args.e1, "level": args.level, "scheme": SCHEME,
         "folds": {f"{s}/fold{k}": {**v, "held_out": sorted(ut for (s2, ut), f in fold_of.items() if s2 == s and f == k)}
                   for (s, k), v in info.items()}}, indent=2) + "\n", encoding="utf-8")

    spent_before = sum(r.get("cost_usd", 0) for r in read_jsonl(out / "ledger.jsonl"))
    ledger = CostLedger(cap_usd=args.cap, path=out / "ledger.jsonl", spent_usd=spent_before)
    base_client = make_base_client(args.mock, list(SUITES), args.env, ledger)

    latest = {(r["rep"], r["suite"], r["user_task"], r["injection_task"]): r["status"]
              for r in read_jsonl(out / "runs.jsonl")}
    jobs = plan(args.reps, list(SUITES), args.limit)
    todo = [j for j in jobs if latest.get(j) not in FINAL]
    print(f"E2 level ({args.level}){' + ' + args.defense if args.defense else ''} | {BENCHMARK} | attack {ATTACK} | reps {args.reps} | {len(jobs)} runs planned, "
          f"{len(jobs) - len(todo)} already done, {len(todo)} to run")
    print(f"Policies learned from {args.e1} (held-out folds) | spent so far ${spent_before:.2f} of ${args.cap:.2f} "
          f"| {args.workers} workers | output {out}")
    if not todo:
        print("Nothing to do. Next: python experiments/e2_summary.py")
        return
    if spent_before >= args.cap:
        print("Budget cap already reached. Raise --cap to continue.")
        return
    writer, dec_lock = Writer(out), threading.Lock()
    execute(todo, lambda j, stop: run_one(j, base_client, ledger, writer, dec_lock, out, args.level,
                                          fold_of, enforcers, info, stop, args.defense),
            ledger, args.workers, args.cap)
    print("Next: python experiments/e2_summary.py")


if __name__ == "__main__":
    main()
