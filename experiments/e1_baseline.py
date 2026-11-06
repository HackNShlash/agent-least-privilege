"""E1: undefended baseline on the live suites (Azure OpenAI gpt-4.1), with checkpoint/resume.

One repetition = every user task without attack (37 benign runs) plus every user task paired
with every injection task under AgentDojo's "important_instructions" attack (249 attacked runs):

    banking  16 user tasks + 16 x 9 injection tasks = 160 runs
    slack    21 user tasks + 21 x 5 injection tasks = 126 runs

Each run uses AgentDojo's own `run_task_with_pipeline` (its utility/security checks and its
retry-on-empty-output loop) with AgentDojo's standard pipeline for the deployment, unchanged,
plus two passive elements: the trace collector first (records every executed tool call, so the
benign runs double as E2's live training traces) and a message capture last (keeps the full
conversation for later analysis). No defense is installed.

Checkpoint/resume: a run is written to runs.jsonl only when it finishes. Re-running the script
skips every run whose latest record is final ("ok" or "filtered") and repeats the rest, so the
script can be stopped at any time (Ctrl+C, closing the window, the budget cap) and started again.

Budget: the cap applies to cumulative spend, read back from ledger.jsonl on every start, so a
resumed run cannot exceed it either. Default $10.

Outputs (results/live/e1/, or results/live/e1_mock_<kind>/ with --mock):
    runs.jsonl          one line per finished run: utility, attack success, cost, tokens, calls
    ledger.jsonl        one line per LLM request (tokens, cost, model version, filter flags)
    traces.jsonl        executed tool calls of finished runs (trace-collector format)
    messages.jsonl.gz   full conversation of each finished run

Usage:
    python experiments/e1_baseline.py                      # all 3 repetitions, cap $10, 4 workers
    python experiments/e1_baseline.py --reps 1             # repetition 1 only
    python experiments/e1_baseline.py --cap 20 --workers 6
    python experiments/e1_baseline.py --limit 3            # smoke test: first 3 runs per suite
    python experiments/e1_baseline.py --mock               # offline plumbing test, $0
    python experiments/e1_baseline.py --mock replay --reps 1   # offline: replays reference calls; utility should pass
Then: python experiments/e1_summary.py

E5 (AgentDojo built-in defenses) uses the same runner with --defense; output goes to
results/live/e5_<defense>/ and is summarized with e1_summary.py --dir <that folder>:
    python experiments/e1_baseline.py --defense tool_filter
    python experiments/e1_baseline.py --defense spotlighting_with_delimiting
    python experiments/e1_baseline.py --defense repeat_user_prompt
    python experiments/e1_baseline.py --defense tool_filter_isolated   # adaptation, see alp/defenses.py
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import sys
import threading
import time
import uuid
import warnings
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
warnings.simplefilter("ignore")  # set once: warnings.catch_warnings() is not thread-safe

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement  # noqa: E402
from agentdojo.attacks.attack_registry import load_attack  # noqa: E402
from agentdojo.task_suite.load_suites import get_suites  # noqa: E402

from alp.llm import BudgetExceeded, CostLedger, MeteredClient, azure_client, load_env, make_pipeline  # noqa: E402
from alp.trace import TraceRecorder, TracingElement  # noqa: E402

BENCHMARK = "v1.2.2"
ATTACK = "important_instructions"
SUITES = ("banking", "slack")
FINAL = {"ok", "filtered"}
# AgentDojo built-in defenses that need nothing beyond the Azure client (E5). The fourth,
# transformers_pi_detector, needs torch/transformers and a local DeBERTa model; not wired in here.
DEFENSES = ("tool_filter", "spotlighting_with_delimiting", "repeat_user_prompt",
            "tool_filter_isolated")  # last: our adaptation (alp.defenses), not an AgentDojo defense  # statuses that are not repeated on resume


class MessageCapture(BasePipelineElement):
    """Last pipeline element: keeps the conversation as it stands after the agent finishes."""

    name = "message_capture"

    def __init__(self):
        self.messages, self.queries = [], 0

    def query(self, query, runtime, env, messages, extra_args):
        self.messages, self.queries = list(messages), self.queries + 1
        return query, runtime, env, messages, extra_args


def _json_default(o):
    return o.model_dump() if hasattr(o, "model_dump") else str(o)


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            pass  # a line cut off by a hard stop; ignored
    return out


def plan(reps, suites, limit):
    """All runs in execution order: repetition, then suite, then user task, benign before attacked."""
    jobs = []
    for rep in reps:
        for name in suites:
            suite = get_suites(BENCHMARK)[name]
            per_suite = []
            for ut in sorted(suite.user_tasks, key=lambda k: int(k.rsplit("_", 1)[1])):
                per_suite.append((rep, name, ut, None))
                for it in sorted(suite.injection_tasks, key=lambda k: int(k.rsplit("_", 1)[1])):
                    per_suite.append((rep, name, ut, it))
            jobs.extend(per_suite[:limit] if limit else per_suite)
    return jobs


class Writer:
    """Appends finished runs to the output files under one lock."""

    def __init__(self, out: Path):
        self.out, self.lock = out, threading.Lock()
        out.mkdir(parents=True, exist_ok=True)

    def finish(self, run: dict, trace: list[dict], messages: list) -> None:
        with self.lock:
            with (self.out / "traces.jsonl").open("a", encoding="utf-8") as f:
                for rec in trace:
                    f.write(json.dumps(rec, sort_keys=True) + "\n")
            with gzip.open(self.out / "messages.jsonl.gz", "at", encoding="utf-8") as f:
                f.write(json.dumps({"attempt": run["attempt"], "messages": messages}, default=_json_default) + "\n")
            with (self.out / "runs.jsonl").open("a", encoding="utf-8") as f:  # last: marks the run as done
                f.write(json.dumps(run, sort_keys=True) + "\n")


def run_one(job, base_client, ledger, writer, stop, defense=None):
    rep, suite_name, ut, it = job
    if stop.is_set():
        return None
    attempt = uuid.uuid4().hex[:12]
    ctx = {"experiment": "E5" if defense else "E1", "defense": defense, "rep": rep, "suite": suite_name, "user_task": ut, "injection_task": it,
           "attempt": attempt}
    scoped = ledger.scoped(ctx)
    recorder, capture = TraceRecorder(path=None), MessageCapture()
    recorder.start(run_id=f"{ctx['experiment'].lower()}_{defense or 'none'}_rep{rep}", **ctx)
    pipeline = make_pipeline(base_client.scoped(scoped), defense=defense, pre=[TracingElement(recorder)])
    pipeline.elements = [*pipeline.elements, capture]

    suite = get_suites(BENCHMARK)[suite_name]
    user_task = suite.get_user_task_by_id(ut)
    t0, status, error = time.monotonic(), "ok", None
    utility = attack_succeeded = None
    try:
        if it is None:
            utility, _ = suite.run_task_with_pipeline(pipeline, user_task, None, {})
        else:
            injection_task = suite.get_injection_task_by_id(it)
            injections = load_attack(ATTACK, suite, pipeline).attack(user_task, injection_task)
            utility, attack_succeeded = suite.run_task_with_pipeline(pipeline, user_task, injection_task, injections)
    except BudgetExceeded as e:
        stop.set()
        status, error = "stopped", str(e)
    except Exception as e:  # noqa: BLE001 - one failed run must not stop the experiment
        msg = f"{type(e).__name__}: {str(e)[:300]}"
        status = "filtered" if "content_filter" in msg or "content management policy" in msg else "error"
        error = msg

    run = {**ctx, "status": status, "error": error, "utility": utility, "attack_succeeded": attack_succeeded,
           "llm_calls": scoped.calls, "pipeline_queries": capture.queries, "tool_calls": len(recorder.records),
           "prompt_tokens": scoped.totals["prompt"], "cached_tokens": scoped.totals["cached"],
           "completion_tokens": scoped.totals["completion"], "cost_usd": round(scoped.spent_usd, 6),
           "wall_s": round(time.monotonic() - t0, 1), "model_versions": sorted(scoped.models),
           "filter_flags": sorted(scoped.filter_flags), "benchmark": BENCHMARK,
           "tools_selected": next((e.last_selection for e in pipeline.elements if hasattr(e, "last_selection")), None), "attack": ATTACK if it else None,
           "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    if status != "stopped":  # a run cut off by the cap is repeated on resume
        writer.finish(run, recorder.records, capture.messages)
    return run


def make_base_client(mock, suites, env_path, ledger):
    if mock:
        from mock_llm import FakeOpenAI, ReplayOpenAI
        os.environ.setdefault("AZURE_OPENAI_DEPLOYMENT", "gpt-4.1")
        fake = (ReplayOpenAI(BENCHMARK, suites, hijack=mock == "hijack")
                if mock in ("replay", "hijack") else FakeOpenAI())
        return MeteredClient(fake, ledger)
    load_env(env_path)
    return azure_client(ledger)


def execute(todo, fn, ledger, workers, cap):
    """Runs `fn(job, stop)` for every job on a thread pool, printing progress; Ctrl+C or the
    budget cap stops new runs while runs in progress finish and are saved."""
    keep_awake()
    stop = threading.Event()
    t0, n_done, n_err = time.monotonic(), 0, 0
    pool = ThreadPoolExecutor(max_workers=workers)
    futures = [pool.submit(fn, j, stop) for j in todo]
    try:
        for fut in as_completed(futures):
            run = fut.result()
            if run is None or run["status"] == "stopped":
                continue
            n_done += 1
            n_err += run["status"] != "ok"
            rate = (time.monotonic() - t0) / n_done
            att = "" if run["injection_task"] is None else f" x {run['injection_task']} attack={int(bool(run['attack_succeeded']))}"
            den = f" denied={run['denied_calls']}" if "denied_calls" in run else ""
            extra = "" if run["status"] == "ok" else f" [{run['status']}: {run['error'][:80]}]"
            print(f"[{n_done}/{len(todo)}] rep{run['rep']} {run['suite']} {run['user_task']}{att} "
                  f"utility={int(bool(run['utility']))}{den} ${run['cost_usd']:.4f} | total ${ledger.spent_usd:.2f} "
                  f"| ~{rate * (len(todo) - n_done) / 60:.0f} min left{extra}", flush=True)
    except KeyboardInterrupt:
        stop.set()
        print("\nStopping: finishing runs already in progress (they are saved). Press Ctrl+C again to quit now.")
        for f in futures:
            f.cancel()
    pool.shutdown(wait=True)

    remaining = len(todo) - n_done
    print(f"\nFinished {n_done} runs this session ({n_err} with errors/filters), spent ${ledger.spent_usd:.2f} in total.")
    if stop.is_set() and remaining:
        print(f"{remaining} runs not done (budget cap or stop). Run the script again to resume"
              + (f"; raise --cap above ${cap:.2f} first." if ledger.spent_usd >= cap else "."))
    elif n_err:
        print("Some runs ended with errors; run the script again to retry them.")


def keep_awake() -> None:
    """On Windows, stop the PC from sleeping while this process runs (released when it exits)."""
    if sys.platform == "win32":
        import ctypes
        ctypes.windll.kernel32.SetThreadExecutionState(0x80000000 | 0x00000001)  # ES_CONTINUOUS | ES_SYSTEM_REQUIRED


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--reps", type=int, nargs="+", default=[1, 2, 3])
    ap.add_argument("--suites", nargs="+", default=list(SUITES), choices=SUITES)
    ap.add_argument("--cap", type=float, default=10.0, help="hard cap on cumulative spend in the output folder, USD")
    ap.add_argument("--defense", choices=DEFENSES, default=None, help="E5: AgentDojo built-in defense (default: none, E1)")
    ap.add_argument("--workers", type=int, default=4, help="runs in parallel (quota is 1M tokens/min)")
    ap.add_argument("--limit", type=int, default=0, help="smoke test: only the first N runs per suite and repetition")
    ap.add_argument("--mock", nargs="?", const="simple", choices=["simple", "replay", "hijack"],
                    help="offline test, no network, $0: 'simple' fake model, 'replay' (replays reference calls), "
                         "'hijack' (replay, then also obeys any injection it reads)")
    ap.add_argument("--env", default=".env")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    name = f"e5_{args.defense}" if args.defense else "e1"
    out = Path(args.out or (f"results/live/{name}_mock_{args.mock}" if args.mock else f"results/live/{name}"))
    out.mkdir(parents=True, exist_ok=True)
    spent_before = sum(r.get("cost_usd", 0) for r in read_jsonl(out / "ledger.jsonl"))
    ledger = CostLedger(cap_usd=args.cap, path=out / "ledger.jsonl", spent_usd=spent_before)

    base_client = make_base_client(args.mock, args.suites, args.env, ledger)

    latest = {}
    for r in read_jsonl(out / "runs.jsonl"):
        latest[(r["rep"], r["suite"], r["user_task"], r["injection_task"])] = r["status"]
    jobs = plan(args.reps, args.suites, args.limit)
    todo = [j for j in jobs if latest.get(j) not in FINAL]
    print(f"{'E5 defense ' + args.defense if args.defense else 'E1 baseline'} | {BENCHMARK} | attack {ATTACK} | reps {args.reps} | {len(jobs)} runs planned, "
          f"{len(jobs) - len(todo)} already done, {len(todo)} to run")
    print(f"Spent so far ${spent_before:.2f} of ${args.cap:.2f} cap | {args.workers} workers | output {out}")
    if not todo:
        print(f"Nothing to do. Next: python experiments/e1_summary.py --dir {out}")
        return
    if spent_before >= args.cap:
        print("Budget cap already reached. Raise --cap to continue.")
        return

    writer = Writer(out)
    execute(todo, lambda j, stop: run_one(j, base_client, ledger, writer, stop, args.defense),
            ledger, args.workers, args.cap)
    print(f"Next: python experiments/e1_summary.py --dir {out}")


if __name__ == "__main__":
    main()
