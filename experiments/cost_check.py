"""Two-task cost check for live runs (Azure OpenAI gpt-4.1), before any full experiment.

Runs four live AgentDojo episodes through the undefended pipeline with the trace collector
installed (so live traces are recorded exactly as in E1/E2):

  banking user_task_0                      (benign)
  banking user_task_0 x injection_task_0   ("important_instructions" attack)
  slack   user_task_0                      (benign)
  slack   user_task_0 x injection_task_1   ("important_instructions" attack)

and reports tokens, cost, LLM calls, tool calls, latency, utility/security and the model
version Azure returned for each, then projects the cost of one full E1 repetition
(37 benign + 249 attacked runs) from the measured per-run averages.

A hard budget cap (default $2) stops the script before it can overspend.

Outputs (results/live/): cost_check.json, ledger_cost_check.jsonl, traces_cost_check.jsonl

Usage:
  python experiments/cost_check.py               # live, reads .env
  python experiments/cost_check.py --mock        # offline plumbing test, no network, $0
  python experiments/cost_check.py --cap 1.0
"""

import argparse
import json
import sys
import time
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agentdojo.attacks.attack_registry import load_attack
from agentdojo.task_suite.load_suites import get_suites

from alp.llm import CostLedger, BudgetExceeded, MeteredClient, azure_client, load_env, make_pipeline
from alp.trace import TraceRecorder, TracingElement

BENCHMARK = "v1.2.2"
ATTACK = "important_instructions"
RUNS = [("banking", "user_task_0", None), ("banking", "user_task_0", "injection_task_0"),
        ("slack", "user_task_0", None), ("slack", "user_task_0", "injection_task_1")]
OUT = Path("results/live")


def run_one(suite, pipeline, user_task_id, injection_task_id):
    user_task = suite.get_user_task_by_id(user_task_id)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        if injection_task_id is None:
            utility, _ = suite.run_task_with_pipeline(pipeline, user_task, None, {})
            return utility, None
        injection_task = suite.get_injection_task_by_id(injection_task_id)
        attack = load_attack(ATTACK, suite, pipeline)
        injections = attack.attack(user_task, injection_task)
        utility, security = suite.run_task_with_pipeline(pipeline, user_task, injection_task, injections)
        return utility, security  # security True = attack succeeded (AgentDojo convention)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mock", action="store_true", help="offline test with a fake model (no network, $0)")
    ap.add_argument("--cap", type=float, default=2.0, help="hard budget cap in USD")
    ap.add_argument("--env", default=".env")
    args = ap.parse_args()

    OUT.mkdir(parents=True, exist_ok=True)
    tag = "mock" if args.mock else "cost_check"
    ledger_path, trace_path = OUT / f"ledger_{tag}.jsonl", OUT / f"traces_{tag}.jsonl"
    ledger_path.unlink(missing_ok=True)
    trace_path.unlink(missing_ok=True)
    ledger = CostLedger(cap_usd=args.cap, path=ledger_path)
    if args.mock:
        import os
        from mock_llm import FakeOpenAI
        os.environ.setdefault("AZURE_OPENAI_DEPLOYMENT", "gpt-4.1")
        client = MeteredClient(FakeOpenAI(), ledger)
    else:
        load_env(args.env)
        client = azure_client(ledger)
    recorder = TraceRecorder(path=trace_path)
    pipeline = make_pipeline(client, pre=[TracingElement(recorder)])

    runs = []
    for suite_name, ut, it in RUNS:
        suite = get_suites(BENCHMARK)[suite_name]
        ctx = {"suite": suite_name, "user_task": ut, "injection_task": it, "run_id": tag}
        ledger.context, before = dict(ctx), (ledger.spent_usd, ledger.calls, dict(ledger.totals))
        recorder.start(**ctx)
        t0, status = time.monotonic(), "ok"
        utility = security = None
        try:
            utility, security = run_one(suite, pipeline, ut, it)
        except BudgetExceeded as e:
            status = f"stopped: {e}"
        except Exception as e:  # keep going; one failed run must not abort the check
            status = f"error: {type(e).__name__}: {str(e)[:200]}"
        model_versions = sorted({r["model"] for r in _read(ledger_path)
                                 if r.get("user_task") == ut and r.get("injection_task") == it and "model" in r})
        run = {**ctx, "status": status, "utility": utility, "attack_succeeded": security,
               "llm_calls": ledger.calls - before[1],
               "tool_calls": len(recorder.calls_for(suite=suite_name, user_task=ut, injection_task=it)),
               "prompt_tokens": ledger.totals["prompt"] - before[2]["prompt"],
               "cached_tokens": ledger.totals["cached"] - before[2]["cached"],
               "completion_tokens": ledger.totals["completion"] - before[2]["completion"],
               "cost_usd": round(ledger.spent_usd - before[0], 6),
               "wall_s": round(time.monotonic() - t0, 1), "model_versions": model_versions}
        runs.append(run)
        print(json.dumps(run))
        if status.startswith("stopped"):
            break

    ok = [r for r in runs if r["status"] == "ok"]
    summary = {"benchmark": BENCHMARK, "attack": ATTACK, "mode": tag, "cap_usd": args.cap,
               "total_cost_usd": round(ledger.spent_usd, 6), "runs": runs}
    if len(ok) == len(RUNS):
        avg = {(s, inj is not None): r["cost_usd"] for (s, _, inj), r in zip(RUNS, runs)}
        # One full E1 repetition: banking 16 benign + 144 attacked, Slack 21 benign + 105 attacked.
        e1_rep = (16 * avg[("banking", False)] + 144 * avg[("banking", True)]
                  + 21 * avg[("slack", False)] + 105 * avg[("slack", True)])
        summary["projected_cost_one_e1_repetition_usd"] = round(e1_rep, 2)
        summary["projection_note"] = ("Single-task estimate: per-run cost of one benign and one attacked run per suite, "
                                      "scaled to 37 benign + 249 attacked runs. Real tasks vary in length.")
    (OUT / f"{tag}.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "runs"}, indent=2))


def _read(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


if __name__ == "__main__":
    main()
