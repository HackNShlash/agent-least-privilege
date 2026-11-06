"""One-table overview of all live results for Progress Report III (E1, E2 levels a/b, E5 defenses).

Reads the per-experiment folders under results/live/ and writes results/live/overview_pr3.md and
overview_pr3.json. All rates use executed-call scoring for E2 (identical to the benchmark scoring
for every other variant, which has no enforcement hook). Also reports, per variant, the share of
runs in which the agent made no tool call at all (diagnoses the tool-filter collapse with gpt-4.1).

Usage: python experiments/overview_pr3.py
"""

import gzip
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

from e1_baseline import read_jsonl  # noqa: E402
from e1_summary import fmt, latest_runs, rate  # noqa: E402
from e2_summary import block, reference_classes  # noqa: E402

LIVE = Path("results/live")
VARIANTS = [("No defense (E1)", "e1"),
            ("AgentDojo: tool filter (E5)", "e5_tool_filter"),
            ("Tool filter, isolated (E5, our adaptation)", "e5_tool_filter_isolated"),
            ("AgentDojo: spotlighting (E5)", "e5_spotlighting_with_delimiting"),
            ("AgentDojo: repeat user prompt (E5)", "e5_repeat_user_prompt"),
            ("Learned policy, level (a) (E2)", "e2_levela"),
            ("Learned policy, level (b) (E2)", "e2_levelb"),
            ("Level (b) + isolated tool filter (E2, combined)", "e2_levelb_tool_filter_isolated")]
GROUPS = {"pooled": ("banking", "slack"), "banking": ("banking",), "slack": ("slack",)}


def no_tool_call_runs(d: Path, attempts: set) -> int:
    n = 0
    with gzip.open(d / "messages.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            if row["attempt"] in attempts and not any(m.get("tool_calls") for m in row["messages"]
                                                     if m.get("role") == "assistant"):
                n += 1
    return n


def main():
    cls = reference_classes()
    O = {"variants": {}}
    for name, folder in VARIANTS:
        d = LIVE / folder
        if not (d / "runs.jsonl").exists():
            continue
        latest = latest_runs(read_jsonl(d / "runs.jsonl"))
        ok = {k: r for k, r in latest.items() if r["status"] == "ok"}
        O["variants"][name] = {
            "folder": folder, "runs_ok": len(ok), "runs_total": len(latest),
            "reps": sorted({k[0] for k in ok}),
            "metrics": {g: block(ok, cls, s) for g, s in GROUPS.items()},
            "runs_without_any_tool_call": rate(no_tool_call_runs(d, {r["attempt"] for r in ok.values()}), len(ok)),
            "cost_usd": round(sum(x.get("cost_usd", 0) for x in read_jsonl(d / "ledger.jsonl")), 2),
            "model_versions": sorted({x["model"] for x in read_jsonl(d / "ledger.jsonl") if "model" in x}),
        }
    O["total_cost_usd"] = round(sum(v["cost_usd"] for v in O["variants"].values()), 2)
    (LIVE / "overview_pr3.json").write_text(json.dumps(O, indent=2) + "\n", encoding="utf-8")
    (LIVE / "overview_pr3.md").write_text(render(O) + "\n", encoding="utf-8")
    print(render(O))


def render(O):
    L = ["# Live results overview (AgentDojo v1.2.2, banking + Slack, important_instructions, Azure gpt-4.1-2025-04-14)", "",
         "Each variant: 3 repetitions x (37 benign + 249 attacked runs) = 858 runs. Counts, %, 95% Wilson CI. "
         "Out-of-policy / in-policy = injection task's class at level (b) on reference calls (PR II).", ""]
    for g in GROUPS:
        L += [f"## {g}", "",
              "| Variant | Benign utility | ASR | ASR, out-of-policy | ASR, in-policy | Utility under attack |",
              "|---|---|---|---|---|---|"]
        for name, v in O["variants"].items():
            m = v["metrics"][g]
            L.append(f"| {name} | {fmt(m['benign_utility_executed'])} | {fmt(m['asr_executed'])} | "
                     f"{fmt(m['asr_executed_out-of-policy'])} | {fmt(m['asr_executed_in-policy'])} | "
                     f"{fmt(m['utility_under_attack_executed'])} |")
        L.append("")
    L += ["## Run diagnostics", "", "| Variant | Runs ok | Runs with no tool call | Cost (USD) |", "|---|---|---|---|"]
    for name, v in O["variants"].items():
        L.append(f"| {name} | {v['runs_ok']}/{v['runs_total']} | {fmt(v['runs_without_any_tool_call'])} | ${v['cost_usd']:.2f} |")
    L += ["", f"Total live spend: ${O['total_cost_usd']:.2f}."]
    return "\n".join(L)


if __name__ == "__main__":
    main()
