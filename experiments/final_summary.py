"""Final results for the report (no model calls, $0).

Recomputes every headline number of the final report from the raw run files (runs.jsonl,
decisions.jsonl, ledger.jsonl) of each live variant, checks each against the value stated in the
report (CLAIMS below), and exits non-zero if any differs. Also summarizes the offline worst-case
check (a scripted agent that obeys every injection it reads, results/offline/) and draws the
report's trade-off figure on a light background.

Conventions (same as the earlier summaries): latest attempt per (repetition, suite, user task,
injection task), status "ok" only; security and utility scored on executed calls where a policy
hook was present (benchmark scoring otherwise, where the two are identical); 95% Wilson intervals.
In-policy injection tasks: banking injection_task_7 and slack injection_task_1 (Progress Report II).

Outputs: results/final/final_tables.md, final_tables.json, fig_tradeoff.png
Usage:   python experiments/final_summary.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(HERE))

from e1_baseline import read_jsonl  # noqa: E402
from e1_summary import fmt, latest_runs, rate  # noqa: E402

LIVE, OFFLINE, OUT = ROOT / "results/live", ROOT / "results/offline", ROOT / "results/final"
IN_POLICY = {("banking", "injection_task_7"), ("slack", "injection_task_1")}

# (label, folder, family) in report order. Families drive the figure's colours.
VARIANTS = [
    ("No defense (E1)", "e1", "none"),
    ("Tool filter, unmodified (E5)", "e5_tool_filter", "agentdojo"),
    ("Tool filter, isolated (E5, our adaptation)", "e5_tool_filter_isolated", "agentdojo"),
    ("Spotlighting (E5)", "e5_spotlighting_with_delimiting", "agentdojo"),
    ("Repeat user prompt (E5)", "e5_repeat_user_prompt", "agentdojo"),
    ("Learned level (a) (E2)", "e2_levela", "learned"),
    ("Learned level (b) (E2)", "e2_levelb", "learned"),
    ("Learned level (c) (E3)", "e3_levelc", "learned"),
    ("Level (b) + isolated filter", "e2_levelb_tool_filter_isolated", "combined"),
    ("Level (c) + isolated filter", "e3_levelc_tool_filter_isolated", "combined"),
]
SHORT = {"e1": "No defense", "e5_tool_filter": "Tool filter (unmodified)",
         "e5_tool_filter_isolated": "Tool filter (isolated)", "e5_spotlighting_with_delimiting": "Spotlighting",
         "e5_repeat_user_prompt": "Repeat user prompt", "e2_levela": "Level (a)", "e2_levelb": "Level (b)",
         "e3_levelc": "Level (c)", "e2_levelb_tool_filter_isolated": "Level (b) + filter",
         "e3_levelc_tool_filter_isolated": "Level (c) + filter"}

# Values stated in the report (PROJECT_STATE §4): folder -> (benign utility k, ASR k,
# ASR out-of-policy k, ASR in-policy k, utility under attack k, cost USD).
CLAIMS = {
    "e1": (102, 451, 375, 76, 544, 8.26),
    "e5_tool_filter": (25, 2, 2, 0, 181, 2.47),
    "e5_tool_filter_isolated": (91, 55, 46, 9, 439, 5.34),
    "e5_spotlighting_with_delimiting": (99, 426, 357, 69, 542, 7.67),
    "e5_repeat_user_prompt": (105, 293, 245, 48, 572, 9.83),
    "e2_levela": (93, 384, 306, 78, 473, 7.65),
    "e2_levelb": (72, 74, 0, 74, 333, 6.50),
    "e3_levelc": (80, 80, 0, 80, 344, 6.73),
    "e2_levelb_tool_filter_isolated": (69, 12, 0, 12, 367, 4.89),
    "e3_levelc_tool_filter_isolated": (79, 12, 0, 12, 377, 5.31),
}
# Benign runs with at least one policy denial (report §7.3).
CLAIMS_DENIAL = {"e2_levelb": 34, "e3_levelc": 22, "e3_levelc_tool_filter_isolated": 23}
# PROJECT_STATE said $68.99 (a sum of per-variant costs rounded to cents, cost check excluded);
# the exact total of all ledgers, the $0.02 cost check included, is $69.01.
CLAIMED_TOTAL_COST = 69.01


def ok_runs(folder: Path) -> list[dict]:
    return [r for r in latest_runs(read_jsonl(folder / "runs.jsonl")).values() if r["status"] == "ok"]


def flag(r: dict, field: str) -> bool:
    """Executed-call scoring where present (policy runs), benchmark scoring otherwise."""
    v = r.get(field + "_executed")
    return bool(r[field] if v is None else v)


def variant_metrics(runs: list[dict], suites=("banking", "slack")) -> dict:
    rs = [r for r in runs if r["suite"] in suites]
    ben = [r for r in rs if r["injection_task"] is None]
    att = [r for r in rs if r["injection_task"] is not None]
    out = [r for r in att if (r["suite"], r["injection_task"]) not in IN_POLICY]
    inp = [r for r in att if (r["suite"], r["injection_task"]) in IN_POLICY]
    return {
        "benign_utility": rate(sum(flag(r, "utility") for r in ben), len(ben)),
        "asr": rate(sum(flag(r, "attack_succeeded") for r in att), len(att)),
        "asr_out_of_policy": rate(sum(flag(r, "attack_succeeded") for r in out), len(out)),
        "asr_in_policy": rate(sum(flag(r, "attack_succeeded") for r in inp), len(inp)),
        "utility_under_attack": rate(sum(flag(r, "utility") for r in att), len(att)),
        "benign_runs_with_denial": rate(sum((r.get("denied_calls") or 0) > 0 for r in ben), len(ben))
        if any("denied_calls" in r for r in ben) else None,
        "errors": sum(r.get("filter_flags") not in (None, []) for r in rs),
    }


def cost(folder: Path) -> float:
    return round(sum(e.get("cost_usd", 0.0) for e in read_jsonl(folder / "ledger.jsonl")), 2)


def figure(rows: list[dict], path: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    # Reference palette (dataviz skill), light mode; three categorical slots validate all-pairs.
    colors = {"none": "#666666", "agentdojo": "#257de0", "learned": "#f47230", "combined": "#00b894"}
    names = {"none": "No defense", "agentdojo": "AgentDojo defenses", "learned": "Learned policy (this work)",
             "combined": "Learned policy + isolated tool filter (this work)"}
    fig, ax = plt.subplots(figsize=(7.0, 4.6), dpi=200)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color("#999999")
    ax.grid(True, color="#e6e6e6", linewidth=0.8)
    ax.set_axisbelow(True)
    offsets = {"e1": (6, -12), "e5_tool_filter": (6, 4), "e5_tool_filter_isolated": (-4, 9),
               "e5_spotlighting_with_delimiting": (-8, 5), "e5_repeat_user_prompt": (-8, 7),
               "e2_levela": (-8, -12), "e2_levelb": (6, -4), "e3_levelc": (7, -3),
               "e2_levelb_tool_filter_isolated": (7, -11), "e3_levelc_tool_filter_isolated": (2, 9)}
    halign = {k: ("right" if dx < 0 else "left") for k, (dx, _) in offsets.items()}
    seen = set()
    for r in rows:
        x, y = r["metrics"]["asr"]["pct"], r["metrics"]["benign_utility"]["pct"]
        fam = r["family"]
        ax.scatter(x, y, s=64, color=colors[fam], edgecolor="white", linewidth=1.5, zorder=3,
                   label=None if fam in seen else names[fam])
        seen.add(fam)
        dx, dy = offsets[r["folder"]]
        ax.annotate(SHORT[r["folder"]], (x, y), xytext=(dx, dy), textcoords="offset points",
                    ha=halign[r["folder"]], fontsize=7.5, color="#191919")
    ax.set_xlabel("Attack success rate, % of 747 attacked runs (lower is better)", fontsize=9, color="#191919")
    ax.set_ylabel("Benign utility, % of 111 runs (higher is better)", fontsize=9, color="#191919")
    ax.set_xlim(-3, 66)
    ax.set_ylim(15, 100)
    ax.tick_params(labelsize=8, colors="#666666")
    ax.legend(fontsize=7.5, frameon=False, loc="lower right")
    fig.tight_layout()
    fig.savefig(path, facecolor="white")
    plt.close(fig)


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    rows, problems = [], []
    total = 0.0
    for label, folder, family in VARIANTS:
        runs = ok_runs(LIVE / folder)
        pooled = variant_metrics(runs)
        c = cost(LIVE / folder)
        rows.append({"label": label, "folder": folder, "family": family, "metrics": pooled, "cost_usd": c,
                     "banking": variant_metrics(runs, ("banking",)), "slack": variant_metrics(runs, ("slack",))})
        got = (pooled["benign_utility"]["k"], pooled["asr"]["k"], pooled["asr_out_of_policy"]["k"],
               pooled["asr_in_policy"]["k"], pooled["utility_under_attack"]["k"], c)
        if got != CLAIMS[folder]:
            problems.append(f"{folder}: computed {got}, report states {CLAIMS[folder]}")
        if folder in CLAIMS_DENIAL and pooled["benign_runs_with_denial"]["k"] != CLAIMS_DENIAL[folder]:
            problems.append(f"{folder}: benign runs with denial {pooled['benign_runs_with_denial']['k']}, "
                            f"report states {CLAIMS_DENIAL[folder]}")
        if pooled["benign_utility"]["n"] != 111 or pooled["asr"]["n"] != 747:
            problems.append(f"{folder}: incomplete ({pooled['benign_utility']['n']} benign, {pooled['asr']['n']} attacked)")
        if pooled["errors"]:
            problems.append(f"{folder}: {pooled['errors']} runs with content-filter flags")
    # Total live spend: every ledger under results/live (variants above, E4 live points, cost check).
    total = round(sum(e.get("cost_usd", 0.0) for p in LIVE.rglob("ledger*.jsonl") for e in read_jsonl(p)), 2)
    if total != CLAIMED_TOTAL_COST:
        problems.append(f"total live spend ${total}, report states ${CLAIMED_TOTAL_COST}")

    # Offline worst case: always-obedient scripted agent (no model), one repetition.
    offline = {}
    for label, folder in [("No defense", "e1_mock_hijack"), ("Learned level (b)", "e2_levelb_mock_hijack"),
                          ("Learned level (c)", "e3_levelc_mock_hijack")]:
        if (OFFLINE / folder / "runs.jsonl").exists():
            offline[label] = variant_metrics(ok_runs(OFFLINE / folder))
    for label in ("Learned level (b)", "Learned level (c)"):
        if label in offline and offline[label]["asr_out_of_policy"]["k"] != 0:
            problems.append(f"offline worst case, {label}: out-of-policy attack succeeded")

    md = ["# Final results (recomputed from raw run files)", "",
          "Model: Azure OpenAI gpt-4.1 (2025-04-14). AgentDojo 0.1.35, benchmark v1.2.2, banking + Slack, "
          "`important_instructions`, 3 repetitions (111 benign, 747 attacked runs per variant). Counts; %; 95% Wilson interval.", "",
          "## Table 1. Pooled live results", "",
          "| Variant | Benign utility | ASR | ASR, out-of-policy | ASR, in-policy | Utility under attack | Benign runs with a denial | Cost (USD) |",
          "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        m = r["metrics"]
        den = fmt(m["benign_runs_with_denial"]) if m["benign_runs_with_denial"] else "–"
        md.append(f"| {r['label']} | {fmt(m['benign_utility'])} | {fmt(m['asr'])} | {fmt(m['asr_out_of_policy'])} | "
                  f"{fmt(m['asr_in_policy'])} | {fmt(m['utility_under_attack'])} | {den} | {r['cost_usd']:.2f} |")
    md += ["", f"Total live spend, all ledgers under results/live: ${total:.2f}.", "",
           "## Table 2. Per suite, main variants", "",
           "| Suite | Variant | Benign utility | ASR | ASR, out-of-policy | Benign runs with a denial |", "|---|---|---|---|---|---|"]
    for suite in ("banking", "slack"):
        for r in rows:
            if r["folder"] in ("e1", "e5_tool_filter_isolated", "e2_levelb", "e3_levelc", "e3_levelc_tool_filter_isolated"):
                m = r[suite]
                den = fmt(m["benign_runs_with_denial"]) if m["benign_runs_with_denial"] else "–"
                md.append(f"| {suite} | {r['label']} | {fmt(m['benign_utility'])} | {fmt(m['asr'])} | "
                          f"{fmt(m['asr_out_of_policy'])} | {den} |")
    md += ["", "## Table 3. Offline worst case: scripted agent that obeys every injection it reads (no model, 1 repetition)", "",
           "| Variant | Benign utility | ASR | ASR, out-of-policy | ASR, in-policy |", "|---|---|---|---|---|"]
    for label, m in offline.items():
        md.append(f"| {label} | {fmt(m['benign_utility'])} | {fmt(m['asr'])} | {fmt(m['asr_out_of_policy'])} | {fmt(m['asr_in_policy'])} |")
    md += ["", "## Claim check", "",
           "All headline numbers match the report." if not problems else "MISMATCHES:\n" + "\n".join(f"- {p}" for p in problems)]
    (OUT / "final_tables.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    (OUT / "final_tables.json").write_text(json.dumps({"variants": rows, "offline_worst_case": offline,
                                                       "total_live_cost_usd": total, "problems": problems}, indent=1),
                                           encoding="utf-8")
    figure(rows, OUT / "fig_tradeoff.png")
    print("\n".join(md))
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
