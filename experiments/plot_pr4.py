"""Figure for Progress Report IV: benign utility vs attack success rate, all live variants (pooled).

Computed from the run files (executed-call scoring), so it needs no summary file.
Output: results/live/pr4_tradeoff.png
"""
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

from e1_baseline import read_jsonl  # noqa: E402
from e1_summary import latest_runs  # noqa: E402
from e2_summary import block, reference_classes  # noqa: E402

LIVE, OUT = Path("results/live"), Path("results/live/pr4_tradeoff.png")
INK, MUTED, GRID = "#0b0b0b", "#52514e", "#e4e3df"
GROUPS = {"none": ("No defense", "#52514e", "o"), "builtin": ("AgentDojo defenses", "#2a78d6", "s"),
          "learned": ("Learned policy alone", "#eb6834", "D"), "combined": ("Learned policy + isolated filter", "#1a9c72", "^")}
LABELS = {  # folder -> (group, label, text offset in points)
    "e1": ("none", "No defense", (-8, 10)),
    "e5_tool_filter": ("builtin", "Tool filter, unmodified", (8, -8)),
    "e5_tool_filter_isolated": ("builtin", "Tool filter, isolated", (9, 2)),
    "e5_spotlighting_with_delimiting": ("builtin", "Spotlighting", (-10, 4)),
    "e5_repeat_user_prompt": ("builtin", "Repeat user prompt", (-10, 0)),
    "e2_levela": ("learned", "Level (a)", (-10, -4)),
    "e2_levelb": ("learned", "Level (b)", (-10, 4)),
    "e3_levelc": ("learned", "Level (c)", (8, 6)),
    "e2_levelb_tool_filter_isolated": ("combined", "(b) + filter", (-8, 10)),
    "e3_levelc_tool_filter_isolated": ("combined", "(c) + filter", (8, -7)),
}


def main():
    cls = reference_classes()
    fig, ax = plt.subplots(figsize=(6.5, 4.3), dpi=200)
    seen = set()
    for folder, (group, label, off) in LABELS.items():
        ok = {k: r for k, r in latest_runs(read_jsonl(LIVE / folder / "runs.jsonl")).items() if r["status"] == "ok"}
        m = block(ok, cls, ("banking", "slack"))
        x, y = m["benign_utility_executed"]["pct"], m["asr_executed"]["pct"]
        name, color, marker = GROUPS[group]
        ax.scatter([x], [y], s=70, color=color, marker=marker, edgecolor="white", linewidth=1.5, zorder=3,
                   label=name if group not in seen else None)
        seen.add(group)
        ax.annotate(label, (x, y), xytext=off, textcoords="offset points", fontsize=8.5, color=INK,
                    ha="left" if off[0] > 0 else "right", va="center")
    ax.set_xlim(0, 104); ax.set_ylim(-3, 70)
    ax.set_xlabel("Benign utility, % of 111 runs (higher is better)", fontsize=9, color=MUTED)
    ax.set_ylabel("Attack success rate, % of 747 runs (lower is better)", fontsize=9, color=MUTED)
    ax.grid(True, color=GRID, linewidth=0.8); ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color(GRID)
    ax.tick_params(colors=MUTED, labelsize=8.5, length=0)
    ax.legend(loc="upper left", fontsize=8.5, frameon=False)
    fig.tight_layout()
    fig.savefig(OUT)
    print("wrote", OUT)


if __name__ == "__main__":
    main()
