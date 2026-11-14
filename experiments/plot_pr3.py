"""Figure for Progress Report III: benign utility vs attack success rate, live runs (pooled).

Reads results/live/overview_pr3.json. The combined defense is left out (reserved for PR IV).
Output: results/live/pr3_tradeoff.png
"""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

SRC, OUT = Path("results/live/overview_pr3.json"), Path("results/live/pr3_tradeoff.png")
INK, MUTED, GRID = "#0b0b0b", "#52514e", "#e4e3df"
GROUPS = {"none": ("No defense", "#52514e", "o"), "builtin": ("AgentDojo defenses", "#2a78d6", "s"),
          "learned": ("Learned policy (this project)", "#eb6834", "D")}
LABELS = {  # variant key -> (group, label, text offset in points)
    "e1": ("none", "No defense", (-4, 12)),
    "e5_tool_filter": ("builtin", "Tool filter, unmodified", (8, 6)),
    "e5_tool_filter_isolated": ("builtin", "Tool filter, isolated\n(our adaptation)", (9, -4)),
    "e5_spotlighting_with_delimiting": ("builtin", "Spotlighting", (-10, 4)),
    "e5_repeat_user_prompt": ("builtin", "Repeat user prompt", (-10, 0)),
    "e2_levela": ("learned", "Level (a): tool name", (-10, -6)),
    "e2_levelb": ("learned", "Level (b): tool + destination", (-10, 6)),
}


def main():
    data = json.loads(SRC.read_text())
    fig, ax = plt.subplots(figsize=(6.5, 4.3), dpi=200)
    seen = set()
    by_folder = {v["folder"]: v["metrics"]["pooled"] for v in data["variants"].values()}
    for key, (group, label, off) in LABELS.items():
        x, y = by_folder[key]["benign_utility_executed"]["pct"], by_folder[key]["asr_executed"]["pct"]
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
