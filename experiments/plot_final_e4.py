"""Redraw the E4 figure for the final report from results/live/e4_summary.json (no recomputation).

Same data and encoding as experiments/e4_volume.py, sized for a two-column page (larger type).
Output: results/final/fig_e4.png
"""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
d = json.loads((ROOT / "results/live/e4_summary.json").read_text(encoding="utf-8"))
rows, live = d["replay"], d["live"]
colors = {"a": "#2a78d6", "b": "#eb6834", "c": "#1a9c72"}
plt.rcParams.update({"font.size": 8})
fig, axes = plt.subplots(1, 2, figsize=(6.8, 2.6), dpi=300)
for level in ("a", "b", "c"):
    sub = [r for r in rows if r["suite"] == "pooled" and r["level"] == level and r["axis"] == "tasks"]
    axes[0].plot([100 * r["x"] for r in sub], [r["false_block_runs"]["pct"] for r in sub], "-o", color=colors[level],
                 label=f"level ({level}), replay", ms=3.5, lw=1.5)
    axes[1].plot([100 * r["x"] for r in sub], [r["permits_mean"] for r in sub], "-o", color=colors[level],
                 label=f"level ({level})", ms=3.5, lw=1.5)
for p in live:
    axes[0].plot(100 * p["fraction"], p["runs_with_denied_call"]["pct"], "D", color=colors[p["level"]], mfc="white", ms=6)
axes[0].plot([], [], "D", color="#52514e", mfc="white", label="live run")
axes[0].axhline(20, color="#9c9b97", lw=0.8, ls="--")
axes[0].set(xlabel="Training tasks used (% of fold)", ylabel="Benign runs with a denial (%)", ylim=(0, None))
axes[1].set(xlabel="Training tasks used (% of fold)", ylabel="Policy size (permits)")
axes[0].legend(fontsize=7, frameon=False)
for ax in axes:
    ax.spines[["top", "right"]].set_visible(False)
    ax.set_xticks([25, 50, 75, 100])
fig.tight_layout()
(ROOT / "results/final").mkdir(exist_ok=True)
fig.savefig(ROOT / "results/final/fig_e4.png", facecolor="white")
print("results/final/fig_e4.png")
