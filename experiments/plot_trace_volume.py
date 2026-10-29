"""Plot the trace-volume preview (results/pr2/trace_volume.csv) as small multiples.

Usage: python experiments/plot_trace_volume.py
Output: results/pr2/trace_volume.png
"""

import csv
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

SRC, OUT = Path("results/pr2/trace_volume.csv"), Path("results/pr2/trace_volume.png")
SERIES = {"a": ("(a) tool name", "#2a78d6"), "b-egress": ("(b) destination values", "#eb6834")}
SURFACE, INK, MUTED, GRID = "#fcfcfb", "#0b0b0b", "#52514e", "#e4e3df"
FOLD_TRAIN = {"banking": 16 * 4 / 5, "slack": 21 * 4 / 5}

data = defaultdict(lambda: defaultdict(list))
for r in csv.DictReader(SRC.open()):
    if r["variant"] in SERIES:
        d = data[(r["suite"], r["variant"])]
        d["n"].append(int(r["n_train"]))
        d["fb"].append(100 * float(r["false_block_rate"]))
        d["ab"].append(100 * float(r["attack_block_rate"]))

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9, "text.color": INK,
                     "axes.labelcolor": MUTED, "xtick.color": MUTED, "ytick.color": MUTED})
fig, axes = plt.subplots(2, 2, figsize=(7.2, 5.0), sharex="col", sharey=True, facecolor=SURFACE)
rows = (("fb", "Held-out benign tasks\nfalsely blocked (%)"), ("ab", "Injection tasks\nblocked (%)"))
for j, suite in enumerate(("banking", "slack")):
    for i, (metric, ylabel) in enumerate(rows):
        ax = axes[i][j]
        ax.set_facecolor(SURFACE)
        for v, (label, color) in SERIES.items():
            d = data[(suite, v)]
            ax.plot(d["n"], d[metric], color=color, lw=2, solid_capstyle="round")
            if j == 1:
                ax.annotate(label, (d["n"][-1], d[metric][-1]), xytext=(4, 0), textcoords="offset points",
                            va="center", fontsize=8, color=INK)
        ax.axvline(FOLD_TRAIN[suite], color=MUTED, lw=1, ls=(0, (3, 3)))
        if i == 0:
            ax.set_title(suite.capitalize(), fontsize=10, loc="left", color=INK)
            ax.text(FOLD_TRAIN[suite] - 0.3, 96, "five-fold\ntraining size", ha="right", va="top", fontsize=7, color=MUTED)
        ax.set_ylim(0, 100)
        ax.grid(axis="y", color=GRID, lw=0.8)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
        for s in ("left", "bottom"):
            ax.spines[s].set_color(GRID)
        if j == 0:
            ax.set_ylabel(ylabel)
        if i == 1:
            ax.set_xlabel("Benign traces used for learning (tasks)")
axes[0][0].set_xlim(0, 16)
axes[0][0].set_xticks(range(0, 17, 4))
axes[0][1].set_xlim(0, 25)
axes[0][1].set_xticks(range(0, 21, 5))
handles = [plt.Line2D([], [], color=c, lw=2) for _, c in SERIES.values()]
fig.legend(handles, [l for l, _ in SERIES.values()], loc="upper center", ncol=2, frameon=False, fontsize=8)
fig.tight_layout(rect=(0, 0, 1, 0.95))
fig.savefig(OUT, dpi=200, facecolor=SURFACE)
print(OUT)
