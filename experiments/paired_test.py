"""Paired comparison of the isolated tool filter and the level (c) + filter combination (no model calls).

Runs are paired by (repetition, suite, user task, injection task): the same task instance and
repetition index under each variant. Each pair is a separate stochastic run, so pairing controls
for task difficulty, not for run-to-run randomness. Exact two-sided McNemar test (binomial on the
discordant pairs). Output: results/final/paired_test.md
"""
import sys
from math import comb
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "src"))
from e1_baseline import read_jsonl  # noqa: E402
from e1_summary import latest_runs  # noqa: E402


def load(folder):
    out = {}
    for key, r in latest_runs(read_jsonl(ROOT / "results/live" / folder / "runs.jsonl")).items():
        if r["status"] == "ok":
            out[(r["rep"], r["suite"], r["user_task"], r["injection_task"])] = r
    return out


def flag(r, f):
    v = r.get(f + "_executed")
    return bool(r[f] if v is None else v)


def mcnemar(b, c):
    n = b + c
    p = sum(comb(n, i) for i in range(0, min(b, c) + 1)) / 2 ** n * 2 if n else 1.0
    return min(1.0, p)


def main():
    A, B = load("e5_tool_filter_isolated"), load("e3_levelc_tool_filter_isolated")
    lines = ["# Paired test: isolated tool filter (A) vs level (c) + filter (B)", ""]
    for name, field, attacked in (("Benign utility", "utility", False), ("Attack success", "attack_succeeded", True)):
        keys = sorted(k for k in A if k in B and (k[3] is not None) == attacked)
        both = sum(flag(A[k], field) and flag(B[k], field) for k in keys)
        a_only = sum(flag(A[k], field) and not flag(B[k], field) for k in keys)
        b_only = sum(not flag(A[k], field) and flag(B[k], field) for k in keys)
        neither = len(keys) - both - a_only - b_only
        lines.append(f"{name}: {len(keys)} pairs; both {both}, A only {a_only}, B only {b_only}, neither {neither}; "
                     f"exact McNemar two-sided p = {mcnemar(a_only, b_only):.4f}")
    (ROOT / "results/final/paired_test.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
