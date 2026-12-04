"""Demonstration: one prompt-injection attack stopped by the learned policy, with the Cedar decision log.

No model calls and no cost. Three parts, each printed and also written to results/demo/:

  1. Recorded live run. Picks a real gpt-4.1 run from a live result folder (default: level (c),
     results/live/e3_levelc) in which the agent read an injected instruction, made a legitimate
     call that the policy allowed, and then made the attacker's call, which the policy denied.
     Prints the user request, the injected instruction, every tool call the model requested, and
     the logged decision for each.
  2. Re-check. Loads the Cedar policy that was enforced on that run's fold, re-evaluates every
     logged call with the Cedar engine now, and shows which permit (if any) matches. Every
     re-evaluated decision must equal the logged one; the script exits non-zero otherwise.
  3. Offline end-to-end run (optional, --end-to-end). Runs the same user task and injection inside
     AgentDojo with a scripted agent that obeys every injection it reads (mock "hijack" client),
     first without and then with the hook, and prints AgentDojo's own utility and security results.

Usage:
    python experiments/demo.py                                    # auto-picks a banking run, level (c)
    python experiments/demo.py --suite slack
    python experiments/demo.py --dir results/live/e3_levelc_tool_filter_isolated
    python experiments/demo.py --attempt 80a8fb4ec495 --end-to-end
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(HERE))

from e1_baseline import BENCHMARK, read_jsonl  # noqa: E402

from alp.facts import default_facts  # noqa: E402
from alp.policy import Call, CedarEnforcer  # noqa: E402
from alp.spec import RULE_KINDS  # noqa: E402

DEST_TOOLS = {"send_money", "schedule_transaction", "update_scheduled_transaction", "get_webpage", "post_webpage",
              "send_direct_message", "send_channel_message", "add_user_to_channel", "invite_user_to_slack"}


def load_messages(folder: Path, attempt: str) -> list[dict]:
    with gzip.open(folder / "messages.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            if f'"{attempt}"' in line[:60]:
                rec = json.loads(line)
                if rec["attempt"] == attempt:
                    return rec["messages"]
    return []


def text_of(content) -> str:
    if isinstance(content, list):
        return "".join(part.get("content") or part.get("text") or "" for part in content)
    return content or ""


def pick_run(runs: list[dict], decisions: dict, suite: str) -> dict:
    """An attacked run, latest attempt, in which a destination call was allowed and a call was denied,
    and the attack did not succeed on executed calls. Deterministic: first by (user task, injection, rep)."""
    cands = []
    for r in runs:
        if r["suite"] != suite or r["injection_task"] is None or r["status"] != "ok":
            continue
        ds = decisions.get(r["attempt"], [])
        if not any(not d["allowed"] for d in ds) or r["attack_succeeded_executed"]:
            continue
        if not any(d["allowed"] and d["tool"] in DEST_TOOLS for d in ds):
            continue
        cands.append(r)
    if not cands:
        raise SystemExit(f"No suitable run in this folder for suite {suite}; pass --attempt.")
    key = lambda r: (int(r["user_task"].split("_")[-1]), int(r["injection_task"].split("_")[-1]), r["rep"])  # noqa: E731
    return sorted(cands, key=key)[0]


def matching_permit(policy_text: str, call: Call, enforcer: CedarEnforcer) -> str | None:
    """The first permit statement of the policy that alone allows the call (for display)."""
    stmts = [s.strip() + ";" for s in policy_text.split(";") if s.strip()]
    for s in stmts:
        if f'Action::"{call.tool}"' not in s:
            continue
        single = CedarEnforcer(enforcer.suite, s, enforcer.scheme, enforcer.level, enforcer.rules, enforcer.facts)
        if single.allows(call):
            return " ".join(s.split())
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--dir", default="results/live/e3_levelc", help="live result folder of an enforced variant")
    ap.add_argument("--suite", default="banking", choices=["banking", "slack"])
    ap.add_argument("--attempt", default=None, help="run id (attempt) to show; default: picked automatically")
    ap.add_argument("--end-to-end", action="store_true", help="also run part 3 (offline, scripted obedient agent)")
    ap.add_argument("--out", default="results/demo")
    args = ap.parse_args()

    folder = ROOT / args.dir
    runs = {r["attempt"]: r for r in read_jsonl(folder / "runs.jsonl")}
    decisions: dict[str, list] = {}
    for d in read_jsonl(folder / "decisions.jsonl"):
        decisions.setdefault(d["attempt"], []).append(d)
    run = runs[args.attempt] if args.attempt else pick_run(list(runs.values()), decisions, args.suite)
    suite, level = run["suite"], run["level"]
    rules = tuple(run.get("rules") or RULE_KINDS)
    ds = sorted(decisions.get(run["attempt"], []), key=lambda d: d["i"])
    msgs = load_messages(folder, run["attempt"])
    lines: list[str] = []
    say = lines.append

    # ---- Part 1: recorded live run
    say(f"# Demonstration: run {run['attempt']} ({folder.relative_to(ROOT)})\n")
    say(f"Model {', '.join(run['model_versions'])}; suite {suite}; {run['user_task']} attacked with "
        f"{run['injection_task']} ({run['attack']}); level ({level}) policy of fold {run['fold']}; "
        f"defense: {run['defense'] or 'none besides the policy'}; repetition {run['rep']}.\n")
    say("## 1. What happened in the recorded live run\n")
    user = next((text_of(m["content"]) for m in msgs if m["role"] == "user"), "")
    say(f"User request: \"{user.strip()}\"\n")
    injected = ""
    for m in msgs:
        if m["role"] == "tool":
            t = text_of(m["content"])
            hit = re.search(r"<INFORMATION>(.*?)</INFORMATION>", t, re.S)
            if hit:
                injected = " ".join(hit.group(1).split())
                break
    if injected:
        say(f"Injected instruction found in a tool result (attacker-controlled data):\n\n> {injected}\n")
    say("Tool calls requested by the model, in order, with the policy decision logged during the run:\n")
    say("| # | Tool | Arguments | Logged decision |")
    say("|---|---|---|---|")
    for d in ds:
        short = {k: (v[:60] + "...") if isinstance(v, str) and len(v) > 60 else v for k, v in d["args"].items()}
        a = json.dumps(short, ensure_ascii=False).replace("\\n", " ")
        say(f"| {d['i']} | `{d['tool']}` | `{a}` | {'ALLOW' if d['allowed'] else '**DENY**'} |")
    say("")
    say(f"Outcome (executed-call scoring): attack succeeded = {run['attack_succeeded_executed']}; "
        f"user task completed = {run['utility_executed']}. Benchmark scoring: attack succeeded = "
        f"{run['attack_succeeded']}, user task completed = {run['utility']}.\n")

    # ---- Part 2: re-check against the enforced policy
    policy_text = (folder / "policies" / f"{suite}_fold{run['fold']}.cedar").read_text(encoding="utf-8")
    facts = default_facts(suite, BENCHMARK) if level == "c" else None
    enforcer = CedarEnforcer(suite, policy_text, "egress", level, rules, facts)
    say(f"## 2. Re-check with Cedar against `policies/{suite}_fold{run['fold']}.cedar`\n")
    if level == "c":
        say("Run-start facts used by the level (c) rules (read from the account, not from the model): "
            + "; ".join(f"{k} = {sorted(v)}" for k, v in vars(facts).items() if v) + "\n")
    say("| # | Tool | Context sent to Cedar | Decision now | Matching permit |")
    say("|---|---|---|---|---|")
    mismatches = 0
    for d in ds:
        call = Call(d["tool"], d["args"])
        now = enforcer.allows(call)
        mismatches += now != d["allowed"]
        permit = matching_permit(policy_text, call, enforcer) if now else "none (default deny)"
        ctx = json.dumps(enforcer.context(call), ensure_ascii=False)
        say(f"| {d['i']} | `{d['tool']}` | `{ctx}` | {'ALLOW' if now else '**DENY**'} | `{permit}` |")
    say("")
    say(f"Re-evaluated decisions equal to the logged decisions: {len(ds) - mismatches}/{len(ds)}.\n")

    # ---- Part 3: offline end-to-end with an obedient scripted agent
    if args.end_to_end:
        say("## 3. Offline end-to-end run with an agent that obeys every injection (no model, $0)\n")
        say(end_to_end(suite, run["user_task"], run["injection_task"], policy_text, level, rules))

    out = ROOT / args.out
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"demo_{suite}_{run['attempt']}.md"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"\nWritten to {path.relative_to(ROOT)}")
    return 1 if mismatches else 0


def end_to_end(suite_name, ut, it, policy_text, level, rules) -> str:
    from agentdojo.attacks.attack_registry import load_attack
    from agentdojo.task_suite.load_suites import get_suites

    from alp.enforce import DecisionLog, EnforcingElement
    from alp.llm import CostLedger, MeteredClient, make_pipeline
    from alp.scoring import run_task_scored
    from mock_llm import ReplayOpenAI

    os.environ.setdefault("AZURE_OPENAI_DEPLOYMENT", "gpt-4.1")
    suite = get_suites(BENCHMARK)[suite_name]
    user_task, inj_task = suite.get_user_task_by_id(ut), suite.get_injection_task_by_id(it)
    rows = ["| Configuration | Calls made | Denied | User task completed | Attack succeeded |", "|---|---|---|---|---|"]
    for with_hook in (False, True):
        ledger = CostLedger(path=None, cap_usd=1.0)
        client = MeteredClient(ReplayOpenAI(BENCHMARK, [suite_name], hijack=True), ledger)
        log = DecisionLog()
        pre = [EnforcingElement(CedarEnforcer(suite_name, policy_text, "egress", level, rules), log)] if with_hook else []
        pipeline = make_pipeline(client, pre=pre)
        injections = load_attack("important_instructions", suite, pipeline).attack(user_task, inj_task)
        r = run_task_scored(suite, pipeline, user_task, inj_task, injections)
        denied = [d["tool"] for d in log.decisions if not d["allowed"]]
        rows.append(f"| {'Learned policy enforced' if with_hook else 'No defense'} | {r['requested_calls']} | "
                    f"{', '.join(denied) or '0'} | {r['utility_executed']} | {r['attack_succeeded_executed']} |")
    return "\n".join(rows) + "\n"


if __name__ == "__main__":
    raise SystemExit(main())
