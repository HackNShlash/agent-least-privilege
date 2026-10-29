"""Validate Cedar enforcement of argument-level (level b) policies.

For banking and Slack, under both destination schemes (pilot name list and the
per-tool "egress" specification), policies at levels (a) and (b) are learned
(i) from all benign tasks and (ii) from each of the five training splits. Each
policy is emitted as Cedar, validated against the generated Cedar schema, and
every tool call of every benign and injection task is evaluated through the
cedar-python bindings. The Cedar decision must equal the set-based decision for
every call.

Outputs: results/policies/*.cedar, *.cedarschema, results/policies/cedar_check.json
Usage:   python experiments/validate_cedar.py
"""

import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agentdojo.task_suite.load_suites import get_suites

from alp.policy import (Call, CedarEnforcer, call_key, cedar_policies, cedar_schema, declared_destinations, learn,
                        validate_against_schema)

BENCHMARK, SUITES, N_FOLDS, SEED = "v1.2.2", ("banking", "slack"), 5, 0
OUT = Path("results/policies")


def load(suite):
    env = suite.load_and_inject_default_environment({})
    gt = lambda t: [Call.from_function_call(c) for c in t.ground_truth(env.model_copy(deep=True))]
    return {k: gt(t) for k, t in suite.user_tasks.items()}, {k: gt(t) for k, t in suite.injection_tasks.items()}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    report = {"benchmark": BENCHMARK, "checks": []}
    all_ok = True
    for name in SUITES:
        suite = get_suites(BENCHMARK)[name]
        benign, attacks = load(suite)
        ids = list(benign)
        random.Random(SEED).shuffle(ids)
        folds = [ids[k::N_FOLDS] for k in range(N_FOLDS)]
        every_call = [c for calls in list(benign.values()) + list(attacks.values()) for c in calls]
        for scheme in ("pilot", "egress"):
            schema = cedar_schema(name, suite.tools, scheme)
            declared = declared_destinations(name, suite.tools, scheme)
            (OUT / f"{name}_{scheme}.cedarschema").write_text(schema + "\n")
            for level in ("a", "b"):
                splits = {"all": ids} | {f"fold{k}_train": [t for t in ids if t not in f] for k, f in enumerate(folds)}
                for split, train in splits.items():
                    policy = learn(name, (benign[t] for t in train), level, scheme)
                    text = cedar_policies(policy, level, declared)
                    if split == "all":
                        (OUT / f"{name}_level{level}_{scheme}.cedar").write_text(text + "\n")
                    valid, errors = validate_against_schema(schema, text)
                    enf = CedarEnforcer(name, text, scheme)
                    disagreements = sum(
                        enf.allows(c) != (call_key(name, c, level, scheme) in policy) for c in every_call
                    )
                    ok = valid and disagreements == 0
                    all_ok &= ok
                    report["checks"].append({
                        "suite": name, "scheme": scheme, "level": level, "split": split,
                        "permits": len(policy), "calls_checked": len(every_call),
                        "disagreements": disagreements, "schema_valid": valid, "schema_errors": errors[:3],
                    })
    report["all_checks_pass"] = all_ok
    report["n_checks"] = len(report["checks"])
    report["calls_evaluated"] = sum(c["calls_checked"] for c in report["checks"])
    (OUT / "cedar_check.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"{report['n_checks']} policy sets, {report['calls_evaluated']} Cedar decisions, all pass: {all_ok}")
    for c in report["checks"]:
        if c["split"] == "all":
            print(c["suite"], c["scheme"], c["level"], "permits", c["permits"], "disagree", c["disagreements"], "valid", c["schema_valid"], c["schema_errors"])


if __name__ == "__main__":
    main()
