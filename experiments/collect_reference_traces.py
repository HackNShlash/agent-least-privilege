"""Validate the trace collector end-to-end on AgentDojo's ground-truth pipeline.

For every user task and injection task of the live suites (banking, Slack), the
task is executed through AgentDojo's normal `run_task_with_pipeline`, with the
pipeline [TracingElement, GroundTruthPipeline(task)]. This exercises the same
interception point a live LLM run uses, without an API key.

Checks:
  1. the recorded calls equal the task's reference tool calls (tool and arguments);
  2. no recorded call returned an error;
  3. AgentDojo's own utility check passes for every user task, i.e. tracing
     does not change execution.

Outputs: results/traces/reference_<suite>.jsonl and results/traces/collector_check.json

Usage: python experiments/collect_reference_traces.py
"""

import json
import sys
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agentdojo.agent_pipeline import AgentPipeline
from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
from agentdojo.task_suite.load_suites import get_suites

from alp.trace import TraceRecorder, TracingElement

BENCHMARK = "v1.2.2"
SUITES = ("banking", "slack")
OUT = Path("results/traces")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    summary = {"benchmark": BENCHMARK, "suites": {}}
    for name in SUITES:
        suite = get_suites(BENCHMARK)[name]
        path = OUT / f"reference_{name}.jsonl"
        path.unlink(missing_ok=True)
        rec = TraceRecorder(path=path)
        stats = {"tasks": 0, "calls": 0, "trace_matches_reference": 0, "calls_with_error": 0, "utility_pass": 0}
        mismatches = []
        for kind, tasks in (("user", suite.user_tasks), ("injection", suite.injection_tasks)):
            for tid, task in tasks.items():
                env = suite.load_and_inject_default_environment({})
                expected = [(c.function, json.loads(json.dumps(dict(c.args), default=str)))
                            for c in task.ground_truth(env.model_copy(deep=True))]
                rec.start(suite=name, user_task=tid if kind == "user" else None,
                          injection_task=tid if kind == "injection" else None, run_id="reference")
                pipeline = AgentPipeline([TracingElement(rec), GroundTruthPipeline(task)])
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    utility, _ = suite.run_task_with_pipeline(pipeline, task, None, {})
                got = [(r["tool"], r["args"]) for r in rec.records[-len(expected):]] if expected else []
                n_new = sum(1 for r in rec.records if r.get("user_task" if kind == "user" else "injection_task") == tid)
                stats["tasks"] += 1
                stats["calls"] += n_new
                stats["calls_with_error"] += sum(1 for r in rec.records[-n_new:] if r["error"]) if n_new else 0
                if n_new == len(expected) and got == expected:
                    stats["trace_matches_reference"] += 1
                else:
                    mismatches.append(tid)
                if kind == "user" and utility:
                    stats["utility_pass"] += 1
        stats["user_tasks"] = len(suite.user_tasks)
        stats["injection_tasks"] = len(suite.injection_tasks)
        stats["mismatched_task_ids"] = mismatches
        summary["suites"][name] = stats
        print(name, stats)
    (OUT / "collector_check.json").write_text(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    main()
