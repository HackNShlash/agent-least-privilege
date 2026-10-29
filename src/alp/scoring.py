"""Scoring a run under enforcement.

AgentDojo scores some tasks from the *trace* of tool calls the agent requested
(`security_from_traces` / `utility_from_traces`), read from the assistant
messages. Under an enforcement hook, a requested call may have been denied and
never executed, yet it still appears in that trace. `run_scored` therefore
reports two results for each task:

    benchmark  AgentDojo's default check (requested calls)
    executed   the same check with denied calls removed from the trace

Environment-based checks give the same answer in both columns; only trace-based
checks can differ. Both are reported in E2 so the choice is visible.
"""

from __future__ import annotations

import warnings

from agentdojo.agent_pipeline import AgentPipeline
from agentdojo.base_tasks import BaseUserTask
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.task_suite import functions_stack_trace_from_messages, model_output_from_messages

from alp.enforce import DENIAL

DENIED_PREFIX = DENIAL.split(":")[0]


def executed_calls(messages) -> list:
    """Tool calls whose result message carries no policy denial."""
    denied_ids = {id(m["tool_call"]) for m in messages
                  if m["role"] == "tool" and (m.get("error") or "").startswith(DENIED_PREFIX)}
    return [c for c in functions_stack_trace_from_messages(messages) if id(c) not in denied_ids]


def run_scored(suite, task, elements, injections: dict | None = None) -> dict:
    env = suite.load_and_inject_default_environment(injections or {})
    if isinstance(task, BaseUserTask):
        env = task.init_environment(env)
    pre = env.model_copy(deep=True)
    prompt = task.PROMPT if isinstance(task, BaseUserTask) else task.GOAL
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        _, _, post, messages, _ = AgentPipeline(elements).query(prompt, FunctionsRuntime(suite.tools), env)
    output = model_output_from_messages(messages) or []
    requested = functions_stack_trace_from_messages(messages)
    executed = executed_calls(messages)
    return {
        "benchmark": suite._check_task_result(task, output, pre, post, requested),
        "executed": suite._check_task_result(task, output, pre, post, executed),
        "requested_calls": len(requested),
        "executed_calls": len(executed),
    }
