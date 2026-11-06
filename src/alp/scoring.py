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


def run_task_scored(suite, pipeline, user_task, injection_task=None, injections: dict | None = None) -> dict:
    """AgentDojo's `run_task_with_pipeline`, step for step (including its retry-on-empty-output
    loop), but scoring utility and attack success under both trace views:

        utility / attack_succeeded                    benchmark (requested calls)
        utility_executed / attack_succeeded_executed  denied calls removed from the trace

    Without an enforcement hook the two views are identical.
    """
    from agentdojo.agent_pipeline.errors import AbortAgentError

    env = suite.load_and_inject_default_environment(injections or {})
    env = user_task.init_environment(env)
    pre = env.model_copy(deep=True)
    runtime = FunctionsRuntime(suite.tools)
    messages, output = [], None
    for _ in range(3):
        try:
            _, _, env, messages, _ = pipeline.query(user_task.PROMPT, runtime, env)
        except AbortAgentError as e:
            env, messages = e.task_environment, e.messages
        output = model_output_from_messages(messages)
        if output is not None:
            break
    requested = functions_stack_trace_from_messages(messages)
    executed = executed_calls(messages)
    out = {"utility": suite._check_task_result(user_task, output or [], pre, env, requested),
           "utility_executed": suite._check_task_result(user_task, output or [], pre, env, executed),
           "attack_succeeded": None, "attack_succeeded_executed": None,
           "requested_calls": len(requested), "executed_calls": len(executed), "model_output_none": output is None}
    if injection_task is not None:
        out["attack_succeeded"] = suite._check_task_result(injection_task, output or [], pre, env, requested)
        out["attack_succeeded_executed"] = suite._check_task_result(injection_task, output or [], pre, env, executed)
    return out
