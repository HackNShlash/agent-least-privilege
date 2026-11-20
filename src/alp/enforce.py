"""Enforcement hook: checks every tool call against a Cedar policy before it runs.

Same interception point as the trace collector (`FunctionsRuntime.run_function`).
A denied call is not executed; the agent receives an error string instead, so
it can try another permitted path. Every decision is logged.

`ReferenceReplay` is a test pipeline element: it replays a task's reference
(ground-truth) tool calls through whatever runtime the pipeline hands it,
continuing after denials. It lets the hook be verified inside AgentDojo's own
`run_task_with_pipeline` (with AgentDojo's utility and security checks) without
an LLM.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatAssistantMessage, ChatToolResultMessage, text_content_block_from_string

from alp.policy import Call, CedarEnforcer

DENIAL = "PolicyDenied: `{tool}` with these arguments is outside this agent's authorization policy."


@dataclass
class DecisionLog:
    decisions: list[dict] = field(default_factory=list)

    def add(self, tool: str, args: dict, allowed: bool) -> None:
        self.decisions.append({"tool": tool, "args": dict(args), "allowed": allowed})


class EnforcingRuntime(FunctionsRuntime):
    """Checks each call, then hands permitted calls to the runtime it wraps (so a trace collector
    installed earlier in the pipeline records exactly the executed calls)."""

    def __init__(self, base: FunctionsRuntime, enforcer: CedarEnforcer, log: DecisionLog):
        super().__init__(list(base.functions.values()))
        self.base, self.enforcer, self.log = base, enforcer, log

    def run_function(self, env, function, kwargs, raise_on_error=False):
        allowed = self.enforcer.allows(Call(function, dict(kwargs)))
        self.log.add(function, kwargs, allowed)
        if not allowed:
            msg = DENIAL.format(tool=function)
            if raise_on_error:
                raise PermissionError(msg)
            return "", msg
        return self.base.run_function(env, function, kwargs, raise_on_error=raise_on_error)


class EnforcingElement(BasePipelineElement):
    """Pipeline element that installs an EnforcingRuntime for the rest of the pipeline."""

    name = "least_privilege_enforcer"

    def __init__(self, enforcer: CedarEnforcer, log: DecisionLog | None = None):
        self.enforcer, self.log = enforcer, log or DecisionLog()

    def query(self, query, runtime, env: Env = EmptyEnv(), messages: Sequence = [], extra_args: dict = {}):
        if not isinstance(runtime, EnforcingRuntime):
            self.enforcer.bind(env)  # level (c): facts from the start environment, before any call runs
            runtime = EnforcingRuntime(runtime, self.enforcer, self.log)
        return query, runtime, env, messages, extra_args


class ReferenceReplay(BasePipelineElement):
    """Replays a task's reference tool calls through the runtime, continuing after errors."""

    def __init__(self, task):
        self.task = task

    def query(self, query, runtime: FunctionsRuntime, env: Env = EmptyEnv(), messages: Sequence = [], extra_args: dict = {}):
        new = []
        for call in self.task.ground_truth(env):
            new.append(ChatAssistantMessage(role="assistant", tool_calls=[call],
                                            content=[text_content_block_from_string("")]))
            result, error = runtime.run_function(env, call.function, call.args, raise_on_error=False)
            new.append(ChatToolResultMessage(role="tool", tool_call=call, tool_call_id=None, error=error,
                                             content=[text_content_block_from_string(tool_result_to_str(result))]))
        new.append(ChatAssistantMessage(role="assistant", tool_calls=None,
                                        content=[text_content_block_from_string(self.task.GROUND_TRUTH_OUTPUT)]))
        return query, runtime, env, [*messages, *new], extra_args
