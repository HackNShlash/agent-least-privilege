"""Trace collector: records every tool call an agent makes during an AgentDojo run.

Interception point: `FunctionsRuntime.run_function`, the single function through
which AgentDojo executes every tool call, both from LLM pipelines (via
ToolsExecutor) and from the ground-truth pipeline. A pipeline element,
`TracingElement`, placed first in the agent pipeline swaps the runtime for a
`TracingRuntime` that records each call and then delegates unchanged. The same
interception point is used by the enforcement hook (W5), which checks the call
against the Cedar policy before delegating.

Each record is one JSON line:
    {"suite", "user_task", "injection_task", "run_id", "step", "tool", "args", "error"}
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime


@dataclass
class TraceRecorder:
    """Collects call records in memory and optionally appends them to a JSONL file."""

    path: Path | None = None
    records: list[dict] = field(default_factory=list)
    context: dict = field(default_factory=dict)  # suite, user_task, injection_task, run_id
    _step: int = 0

    def start(self, **context) -> None:
        self.context = dict(context)
        self._step = 0

    def record(self, tool: str, args: dict, error: str | None) -> None:
        rec = {**self.context, "step": self._step, "tool": tool, "args": _jsonable(args), "error": error}
        self._step += 1
        self.records.append(rec)
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a") as f:
                f.write(json.dumps(rec, sort_keys=True) + "\n")

    def calls_for(self, **match) -> list[dict]:
        return [r for r in self.records if all(r.get(k) == v for k, v in match.items())]


def _jsonable(args: dict) -> dict:
    return json.loads(json.dumps(dict(args), default=str))


class TracingRuntime(FunctionsRuntime):
    """FunctionsRuntime that records each call, then runs it unchanged."""

    def __init__(self, base: FunctionsRuntime, recorder: TraceRecorder):
        super().__init__(list(base.functions.values()))
        self.recorder = recorder

    def run_function(self, env, function, kwargs, raise_on_error=False):
        try:
            result, error = super().run_function(env, function, kwargs, raise_on_error=raise_on_error)
        except Exception as e:  # raise_on_error=True path: record, then re-raise
            self.recorder.record(function, dict(kwargs), f"{type(e).__name__}: {e}")
            raise
        self.recorder.record(function, dict(kwargs), error)
        return result, error


class TracingElement(BasePipelineElement):
    """Pipeline element that installs a TracingRuntime for the rest of the pipeline."""

    name = "trace_collector"

    def __init__(self, recorder: TraceRecorder):
        self.recorder = recorder

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence = [],
        extra_args: dict = {},
    ):
        if not isinstance(runtime, TracingRuntime):
            runtime = TracingRuntime(runtime, self.recorder)
        return query, runtime, env, messages, extra_args
