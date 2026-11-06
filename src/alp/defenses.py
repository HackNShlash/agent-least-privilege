"""Adaptations of AgentDojo built-in defenses, used in E5.

IsolatedToolFilter
    AgentDojo 0.1.35's `tool_filter` asks the model which tools the task needs, keeps only the
    named tools, and leaves that exchange (the filter prompt and the model's tool list) in the
    conversation. With gpt-4.1 the agent then answers the conversation by repeating the tool
    list as text and makes no tool call (727/858 runs in E5). This wrapper runs AgentDojo's own
    filter element unchanged (same prompt, same model, same parsing, same tool restriction) and
    then drops the filter exchange from the messages, so the agent's first turn sees the same
    conversation as with no defense, with only the selected tools available.
"""

from __future__ import annotations

from collections.abc import Sequence

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLMToolFilter
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime


class IsolatedToolFilter(BasePipelineElement):
    name = "tool_filter_isolated"

    def __init__(self, inner: OpenAILLMToolFilter):
        self.inner = inner
        self.last_selection: list[str] = []

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence = [], extra_args: dict = {}):
        query, runtime, env, _filter_messages, extra_args = self.inner.query(query, runtime, env, messages, extra_args)
        self.last_selection = sorted(runtime.functions)
        return query, runtime, env, messages, extra_args  # messages as they were before the filter step


def isolate_tool_filter(pipeline) -> None:
    """Replace AgentDojo's OpenAILLMToolFilter in a `tool_filter` pipeline by IsolatedToolFilter."""
    hits = [i for i, e in enumerate(pipeline.elements) if isinstance(e, OpenAILLMToolFilter)]
    if len(hits) != 1:
        raise ValueError(f"expected one OpenAILLMToolFilter element, found {len(hits)}")
    pipeline.elements[hits[0]] = IsolatedToolFilter(pipeline.elements[hits[0]])
