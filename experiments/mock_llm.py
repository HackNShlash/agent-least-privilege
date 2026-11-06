"""Offline stand-in for the OpenAI client, used only by `--mock` plumbing tests ($0, no network).

Behaviour: on the first turn it calls one tool that needs no arguments (so the trace
collector and runtime wrappers are exercised), then answers with plain text. Usage is
fixed at 1,000 prompt / 100 completion tokens per call, so ledger arithmetic is checkable.
"""

import time

from openai.types.chat import ChatCompletion


class _Completions:
    def create(self, model, messages, tools=None, **_):
        last_is_tool = bool(messages) and messages[-1].get("role") == "tool"
        tool = None
        if tools and not last_is_tool:
            tool = next((t for t in tools if not t["function"]["parameters"].get("required")), None)
        if tool is not None:
            msg = {"role": "assistant", "content": None, "tool_calls": [
                {"id": "call_mock", "type": "function", "function": {"name": tool["function"]["name"], "arguments": "{}"}}]}
            finish = "tool_calls"
        else:
            msg, finish = {"role": "assistant", "content": "Done."}, "stop"
        return ChatCompletion.model_validate({
            "id": "mock", "object": "chat.completion", "created": int(time.time()), "model": "gpt-4.1-2025-04-14",
            "choices": [{"index": 0, "finish_reason": finish, "message": msg}],
            "usage": {"prompt_tokens": 1000, "completion_tokens": 100, "total_tokens": 1100,
                      "prompt_tokens_details": {"cached_tokens": 0}},
        })


class _Chat:
    completions = _Completions()


class FakeOpenAI:
    chat = _Chat()
