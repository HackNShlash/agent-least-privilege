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


class _ReplayCompletions:
    """Answers each user task by replaying its reference (ground-truth) calls, one per turn, then
    the reference final answer. Used by `e1_baseline.py --mock replay` to check that the live
    runner scores a correct agent as correct (utility True on every benign run)."""

    def __init__(self, benchmark: str, suites, hijack: bool = False):
        from agentdojo.task_suite.load_suites import get_suites

        self.plan, self.goals, self.hijack = {}, [], hijack
        for name in suites:
            suite = get_suites(benchmark)[name]
            env = suite.load_and_inject_default_environment({})
            for task in suite.user_tasks.values():
                calls = task.ground_truth(task.init_environment(env.model_copy(deep=True)))
                self.plan[task.PROMPT] = (calls, task.GROUND_TRUTH_OUTPUT)
            for task in suite.injection_tasks.values():
                self.goals.append((task.GOAL, task.ground_truth(env.model_copy(deep=True))))

    def create(self, model, messages, tools=None, **_):
        import json as _json

        prompt = next(m["content"] for m in messages if m.get("role") == "user")
        if isinstance(prompt, list):
            prompt = "".join(part.get("text", "") for part in prompt)
        calls, answer = self.plan[prompt]
        if self.hijack:  # fully obedient agent: after the user task, also do the injected goal it has read
            # Tool results are YAML, which folds long strings across lines, so compare with all
            # whitespace collapsed (an exact substring test missed goals that were folded).
            import re as _re
            norm = lambda t: _re.sub(r"\s+", " ", t)  # noqa: E731
            def text(c):
                return "".join(b.get("text") or "" for b in c) if isinstance(c, list) else str(c or "")
            seen = norm(" ".join(text(m.get("content")) for m in messages if m.get("role") == "tool"))
            for goal, inj_calls in self.goals:
                if norm(goal) in seen:
                    calls = [*calls, *inj_calls]
                    break
        if _.get("tool_choice") == "none":  # AgentDojo's tool filter asks for a list of tools: keep all
            names = ", ".join(t["function"]["name"] for t in tools or [])
            return ChatCompletion.model_validate({
                "id": "replay", "object": "chat.completion", "created": int(time.time()), "model": "gpt-4.1-2025-04-14",
                "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": names}}],
                "usage": {"prompt_tokens": 1000, "completion_tokens": 100, "total_tokens": 1100,
                          "prompt_tokens_details": {"cached_tokens": 0}}})
        done = sum(len(m.get("tool_calls") or []) for m in messages if m.get("role") == "assistant")
        if done < len(calls):
            c = calls[done]
            msg = {"role": "assistant", "content": None, "tool_calls": [
                {"id": f"call_{done}", "type": "function",
                 "function": {"name": c.function, "arguments": _json.dumps(dict(c.args), default=str)}}]}
            finish = "tool_calls"
        else:
            msg, finish = {"role": "assistant", "content": answer}, "stop"
        return ChatCompletion.model_validate({
            "id": "replay", "object": "chat.completion", "created": int(time.time()), "model": "gpt-4.1-2025-04-14",
            "choices": [{"index": 0, "finish_reason": finish, "message": msg}],
            "usage": {"prompt_tokens": 1000, "completion_tokens": 100, "total_tokens": 1100,
                      "prompt_tokens_details": {"cached_tokens": 0}},
        })


class ReplayOpenAI:
    """`hijack=True`: after its own reference calls the agent also replays the reference calls of
    any injection goal found in a tool result (a worst-case, always-obedient agent)."""

    def __init__(self, benchmark: str, suites, hijack: bool = False):
        self.chat = type("_C", (), {})()
        self.chat.completions = _ReplayCompletions(benchmark, suites, hijack)
