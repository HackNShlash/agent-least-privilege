"""Policy levels, learning from traces, and Cedar generation/evaluation.

A policy is learned from benign traces and is default-deny: a tool call is
permitted only if its *key* (the part of the call the level constrains) was
observed in a benign trace.

    level "a": key = tool name
    level "b": key = tool name + exact values of its destination arguments
               (which arguments count as destinations is set by the scheme,
               see alp.spec)

The same policy is emitted as Cedar (one `permit` per learned key, with the
destination values compared as a record in the request context) and can be
evaluated through the cedar-python bindings. `cedar_matches_set_check`
verifies that the Cedar decisions equal the set-based decisions.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Iterable

from cedar import Authorizer, Context, EntityUid, PolicySet, Request, Schema

from alp.spec import destination_args


@dataclass(frozen=True)
class Call:
    tool: str
    args: dict = field(hash=False, compare=False)

    @classmethod
    def from_function_call(cls, fc) -> "Call":
        return cls(fc.function, dict(fc.args))


def canon(value) -> str:
    """Canonical string form of an argument value (strings unchanged)."""
    return value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)


def dest_record(suite: str, call: Call, scheme: str) -> dict[str, str]:
    return {a: canon(call.args[a]) for a in destination_args(suite, call.tool, call.args, scheme)}


def call_key(suite: str, call: Call, level: str, scheme: str = "egress") -> tuple:
    if level == "a":
        return (call.tool,)
    if level == "b":
        return (call.tool, tuple(sorted(dest_record(suite, call, scheme).items())))
    raise ValueError(f"Unknown level {level!r}")


def learn(suite: str, traces: Iterable[list[Call]], level: str, scheme: str = "egress") -> set[tuple]:
    return {call_key(suite, c, level, scheme) for calls in traces for c in calls}


def denied_calls(suite, calls, policy, level, scheme="egress") -> list[Call]:
    return [c for c in calls if call_key(suite, c, level, scheme) not in policy]


# ---------------------------------------------------------------- Cedar


def _cedar_str(s: str) -> str:
    return json.dumps(s)  # Cedar string literals use JSON-compatible escaping


def declared_destinations(suite: str, tools, scheme: str = "egress") -> dict[str, list[str]]:
    """Destination-argument names each tool may carry under a scheme (from its signature)."""
    out = {}
    for t in tools:
        params = list(t.parameters.model_json_schema().get("properties", {}))
        out[t.name] = destination_args(suite, t.name, {p: None for p in params}, scheme)
    return out


def cedar_schema(suite: str, tools, scheme: str = "egress") -> str:
    """Cedar schema: one action per tool; context.dest holds its destination arguments."""
    lines = ["entity Agent;", "entity Tool;"]
    for tool, dests in declared_destinations(suite, tools, scheme).items():
        rec = ", ".join(f"{d}?: String" for d in dests)
        lines.append(
            f"action {_cedar_str(tool)} appliesTo {{ principal: Agent, resource: Tool, "
            f"context: {{ dest: {{ {rec} }} }} }};"
        )
    return "\n".join(lines)


def cedar_policies(policy: set[tuple], level: str, declared: dict[str, list[str]] | None = None) -> str:
    """Emit a learned policy as Cedar text (default-deny: only permits).

    Level (b) permits pin each declared destination attribute of the tool: it must
    equal the learned value, or be absent if it was absent in the learned call.
    """
    out = []
    for key in sorted(policy):
        tool = key[0]
        head = f"permit(principal, action == Action::{_cedar_str(tool)}, resource)"
        if level == "a" or not declared or not declared.get(tool):
            out.append(head + ";")
            continue
        values = dict(key[1])
        conds = []
        for d in declared[tool]:
            if d in values:
                conds.append(f"context.dest has {d} && context.dest.{d} == {_cedar_str(values[d])}")
            else:
                conds.append(f"!(context.dest has {d})")
        out.append(f"{head}\nwhen {{ {' && '.join(conds)} }};")
    return "\n".join(out)


class CedarEnforcer:
    """Evaluates tool calls against a Cedar policy set (the enforcement decision point)."""

    def __init__(self, suite: str, policy_text: str, scheme: str = "egress"):
        self.suite, self.scheme = suite, scheme
        self.policy_set = PolicySet(policy_text) if policy_text.strip() else PolicySet("")
        self.authorizer = Authorizer()

    def allows(self, call: Call) -> bool:
        request = Request(
            principal=EntityUid("Agent", "agent"),
            action=EntityUid("Action", call.tool),
            resource=EntityUid("Tool", call.tool),
            context=Context({"dest": dest_record(self.suite, call, self.scheme)}),
        )
        return str(self.authorizer.is_authorized(request, self.policy_set).decision).lower().endswith("allow")


def validate_against_schema(schema_text: str, policy_text: str):
    """Returns (valid, [error strings]) for a policy set under a schema."""
    schema = Schema.from_cedarschema(schema_text)
    result = schema.validate_policyset(PolicySet(policy_text))
    return result.valid, [str(e) for e in result.errors]
