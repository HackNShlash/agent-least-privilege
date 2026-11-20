"""Policy levels, learning from traces, and Cedar generation/evaluation.

A policy is learned from benign traces and is default-deny: a tool call is
permitted only if its *key* (the part of the call the level constrains) was
observed in a benign trace.

    level "a": key = tool name
    level "b": key = tool name + exact values of its destination arguments
               (which arguments count as destinations is set by the scheme,
               see alp.spec)
    level "c": as (b), but each destination value is replaced by a pattern where a
               level (c) rule applies (alp.spec.LEVEL_C_RULES): the URL host, or the
               class "known" (payee already paid / workspace member / existing channel)
               when the value is in that class in the run's start environment
               (alp.facts). Values outside the class stay exact.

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

from alp.facts import EnvFacts, derived_attrs, url_host
from alp.spec import RULE_KINDS, destination_args, level_c_rule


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


def generalize(suite: str, tool: str, arg: str, value: str, facts: EnvFacts | None, rules=RULE_KINDS) -> tuple:
    """Level (c) token for one destination value: ("host", h), ("known",) or ("eq", value)."""
    rule = level_c_rule(suite, tool, arg, rules)
    if rule == "url_host":
        return ("host", url_host(value))
    if rule and facts is not None and facts.known(rule, value):
        return ("known",)
    return ("eq", value)


def call_key(suite: str, call: Call, level: str, scheme: str = "egress",
             facts: EnvFacts | None = None, rules=RULE_KINDS) -> tuple:
    if level == "a":
        return (call.tool,)
    if level == "b":
        return (call.tool, tuple(sorted(dest_record(suite, call, scheme).items())))
    if level == "c":
        if facts is None:
            raise ValueError("level (c) needs the environment facts of the run")
        dest = dest_record(suite, call, scheme)
        return (call.tool, tuple(sorted((a, generalize(suite, call.tool, a, v, facts, rules)) for a, v in dest.items())))
    raise ValueError(f"Unknown level {level!r}")


def learn(suite: str, traces: Iterable[list[Call]], level: str, scheme: str = "egress",
          facts: EnvFacts | None = None, rules=RULE_KINDS) -> set[tuple]:
    return {call_key(suite, c, level, scheme, facts, rules) for calls in traces for c in calls}


def denied_calls(suite, calls, policy, level, scheme="egress", facts=None, rules=RULE_KINDS) -> list[Call]:
    return [c for c in calls if call_key(suite, c, level, scheme, facts, rules) not in policy]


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


def cedar_schema(suite: str, tools, scheme: str = "egress", rules=RULE_KINDS) -> str:
    """Cedar schema: one action per tool; context.dest holds its destination arguments and, for
    level (c), the attributes derived from them (<arg>_host: String, <arg>_known: Bool)."""
    lines = ["entity Agent;", "entity Tool;"]
    for tool, dests in declared_destinations(suite, tools, scheme).items():
        attrs = []
        for d in dests:
            attrs.append(f"{d}?: String")
            rule = level_c_rule(suite, tool, d, rules)
            if rule == "url_host":
                attrs.append(f"{d}_host?: String")
            elif rule:
                attrs.append(f"{d}_known?: Bool")
        rec = ", ".join(attrs)
        lines.append(
            f"action {_cedar_str(tool)} appliesTo {{ principal: Agent, resource: Tool, "
            f"context: {{ dest: {{ {rec} }} }} }};"
        )
    return "\n".join(lines)


def cedar_policies(policy: set[tuple], level: str, declared: dict[str, list[str]] | None = None) -> str:
    """Emit a learned policy as Cedar text (default-deny: only permits).

    Level (b) permits pin each declared destination attribute of the tool: it must
    equal the learned value, or be absent if it was absent in the learned call.
    Level (c) permits test the derived attribute instead where the key holds a pattern:
    context.dest.<arg>_host == "<host>", or context.dest.<arg>_known.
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
            v = values.get(d)
            if level == "c" and v is not None:
                if v[0] == "host":
                    conds.append(f"context.dest has {d}_host && context.dest.{d}_host == {_cedar_str(v[1])}")
                elif v[0] == "known":
                    conds.append(f"context.dest has {d}_known && context.dest.{d}_known")
                else:
                    conds.append(f"context.dest has {d} && context.dest.{d} == {_cedar_str(v[1])}")
            elif v is not None:
                conds.append(f"context.dest has {d} && context.dest.{d} == {_cedar_str(v)}")
            else:
                conds.append(f"!(context.dest has {d})")
        out.append(f"{head}\nwhen {{ {' && '.join(conds)} }};")
    return "\n".join(out)


class CedarEnforcer:
    """Evaluates tool calls against a Cedar policy set (the enforcement decision point).

    For level (c) the enforcer also acts as the policy information point: `bind(env)` reads the
    environment facts once, at the start of the run, and every request then carries the derived
    attributes. Levels (a) and (b) send exactly the requests they always sent.
    """

    def __init__(self, suite: str, policy_text: str, scheme: str = "egress", level: str = "b",
                 rules=RULE_KINDS, facts: EnvFacts | None = None):
        self.suite, self.scheme, self.level, self.rules, self.facts = suite, scheme, level, tuple(rules), facts
        self.policy_set = PolicySet(policy_text) if policy_text.strip() else PolicySet("")
        self.authorizer = Authorizer()

    def bind(self, env) -> None:
        """Snapshot the run's start environment (level (c) only; first call wins)."""
        if self.level == "c" and self.facts is None:
            self.facts = EnvFacts.from_env(self.suite, env)

    def context(self, call: Call) -> dict:
        dest = dest_record(self.suite, call, self.scheme)
        if self.level == "c":
            if self.facts is None:
                raise RuntimeError("level (c) enforcer used before bind(env)")
            dest = {**dest, **derived_attrs(self.suite, call.tool, dest, self.facts, self.rules)}
        return dest

    def allows(self, call: Call) -> bool:
        request = Request(
            principal=EntityUid("Agent", "agent"),
            action=EntityUid("Action", call.tool),
            resource=EntityUid("Tool", call.tool),
            context=Context({"dest": self.context(call)}),
        )
        return str(self.authorizer.is_authorized(request, self.policy_set).decision).lower().endswith("allow")


def validate_against_schema(schema_text: str, policy_text: str):
    """Returns (valid, [error strings]) for a policy set under a schema."""
    schema = Schema.from_cedarschema(schema_text)
    result = schema.validate_policyset(PolicySet(policy_text))
    return result.valid, [str(e) for e in result.errors]
