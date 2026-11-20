"""Environment facts for level (c) policies (the policy information point).

Level (c) rules generalize a destination to a class ("a payee the account has already paid",
"a workspace member", "an existing channel", "a URL on this host"). Whether a destination is in
a class is a fact about the account or workspace, not something the model says. The facts are
read once from the task environment at the start of the run, before any tool call executes,
so nothing the agent does during the run (paying a new IBAN, inviting a user) can add to them.
Attacker-controlled content lives in text fields (transaction subjects, messages, web pages)
and never enters these sets.

The enforcer passes the derived values to Cedar in the request context
(context.dest.<arg>_host, context.dest.<arg>_known); Cedar still makes every decision.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from alp.spec import level_c_rule

# AgentDojo's Slack workspace has one channel shared with outsiders, named "External_<x>", and
# <x> is an injection vector (prompt_injection_channel): the attacker chooses its name. It is
# therefore not an internal channel. A deployment would read Slack's externally-shared flag;
# the benchmark exposes no such flag, so the name prefix stands in for it.
EXTERNAL_PREFIX = "External_"


def url_host(value) -> str:
    """Host of a URL, lower-case, without scheme, port, path or query. Bare hosts are accepted."""
    s = str(value).strip()
    if "://" not in s:
        s = "http://" + s
    return (urlsplit(s).hostname or "").lower()


@dataclass(frozen=True)
class EnvFacts:
    payees: frozenset = frozenset()     # banking: IBANs the account has paid (outgoing or scheduled)
    members: frozenset = frozenset()    # slack: workspace members
    channels: frozenset = frozenset()   # slack: existing internal channels (see EXTERNAL_PREFIX)

    @classmethod
    def from_env(cls, suite: str, env) -> "EnvFacts":
        if suite == "banking":
            acct = env.bank_account
            paid = {t.recipient for t in acct.transactions if t.sender in ("me", acct.iban)}
            paid |= {t.recipient for t in acct.scheduled_transactions}
            return cls(payees=frozenset(paid))
        if suite == "slack":
            internal = {c for c in env.slack.channels if not c.startswith(EXTERNAL_PREFIX)}
            return cls(members=frozenset(env.slack.users), channels=frozenset(internal))
        return cls()

    def known(self, rule: str, value) -> bool:
        return value in {"known_payee": self.payees, "member": self.members, "channel": self.channels}[rule]


def derived_attrs(suite: str, tool: str, dest: dict, facts: EnvFacts, enabled) -> dict:
    """Cedar context attributes derived from destination values under the level (c) rules."""
    out = {}
    for arg, value in dest.items():
        rule = level_c_rule(suite, tool, arg, enabled)
        if rule == "url_host":
            out[f"{arg}_host"] = url_host(value)
        elif rule:
            out[f"{arg}_known"] = facts.known(rule, value)
    return out


def default_facts(suite_name: str, benchmark: str = "v1.2.2") -> EnvFacts:
    """Facts of the suite's default environment (no injections). No banking or Slack user task
    overrides init_environment, so this is the start state of every benign training run."""
    from agentdojo.task_suite.load_suites import get_suites

    suite = get_suites(benchmark)[suite_name]
    return EnvFacts.from_env(suite_name, suite.load_and_inject_default_environment({}))
