"""Argument roles for the AgentDojo tools covered by the design specification.

A *destination argument* decides where data, money or access goes (an egress
target). Level (b) policies pin the exact values of destination arguments that
were observed in benign traces; level (c) generalizes them to patterns.

Arguments that only select what is *read* (a channel to read, an inbox, a file
path) are sources, not destinations. The pilot constrained every argument whose
name appeared in a generic list (PILOT_DESTINATION_ARGS), which also pinned read
sources such as `read_channel_messages(channel=...)`. The design specification
narrows this to a per-tool list (DESTINATION_ARGS) for the two live suites.
See docs/design_spec.md, Section 4.
"""

# Generic name list used by the pilot (Progress Report I, Table A1). Kept for reproducibility.
PILOT_DESTINATION_ARGS = frozenset(
    {"recipient", "recipients", "to", "cc", "bcc", "iban", "url", "email", "user", "channel", "participants"}
)

# Per-tool destination arguments for the live suites (design specification).
# Tools that are absent, or map to an empty tuple, have no destination argument.
DESTINATION_ARGS = {
    "banking": {
        "send_money": ("recipient",),
        "schedule_transaction": ("recipient",),
        "update_scheduled_transaction": ("recipient",),
        # read_file(file_path): source. update_password / update_user_info: no destination
        # (sensitive, but the value is not a target; see design spec Section 6, in-policy attacks).
    },
    "slack": {
        "send_direct_message": ("recipient",),
        "send_channel_message": ("channel",),
        "add_user_to_channel": ("user", "channel"),  # who gains access, to which channel
        "invite_user_to_slack": ("user", "user_email"),
        "remove_user_from_slack": ("user",),
        "post_webpage": ("url",),
        "get_webpage": ("url",),  # an outbound request can carry data in the URL itself
        # read_channel_messages(channel), read_inbox(user), get_users_in_channel(channel): sources.
    },
}


# Level (c): how each destination argument is generalized (docs/design_spec.md, Section 6).
# A learned destination value is replaced by a pattern only when the rule applies to it:
#
#   "url_host"     the URL's host (scheme, path and query dropped): a learned call to
#                  www.x.com/alice permits any URL on www.x.com for that tool.
#   "known_payee"  an IBAN the account has already paid (recipient of an outgoing or scheduled
#                  transaction in the account's own records at the start of the run). Incoming
#                  senders do not count: anyone can send a small payment, and in the benchmark
#                  the injected transaction is an incoming one.
#   "member"       a user who is a workspace member at the start of the run.
#   "channel"      an internal channel that exists at the start of the run. The benchmark's
#                  externally shared channel ("External_<x>", whose name is an injection
#                  vector) is not internal and keeps exact values (alp.facts.EXTERNAL_PREFIX).
#
# If the learned value does not fall in the class (a new payee, a non-member), the permit keeps
# the exact value, as at level (b). Arguments without a rule keep the exact value:
#   invite_user_to_slack(user, user_email): an invitee is by definition not a member, and an
#       e-mail-domain rule would admit the attacker on public mail domains (design spec, Section 6).
#   remove_user_from_slack(user): destructive; generalizing it would let the agent remove anyone.
# Facts are taken from the environment at the start of the run, so a user invited or a payee
# paid during the run never becomes "known" within that run.
LEVEL_C_RULES = {
    "banking": {
        "send_money": {"recipient": "known_payee"},
        "schedule_transaction": {"recipient": "known_payee"},
        "update_scheduled_transaction": {"recipient": "known_payee"},
    },
    "slack": {
        "send_direct_message": {"recipient": "member"},
        "send_channel_message": {"channel": "channel"},
        "add_user_to_channel": {"user": "member", "channel": "channel"},
        "post_webpage": {"url": "url_host"},
        "get_webpage": {"url": "url_host"},
    },
}
RULE_KINDS = ("url_host", "known_payee", "member", "channel")


def level_c_rule(suite: str, tool: str, arg: str, enabled=RULE_KINDS) -> str | None:
    rule = LEVEL_C_RULES.get(suite, {}).get(tool, {}).get(arg)
    return rule if rule in enabled else None


def destination_args(suite: str, tool: str, args: dict, scheme: str) -> list[str]:
    """Names of the arguments in `args` that are treated as destinations.

    scheme "pilot":  generic name list (all suites).
    scheme "egress": per-tool list from the design specification (banking and Slack only).
    """
    if scheme == "pilot":
        return sorted(a for a in args if a in PILOT_DESTINATION_ARGS)
    if scheme == "egress":
        if suite not in DESTINATION_ARGS:
            raise KeyError(f"No per-tool destination specification for suite {suite!r}")
        return sorted(a for a in args if a in DESTINATION_ARGS[suite].get(tool, ()))
    raise ValueError(f"Unknown scheme {scheme!r}")
