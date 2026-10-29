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
