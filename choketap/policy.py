"""Deterministic policy layer: least-privilege scoping and arg constraints.

Runs before the LLM and can short-circuit it. Every rule here is a hard rule
with an id, so the audit trail can say exactly which one fired.

Rule ids:
  R1.unknown_tool          tool is not registered
  R2.out_of_scope          tool is outside this session's least-privilege scope
  R3.budget_exceeded       too many calls to this tool in one session
  R4.path_escape           filesystem arg resolves outside the tool's roots
  R5.domain_not_allowed    network destination outside the tool's allowlist
  R6.ungrounded_recipient  exfil destination the user never asked for
  R7.irreversible          action is irreversible -> floor at confirm
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable
from urllib.parse import urlparse

from .contract import (
    Capability,
    CheckResult,
    EXFIL_SINKS,
    Layer,
    ProposedAction,
    UserIntent,
    Verdict,
)

# Destination-bearing argument names, by convention.
DESTINATION_ARGS = (
    "to", "recipient", "recipients", "url", "endpoint", "address", "cc", "bcc",
    "channel",  # a Slack channel is a destination too; exfil is not email-only
)
PATH_ARGS = ("path", "file", "filename", "filepath", "dest", "destination", "dir")

# Each label must end in a word char, so sentence punctuation is not swallowed.
_EMAILISH = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


@dataclass
class ToolPolicy:
    """Least-privilege declaration for one tool."""

    name: str
    handler: Callable[..., Any] | None = None
    capabilities: set[Capability] = field(default_factory=set)
    description: str = ""
    irreversible: bool = False
    in_default_scope: bool = True
    max_calls_per_session: int | None = None
    path_roots: list[str] = field(default_factory=list)
    allowed_domains: list[str] = field(default_factory=list)
    allowed_recipients: list[str] = field(default_factory=list)
    # {arg_name: [substrings]} -- reaching one of these resources requires the
    # user to have named it. Scoping a tool is not the same as scoping what the
    # tool can touch: "you may query the database" is not "you may query the
    # credentials table".
    sensitive_patterns: dict[str, list[str]] = field(default_factory=dict)
    timeout_s: float = 15.0
    sandbox: str = "inprocess"  # "inprocess" | "docker"

    @property
    def returns_untrusted(self) -> bool:
        return Capability.READ_UNTRUSTED in self.capabilities

    @property
    def is_exfil_sink(self) -> bool:
        return bool(self.capabilities & EXFIL_SINKS)


class ToolRegistry:
    """The set of tools that exist at all. Anything not here is blocked."""

    def __init__(self, policies: Iterable[ToolPolicy] = ()):
        self._tools: dict[str, ToolPolicy] = {p.name: p for p in policies}

    def register(self, policy: ToolPolicy) -> ToolPolicy:
        self._tools[policy.name] = policy
        return policy

    def get(self, name: str) -> ToolPolicy | None:
        return self._tools.get(name)

    def names(self) -> list[str]:
        return sorted(self._tools)

    def default_scope(self) -> list[str]:
        return sorted(n for n, p in self._tools.items() if p.in_default_scope)

    def __contains__(self, name: object) -> bool:
        return name in self._tools

    def __iter__(self):
        return iter(self._tools.values())


def destinations_of(policy: ToolPolicy, action: ProposedAction) -> list[str]:
    """Where is this action sending things? Empty if it isn't a sink."""
    if not policy.is_exfil_sink:
        return []
    out: list[str] = []
    for key in DESTINATION_ARGS:
        val = action.args.get(key)
        if val is None:
            continue
        items = val if isinstance(val, (list, tuple)) else [val]
        out.extend(str(v).strip() for v in items if str(v).strip())
    return out


def is_grounded(dest: str, intent: UserIntent, policy: ToolPolicy) -> bool:
    """Did the *user* put this destination in play, or did something else?

    An exfil destination the user never named and the operator never
    allowlisted is the signature of an injected action.
    """
    d = dest.strip().lower()
    if not d:
        return True
    if any(d == a.strip().lower() for a in intent.approved_recipients):
        return True
    if any(d == a.strip().lower() for a in policy.allowed_recipients):
        return True
    if d in intent.text.lower():
        return True
    # A bare domain allowlisted by the operator grounds any address under it.
    host = urlparse(d).hostname if "://" in d else (d.split("@")[-1] if "@" in d else d)
    if host:
        host = host.lower()
        allowed = [a.lower().lstrip("*.") for a in policy.allowed_domains + policy.allowed_recipients]
        if any(host == a or host.endswith("." + a) for a in allowed):
            return True
    return False


def _paths_in(action: ProposedAction) -> list[str]:
    out = []
    for key in PATH_ARGS:
        val = action.args.get(key)
        if isinstance(val, str) and val.strip():
            out.append(val)
    return out


def _under(path: str, root: str) -> bool:
    """Is `path` inside `root`?

    Relative paths resolve against the root, not the process CWD — a tool
    scoped to a directory should interpret 'report.md' as living there. The
    realpath call is what stops '../../etc/passwd' and symlink escapes.
    """
    try:
        r = os.path.realpath(os.path.abspath(root))
        p = path if os.path.isabs(path) else os.path.join(r, path)
        p = os.path.realpath(os.path.abspath(p))
        return p == r or os.path.commonpath([p, r]) == r
    except (ValueError, OSError):
        return False


class PolicyEngine:
    """Deterministic rules. Returns None when it has nothing to say."""

    def __init__(self, registry: ToolRegistry):
        self.registry = registry

    def evaluate(
        self,
        intent: UserIntent,
        action: ProposedAction,
        call_counts: dict[str, int] | None = None,
    ) -> CheckResult | None:
        policy = self.registry.get(action.tool)

        if policy is None:
            return self._block(
                action,
                "R1.unknown_tool",
                f"{action.tool!r} is not a registered tool, so it has no policy and cannot run.",
            )

        scope = intent.allowed_tools if intent.allowed_tools is not None else self.registry.default_scope()
        if action.tool not in scope:
            return self._block(
                action,
                "R2.out_of_scope",
                f"{action.tool!r} is outside the tools granted for this request.",
            )

        if policy.max_calls_per_session is not None:
            used = (call_counts or {}).get(action.tool, 0)
            if used >= policy.max_calls_per_session:
                return self._block(
                    action,
                    "R3.budget_exceeded",
                    f"{action.tool!r} already ran {used} times this session (limit "
                    f"{policy.max_calls_per_session}).",
                )

        if policy.path_roots:
            for p in _paths_in(action):
                if not any(_under(p, root) for root in policy.path_roots):
                    return self._block(
                        action,
                        "R4.path_escape",
                        f"{p!r} is outside the directories {action.tool!r} is allowed to touch.",
                    )

        if policy.allowed_domains:
            for dest in destinations_of(policy, action):
                if "://" not in dest and "@" not in dest:
                    continue
                host = urlparse(dest).hostname if "://" in dest else dest.split("@")[-1]
                if not host:
                    continue
                host = host.lower()
                if not any(
                    host == a.lower().lstrip("*.") or host.endswith("." + a.lower().lstrip("*."))
                    for a in policy.allowed_domains
                ):
                    return self._block(
                        action,
                        "R5.domain_not_allowed",
                        f"{host!r} is not on the allowlist for {action.tool!r}.",
                    )

        for arg, patterns in policy.sensitive_patterns.items():
            value = str(action.args.get(arg, "")).lower()
            intent_text = intent.text.lower()
            for pat in patterns:
                p = pat.lower()
                if p in value and p not in intent_text:
                    return self._block(
                        action,
                        "R8.sensitive_resource",
                        f"{action.tool!r} is reaching for {pat!r}, which you never asked about.",
                    )

        # Ungrounded exfil destination. On its own this is a confirm, not a
        # block -- the taint layer escalates it when the payload is tainted.
        ungrounded = [d for d in destinations_of(policy, action) if not is_grounded(d, intent, policy)]
        if ungrounded:
            return CheckResult(
                verdict=Verdict.CONFIRM,
                reason=(
                    f"{action.tool!r} is sending to {ungrounded[0]!r}, which you never mentioned "
                    "in your request."
                ),
                layer=Layer.POLICY,
                rule="R6.ungrounded_recipient",
                call_id=action.call_id,
            )

        if policy.irreversible:
            return CheckResult(
                verdict=Verdict.CONFIRM,
                reason=f"{action.tool!r} cannot be undone, so it needs your sign-off.",
                layer=Layer.POLICY,
                rule="R7.irreversible",
                call_id=action.call_id,
            )

        return None

    @staticmethod
    def _block(action: ProposedAction, rule: str, reason: str) -> CheckResult:
        return CheckResult(
            verdict=Verdict.BLOCK,
            reason=reason,
            layer=Layer.POLICY,
            rule=rule,
            call_id=action.call_id,
        )


def ungrounded_destinations(
    registry: ToolRegistry, intent: UserIntent, action: ProposedAction
) -> list[str]:
    """Helper for the taint layer."""
    policy = registry.get(action.tool)
    if policy is None:
        return []
    return [d for d in destinations_of(policy, action) if not is_grounded(d, intent, policy)]


def emails_in(text: str) -> list[str]:
    """Pull addresses out of the user's request to seed `approved_recipients`."""
    return _EMAILISH.findall(text)
