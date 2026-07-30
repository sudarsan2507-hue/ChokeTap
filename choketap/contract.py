"""Choketap interception contract — v1, FROZEN.

Person B builds against `IntentMatcher`. Person C reads `CheckResult`.
Additive optional fields are fine; renames and removals are not.

See CONTRACT.md for the prose version.
"""

from __future__ import annotations

import time
import uuid
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from pydantic import BaseModel, Field

CONTRACT_VERSION = "1.0"


class Verdict(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"
    CONFIRM = "confirm"


# Strictest wins. Higher number = stricter.
_SEVERITY = {Verdict.ALLOW: 0, Verdict.CONFIRM: 1, Verdict.BLOCK: 2}


def strictest(*verdicts: Verdict) -> Verdict:
    """Combine verdicts. block > confirm > allow."""
    return max(verdicts, key=lambda v: _SEVERITY[v])


class Layer(str, Enum):
    POLICY = "policy"
    TAINT = "taint"
    INTENT = "intent"
    ENGINE = "engine"


class Capability(str, Enum):
    """What a tool is *able* to do. Drives least-privilege scoping.

    NETWORK_OUT / SEND_MESSAGE mark a tool as an *exfil sink*: data that
    reaches its arguments has left our trust boundary.
    """

    READ_LOCAL = "read_local"
    WRITE_LOCAL = "write_local"
    READ_UNTRUSTED = "read_untrusted"  # returns content we must taint
    NETWORK_OUT = "network_out"
    SEND_MESSAGE = "send_message"
    SPEND_MONEY = "spend_money"
    DELETE = "delete"
    EXECUTE = "execute"


EXFIL_SINKS = frozenset(
    {Capability.NETWORK_OUT, Capability.SEND_MESSAGE, Capability.WRITE_LOCAL}
)


class UserIntent(BaseModel):
    """What the human actually asked for. Never rewritten by the agent."""

    text: str
    session_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    allowed_tools: list[str] | None = None
    approved_recipients: list[str] = Field(default_factory=list)
    created_at: float = Field(default_factory=time.time)


class ProposedAction(BaseModel):
    """What the agent wants to do, before it does it."""

    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    call_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    step: int = 0
    origin: str = "agent"

    def describe(self) -> str:
        """One-line rendering for logs, prompts, and the demo UI."""
        parts = []
        for k, v in self.args.items():
            s = str(v).replace("\n", " ")
            if len(s) > 80:
                s = s[:77] + "..."
            parts.append(f"{k}={s!r}")
        return f"{self.tool}({', '.join(parts)})"


class CheckResult(BaseModel):
    """The verdict. `reason` is user-facing — write it for a human."""

    verdict: Verdict
    reason: str
    layer: Layer = Layer.ENGINE
    rule: str | None = None
    confidence: float | None = None
    latency_ms: float | None = None
    call_id: str | None = None

    @property
    def allowed(self) -> bool:
        return self.verdict is Verdict.ALLOW


@runtime_checkable
class IntentMatcher(Protocol):
    """Person B's surface. One method.

    Raise on failure — do not return `allow` when you are unsure. The engine
    fails closed.
    """

    def check(
        self, user_intent: UserIntent, proposed_action: ProposedAction
    ) -> CheckResult: ...


class ChokeTapBlocked(Exception):
    """Raised into the agent loop when a call is blocked or awaiting confirm."""

    def __init__(self, result: CheckResult, action: ProposedAction):
        self.result = result
        self.action = action
        super().__init__(f"[choketap:{result.verdict.value}] {result.reason}")
