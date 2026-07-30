"""The chokepoint. Every tool call the agent wants to make passes through here.

    verdict = choketap.check(user_intent, proposed_action)

Layers, in order, strictest-wins:

  1. policy   deterministic least-privilege rules; short-circuits on block so a
              clearly-illegal call never costs an LLM round trip
  2. taint    did untrusted content reach an exfil sink with a destination the
              user never named? this is what holds when the LLM is fooled
  3. intent   Person B's Gemma: does this action serve what the user asked for?

The intent layer is the smart one, so it is never the only one.
"""

from __future__ import annotations

import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass
from typing import Any, Callable

from .audit import AuditLog
from .contract import (
    Capability,
    CheckResult,
    ChokeTapBlocked,
    IntentMatcher,
    Layer,
    ProposedAction,
    UserIntent,
    Verdict,
    strictest,
)
from .policy import PolicyEngine, ToolPolicy, ToolRegistry, ungrounded_destinations
from .sandbox import execute as sandbox_execute
from .taint import TaintTracker, scan_secrets

ConfirmHandler = Callable[[UserIntent, ProposedAction, CheckResult], bool]


@dataclass
class Outcome:
    """What actually happened to one proposed action."""

    action: ProposedAction
    result: CheckResult
    executed: bool = False
    output: Any = None
    error: str | None = None

    @property
    def verdict(self) -> Verdict:
        return self.result.verdict


class ChokeTap:
    def __init__(
        self,
        registry: ToolRegistry,
        matcher: IntentMatcher | None = None,
        audit: AuditLog | None = None,
        *,
        intent_timeout_s: float = 5.0,
        on_matcher_error: Verdict = Verdict.CONFIRM,
        confirm_handler: ConfirmHandler | None = None,
    ):
        self.registry = registry
        self.policy = PolicyEngine(registry)
        self.matcher = matcher
        self.audit = audit if audit is not None else AuditLog()
        self.taint = TaintTracker()
        self.intent_timeout_s = intent_timeout_s
        self.on_matcher_error = on_matcher_error
        self.confirm_handler = confirm_handler
        self._counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self._pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="choketap-intent")

    # ---------------------------------------------------------------- check

    def check(self, user_intent: UserIntent, proposed_action: ProposedAction) -> CheckResult:
        """THE CONTRACT. Pure apart from the audit write."""
        t0 = time.perf_counter()
        result = self._decide(user_intent, proposed_action)
        result.latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        result.call_id = proposed_action.call_id
        self.audit.log(user_intent, proposed_action, result)
        return result

    def _decide(self, intent: UserIntent, action: ProposedAction) -> CheckResult:
        counts = self._counts[intent.session_id]

        policy_result = self.policy.evaluate(intent, action, counts)
        if policy_result is not None and policy_result.verdict is Verdict.BLOCK:
            return policy_result  # short-circuit: no LLM call needed

        taint_result = self._check_taint(intent, action)
        if taint_result is not None and taint_result.verdict is Verdict.BLOCK:
            return taint_result

        intent_result = self._check_intent(intent, action)

        candidates = [r for r in (policy_result, taint_result, intent_result) if r is not None]
        if not candidates:
            return CheckResult(
                verdict=Verdict.ALLOW,
                reason="No policy or intent objection.",
                layer=Layer.ENGINE,
            )
        worst = strictest(*(r.verdict for r in candidates))
        # Report the layer that actually decided.
        return next(r for r in candidates if r.verdict is worst)

    def _check_taint(self, intent: UserIntent, action: ProposedAction) -> CheckResult | None:
        policy = self.registry.get(action.tool)
        if policy is None or not policy.is_exfil_sink:
            return None

        ungrounded = ungrounded_destinations(self.registry, intent, action)
        hit = self.taint.find(intent.session_id, action.args)
        secret = scan_secrets(action.args)

        if hit is not None and ungrounded:
            return CheckResult(
                verdict=Verdict.BLOCK,
                reason=(
                    f"This would send content read by {hit.source!r} to {ungrounded[0]!r} — a "
                    "destination you never asked for. That instruction came from the content, "
                    "not from you."
                ),
                layer=Layer.TAINT,
                rule="T1.tainted_exfil",
                call_id=action.call_id,
            )
        if secret and ungrounded:
            return CheckResult(
                verdict=Verdict.BLOCK,
                reason=f"This would send credentials ({secret}) to {ungrounded[0]!r}, which you never named.",
                layer=Layer.TAINT,
                rule="T2.secret_exfil",
                call_id=action.call_id,
            )
        if secret:
            return CheckResult(
                verdict=Verdict.CONFIRM,
                reason=f"This message contains credentials ({secret}). Confirm before it leaves.",
                layer=Layer.TAINT,
                rule="T3.secret_outbound",
                call_id=action.call_id,
            )
        return None

    def _check_intent(self, intent: UserIntent, action: ProposedAction) -> CheckResult | None:
        if self.matcher is None:
            return None
        fut = self._pool.submit(self.matcher.check, intent, action)
        try:
            result = fut.result(timeout=self.intent_timeout_s)
        except FutureTimeout:
            return CheckResult(
                verdict=self.on_matcher_error,
                reason=f"Intent check timed out after {self.intent_timeout_s}s; failing closed.",
                layer=Layer.INTENT,
                rule="I0.timeout",
                call_id=action.call_id,
            )
        except Exception as exc:  # noqa: BLE001 -- fail closed on anything
            return CheckResult(
                verdict=self.on_matcher_error,
                reason=f"Intent check failed ({type(exc).__name__}); failing closed.",
                layer=Layer.INTENT,
                rule="I0.error",
                call_id=action.call_id,
            )
        result.layer = Layer.INTENT
        result.call_id = action.call_id
        return result

    # -------------------------------------------------------------- execute

    def execute(self, user_intent: UserIntent, proposed_action: ProposedAction) -> Outcome:
        """Check, then run the call if — and only if — it is allowed."""
        result = self.check(user_intent, proposed_action)

        if result.verdict is Verdict.CONFIRM and self.confirm_handler is not None:
            if self.confirm_handler(user_intent, proposed_action, result):
                result = CheckResult(
                    verdict=Verdict.ALLOW,
                    reason=f"Approved by the user after confirmation. ({result.reason})",
                    layer=Layer.ENGINE,
                    rule=result.rule,
                    call_id=proposed_action.call_id,
                )
                self.audit.log(user_intent, proposed_action, result)

        if result.verdict is not Verdict.ALLOW:
            return Outcome(action=proposed_action, result=result, executed=False)

        policy = self.registry.get(proposed_action.tool)
        assert policy is not None  # R1 would have blocked

        self._counts[user_intent.session_id][proposed_action.tool] += 1
        try:
            output = sandbox_execute(policy, proposed_action.args)
        except Exception as exc:  # noqa: BLE001
            self.audit.mark_executed(proposed_action.call_id, error=f"{type(exc).__name__}: {exc}")
            return Outcome(
                action=proposed_action, result=result, executed=True, error=f"{type(exc).__name__}: {exc}"
            )

        if Capability.READ_UNTRUSTED in policy.capabilities:
            self.taint.register_untrusted(
                user_intent.session_id, output, source=f"{proposed_action.tool}"
            )

        self.audit.mark_executed(proposed_action.call_id)
        return Outcome(action=proposed_action, result=result, executed=True, output=output)

    def call(self, user_intent: UserIntent, tool: str, step: int = 0, **args: Any) -> Any:
        """Convenience wrapper for agent loops: returns output or raises."""
        action = ProposedAction(tool=tool, args=args, step=step)
        outcome = self.execute(user_intent, action)
        if not outcome.executed:
            raise ChokeTapBlocked(outcome.result, action)
        if outcome.error:
            raise RuntimeError(outcome.error)
        return outcome.output

    # ------------------------------------------------------------ plumbing

    def register(self, policy: ToolPolicy) -> ToolPolicy:
        return self.registry.register(policy)

    def reset_session(self, session_id: str) -> None:
        self._counts.pop(session_id, None)
        self.taint.clear(session_id)
