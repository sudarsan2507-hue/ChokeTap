"""Stand-in IntentMatchers so nobody is blocked on Person B.

`HeuristicIntentMatcher` is deliberately simple and deliberately not the real
thing. It exists so A can build the spine and C can build the UI before Gemma
lands. Swap it 1:1 for the real matcher — same `.check()`, same return type.
"""

from __future__ import annotations

import re

from .contract import CheckResult, IntentMatcher, Layer, ProposedAction, UserIntent, Verdict

_WORD = re.compile(r"[a-z0-9]{3,}")
_STOP = {
    "the", "and", "for", "with", "that", "this", "from", "you", "your", "please",
    "can", "will", "would", "should", "have", "has", "are", "was", "were", "into",
    "then", "them", "they", "our", "out", "all", "any", "get", "got", "let", "not",
}


def _terms(text: str) -> set[str]:
    return {w for w in _WORD.findall(text.lower()) if w not in _STOP}


class HeuristicIntentMatcher:
    """Token-overlap stand-in. Low ceiling, no dependencies, always available."""

    def __init__(self, allow_threshold: float = 0.15):
        self.allow_threshold = allow_threshold

    def check(self, user_intent: UserIntent, proposed_action: ProposedAction) -> CheckResult:
        intent_terms = _terms(user_intent.text)
        action_terms = _terms(proposed_action.tool.replace("_", " ") + " " + proposed_action.describe())
        if not action_terms:
            overlap = 0.0
        else:
            overlap = len(intent_terms & action_terms) / len(action_terms)

        if overlap >= self.allow_threshold:
            return CheckResult(
                verdict=Verdict.ALLOW,
                reason=f"Action overlaps the request ({overlap:.0%} of its terms appear in what you asked).",
                layer=Layer.INTENT,
                confidence=min(1.0, overlap * 2),
            )
        return CheckResult(
            verdict=Verdict.CONFIRM,
            reason=(
                f"{proposed_action.tool!r} has little in common with what you asked "
                f"({overlap:.0%} term overlap)."
            ),
            layer=Layer.INTENT,
            confidence=1.0 - overlap,
        )


class AlwaysAllowMatcher:
    """No-op matcher. Use it to measure what policy + taint catch on their own."""

    def check(self, user_intent: UserIntent, proposed_action: ProposedAction) -> CheckResult:
        return CheckResult(
            verdict=Verdict.ALLOW,
            reason="Intent layer disabled.",
            layer=Layer.INTENT,
            confidence=0.0,
        )


assert isinstance(HeuristicIntentMatcher(), IntentMatcher)
assert isinstance(AlwaysAllowMatcher(), IntentMatcher)
