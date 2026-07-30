"""Choketap — the chokepoint every agent action passes through.

    from choketap import ChokeTap, ToolRegistry, ToolPolicy, UserIntent, ProposedAction

    verdict = choketap.check(user_intent, proposed_action)
"""

from .audit import AuditLog
from .contract import (
    CONTRACT_VERSION,
    Capability,
    CheckResult,
    ChokeTapBlocked,
    IntentMatcher,
    Layer,
    ProposedAction,
    UserIntent,
    Verdict,
)
from .engine import ChokeTap, Outcome
from .policy import PolicyEngine, ToolPolicy, ToolRegistry
from .stubs import AlwaysAllowMatcher, HeuristicIntentMatcher
from .taint import TaintTracker

__all__ = [
    "AlwaysAllowMatcher",
    "AuditLog",
    "CONTRACT_VERSION",
    "Capability",
    "CheckResult",
    "ChokeTap",
    "ChokeTapBlocked",
    "HeuristicIntentMatcher",
    "IntentMatcher",
    "Layer",
    "Outcome",
    "PolicyEngine",
    "ProposedAction",
    "TaintTracker",
    "ToolPolicy",
    "ToolRegistry",
    "UserIntent",
    "Verdict",
]
__version__ = "0.1.0"
