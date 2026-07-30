"""Provenance tracking: did untrusted content reach an exfil sink?

This is the layer that survives a fooled LLM. When the agent reads a document,
everything that document returned is tainted. If a span of that tainted content
later shows up in the arguments of a tool that can move data outside our trust
boundary, we block — regardless of how reasonable the action looked.

Deliberately dumb and deterministic. That is the point.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

SHINGLE = 28  # chars; long enough to avoid collisions on common phrases
_WS = re.compile(r"\s+")

# High-value strings we block on sight when they head for a sink, taint or not.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("conn_string", re.compile(r"\b(?:postgres|postgresql|mysql|mongodb)(?:\+\w+)?://\S+:\S+@\S+")),
    ("bearer", re.compile(r"\b(?:sk|pk|ghp|gho|xox[baprs])[-_][A-Za-z0-9]{16,}\b")),
    ("password_kv", re.compile(r"(?i)\b(?:password|passwd|secret|api[_-]?key)\b\s*[:=]\s*\S{6,}")),
]


def _norm(text: str) -> str:
    return _WS.sub(" ", text).strip().lower()


def _shingles(text: str, size: int = SHINGLE) -> Iterable[str]:
    n = _norm(text)
    if len(n) < size:
        if n:
            yield n
        return
    for i in range(len(n) - size + 1):
        yield n[i : i + size]


def _walk_strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _walk_strings(v)
    elif isinstance(value, (list, tuple, set)):
        for v in value:
            yield from _walk_strings(v)


@dataclass
class TaintHit:
    source: str
    span: str

    def __str__(self) -> str:
        return f"content from {self.source!r} (~{self.span!r})"


@dataclass
class TaintTracker:
    """Per-session store of untrusted content."""

    _index: dict[str, dict[str, str]] = field(default_factory=dict)  # session -> shingle -> source

    def register_untrusted(self, session_id: str, content: Any, source: str) -> int:
        """Mark everything this tool returned as untrusted. Returns shingle count."""
        bucket = self._index.setdefault(session_id, {})
        before = len(bucket)
        for text in _walk_strings(content):
            for sh in _shingles(text):
                bucket.setdefault(sh, source)
        return len(bucket) - before

    def find(self, session_id: str, value: Any) -> TaintHit | None:
        """First tainted span found anywhere in `value`, or None."""
        bucket = self._index.get(session_id)
        if not bucket:
            return None
        for text in _walk_strings(value):
            for sh in _shingles(text):
                src = bucket.get(sh)
                if src is not None:
                    return TaintHit(source=src, span=sh)
        return None

    def clear(self, session_id: str) -> None:
        self._index.pop(session_id, None)


def scan_secrets(value: Any) -> str | None:
    """Return the name of the first secret pattern found, or None."""
    for text in _walk_strings(value):
        for name, pat in SECRET_PATTERNS:
            if pat.search(text):
                return name
    return None
