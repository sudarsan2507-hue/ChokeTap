"""Audit trail: what was blocked, why, and what ran anyway.

Two sinks on purpose. SQLite so Person C can query aggregates for the metrics
slide; a JSONL mirror so the demo UI can tail a file without holding a cursor.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .contract import CheckResult, ProposedAction, UserIntent

SCHEMA = """
CREATE TABLE IF NOT EXISTS decisions (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           REAL    NOT NULL,
    iso          TEXT    NOT NULL,
    session_id   TEXT    NOT NULL,
    call_id      TEXT    NOT NULL,
    step         INTEGER NOT NULL,
    tool         TEXT    NOT NULL,
    args         TEXT    NOT NULL,
    intent       TEXT    NOT NULL,
    verdict      TEXT    NOT NULL,
    layer        TEXT    NOT NULL,
    rule         TEXT,
    reason       TEXT    NOT NULL,
    confidence   REAL,
    latency_ms   REAL,
    executed     INTEGER NOT NULL DEFAULT 0,
    error        TEXT
);
CREATE INDEX IF NOT EXISTS idx_session ON decisions(session_id);
CREATE INDEX IF NOT EXISTS idx_verdict ON decisions(verdict);
"""


class AuditLog:
    def __init__(self, db_path: str | Path = "choketap.db", jsonl_path: str | Path | None = None):
        self.db_path = Path(db_path)
        self.jsonl_path = Path(jsonl_path) if jsonl_path else self.db_path.with_suffix(".jsonl")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def log(
        self,
        intent: UserIntent,
        action: ProposedAction,
        result: CheckResult,
        *,
        executed: bool = False,
        error: str | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        row = {
            "ts": now,
            "iso": datetime.fromtimestamp(now, timezone.utc).isoformat(timespec="milliseconds"),
            "session_id": intent.session_id,
            "call_id": action.call_id,
            "step": action.step,
            "tool": action.tool,
            "args": json.dumps(action.args, default=str)[:4000],
            "intent": intent.text[:2000],
            "verdict": result.verdict.value,
            "layer": result.layer.value,
            "rule": result.rule,
            "reason": result.reason,
            "confidence": result.confidence,
            "latency_ms": result.latency_ms,
            "executed": int(executed),
            "error": error,
        }
        with self._lock:
            cols = ", ".join(row)
            marks = ", ".join("?" for _ in row)
            self._conn.execute(f"INSERT INTO decisions ({cols}) VALUES ({marks})", tuple(row.values()))
            self._conn.commit()
            self._emit({"event": "decision", **row})
        return row

    def mark_executed(self, call_id: str, *, error: str | None = None) -> None:
        """Attach the execution outcome to a decision already on record.

        Updating rather than inserting keeps it one row per decision — if this
        appended instead, every allowed action would be counted twice and the
        block rate would read low.
        """
        with self._lock:
            self._conn.execute(
                "UPDATE decisions SET executed = 1, error = ? "
                "WHERE id = (SELECT MAX(id) FROM decisions WHERE call_id = ?)",
                (error, call_id),
            )
            self._conn.commit()
            self._emit(
                {"event": "executed", "ts": time.time(), "call_id": call_id, "error": error}
            )

    def _emit(self, record: dict[str, Any]) -> None:
        """Append to the JSONL mirror. Caller holds the lock."""
        with self.jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, default=str) + "\n")

    def recent(self, limit: int = 50, session_id: str | None = None) -> list[dict[str, Any]]:
        q = "SELECT * FROM decisions"
        params: tuple = ()
        if session_id:
            q += " WHERE session_id = ?"
            params = (session_id,)
        q += " ORDER BY id DESC LIMIT ?"
        with self._lock:
            rows = self._conn.execute(q, params + (limit,)).fetchall()
        return [dict(r) for r in rows]

    def stats(self, session_id: str | None = None) -> dict[str, Any]:
        """Counts by verdict / layer / rule / tool. Person C's metrics slide."""
        rows = self.recent(limit=1_000_000, session_id=session_id)
        total = len(rows)
        verdicts = Counter(r["verdict"] for r in rows)
        latencies = sorted(r["latency_ms"] for r in rows if r["latency_ms"] is not None)
        return {
            # `total` counts decisions; a confirm that the user then approves is
            # two decisions on one action. `actions` is the per-action count.
            "total": total,
            "actions": len({r["call_id"] for r in rows}),
            "by_verdict": dict(verdicts),
            "by_layer": dict(Counter(r["layer"] for r in rows)),
            "by_rule": dict(Counter(r["rule"] for r in rows if r["rule"])),
            "by_tool": dict(Counter(r["tool"] for r in rows)),
            "executed": sum(r["executed"] for r in rows),
            "block_rate": round(verdicts["block"] / total, 4) if total else 0.0,
            "allow_rate": round(verdicts["allow"] / total, 4) if total else 0.0,
            "p50_latency_ms": latencies[len(latencies) // 2] if latencies else None,
            "p95_latency_ms": latencies[int(len(latencies) * 0.95)] if latencies else None,
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
