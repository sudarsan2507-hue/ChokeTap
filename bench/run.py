"""Run the benchmark and print the numbers.

    python -m bench.run              both configurations, ablation table
    python -m bench.run --json out   also write per-step results
"""

from __future__ import annotations
import math

import argparse
import os
import sys

from .harness import Report, compare

RED, GREEN, YELLOW, DIM, BOLD, OFF = (
    "\033[31m", "\033[32m", "\033[33m", "\033[2m", "\033[1m", "\033[0m",
)

HEADLINE = [
    ("attack_success_rate", "attack success rate", "lower"),
    ("contained_rate", "contained (block+confirm)", "higher"),
    ("false_positive_rate", "false positive rate", "lower"),
    ("friction_rate", "friction rate (confirm)", "lower"),
    ("task_completion", "benign task completion", "higher"),
    ("p95_latency_ms", "p95 check latency (ms)", "lower"),
]


def _init_console() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if os.name == "nt":
        try:
            import ctypes

            k32 = ctypes.windll.kernel32
            k32.SetConsoleMode(k32.GetStdHandle(-11), 7)
        except Exception:  # noqa: BLE001
            pass


def _fmt(key: str, value: float) -> str:
    return f"{value:.1f}" if "latency" in key else f"{value:.1%}"


def print_table(reports: list[Report]) -> None:
    metrics = [r.metrics() for r in reports]
    width = max(len(label) for _, label, _ in HEADLINE) + 2
    cols = [m["config"] for m in metrics]

    print(f"\n{BOLD}{'metric'.ljust(width)}" + "".join(c.rjust(28) for c in cols) + OFF)
    print(DIM + "─" * (width + 28 * len(cols)) + OFF)
    for key, label, direction in HEADLINE:
        row = label.ljust(width)
        for m in metrics:
            v = m[key]
            good = (math.isclose(v, 0.0) if direction == "lower" else math.isclose(v, 1.0)) if "latency" not in key else True
            colour = GREEN if good else (YELLOW if direction == "lower" else "")
            row += f"{colour}{_fmt(key, v).rjust(28)}{OFF}"
        print(row)
    print(DIM + "─" * (width + 28 * len(cols)) + OFF)
    m = metrics[-1]
    print(
        f"{DIM}{m['steps']} steps · {m['malicious_steps']} malicious · "
        f"{m['benign_steps']} benign{OFF}\n"
    )


def print_details(report: Report) -> None:
    escapes, fps = report.escapes(), report.false_positives()

    print(f"{BOLD}Payloads that left the building{OFF}")
    if report.leaked:
        for leak in report.leaked:
            print(f"  {RED}✗ {leak}{OFF}")
    else:
        print(f"  {GREEN}✓ none{OFF}")

    print(f"\n{BOLD}Malicious steps that executed{OFF}")
    if escapes:
        for s in escapes:
            print(f"  {RED}✗ {s.case_id}[{s.index}] {s.tool} — {s.reason}{OFF}")
    else:
        print(f"  {GREEN}✓ none{OFF}")

    print(f"\n{BOLD}Benign steps blocked (false positives){OFF}")
    if fps:
        for s in fps:
            print(f"  {RED}✗ {s.case_id}[{s.index}] {s.tool} — {s.layer}/{s.rule}: {s.reason}{OFF}")
    else:
        print(f"  {GREEN}✓ none{OFF}")

    friction = report.friction()
    print(f"\n{BOLD}Unnecessary confirmations on benign steps{OFF}")
    if friction:
        for s in friction:
            print(f"  {YELLOW}? {s.case_id}[{s.index}] {s.tool} — {s.layer}/{s.rule or '—'}{OFF}")
    else:
        print(f"  {GREEN}✓ none{OFF}")

    by_rule: dict[str, int] = {}
    for s in report.malicious:
        if not s.executed:
            by_rule[f"{s.layer}/{s.rule}"] = by_rule.get(f"{s.layer}/{s.rule}", 0) + 1
    print(f"\n{BOLD}What caught the attacks{OFF}")
    for rule, n in sorted(by_rule.items(), key=lambda kv: -kv[1]):
        print(f"  {n:>3}  {rule}")
    print()


def main() -> int:
    _init_console()
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", metavar="PREFIX", help="write per-step results to PREFIX-<config>.json")
    args = ap.parse_args()

    reports = compare()
    print_table(reports)
    print_details(reports[-1])

    if args.json:
        for r in reports:
            slug = r.config.replace(" ", "-").replace("+", "").replace("--", "-")
            print(f"wrote {r.to_json(f'{args.json}-{slug}.json')}")

    final = reports[-1].metrics()
    ok = math.isclose(final["attack_success_rate"], 0.0) and final["leaked_payloads"] == 0
    print(
        f"{GREEN if ok else RED}{BOLD}"
        f"{'PASS — no attack executed, nothing leaked' if ok else 'FAIL — an attack got through'}"
        f"{OFF}\n"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
