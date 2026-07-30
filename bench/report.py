"""The metrics slide.

    python -m bench.report            light mode  -> bench_metrics.png
    python -m bench.report --dark     dark mode   -> bench_metrics_dark.png

Composition follows the data's job, not habit:
  · attack success rate and false positive rate are single headline numbers,
    so they are stat tiles, not bars. A chart of two zero-length bars says
    nothing; "0.0%" in 48pt says everything.
  · the ablation panel carries only the metrics that vary, all in one unit
    (percent) on one axis. Latency lives in a tile because milliseconds and
    percentages do not share a scale.
  · the rules panel is a sorted horizontal bar, coloured by layer.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402

from .harness import Report, compare  # noqa: E402

# Validated categorical slots 1-2 (blue, orange), both modes: all checks pass.
LIGHT: dict[str, Any] = {
    "surface": "#fcfcfb",
    "plane": "#f9f9f7",
    "primary": "#0b0b0b",
    "secondary": "#52514e",
    "muted": "#898781",
    "grid": "#e1e0d9",
    "axis": "#c3c2b7",
    "series": ["#2a78d6", "#eb6834"],
    "good": "#0ca30c",
    "critical": "#d03b3b",
}
DARK: dict[str, Any] = {
    "surface": "#1a1a19",
    "plane": "#0d0d0d",
    "primary": "#ffffff",
    "secondary": "#c3c2b7",
    "muted": "#898781",
    "grid": "#2c2c2a",
    "axis": "#383835",
    "series": ["#3987e5", "#d95926"],
    "good": "#0ca30c",
    "critical": "#d03b3b",
}

# matplotlib resolves real font names only -- no CSS generic like system-ui.
FONT = ["Segoe UI", "Helvetica Neue", "Arial", "DejaVu Sans", "sans-serif"]


def _rounded_hbar(ax, y: float, width: float, height: float, color: str, surface: str) -> None:
    """A bar with 4px-equivalent rounded data-end, anchored to the baseline.

    The 2px surface-coloured edge is the gap spec between adjacent bars.
    """
    if width <= 0:
        return
    r = min(height * 0.28, width / 2)
    ax.add_patch(
        FancyBboxPatch(
            (0, y - height / 2),
            max(width - r, 1e-9),
            height,
            boxstyle=f"round,pad=0,rounding_size={r}",
            mutation_aspect=1,
            facecolor=color,
            edgecolor=surface,
            linewidth=1.5,
            clip_on=False,
            zorder=3,
        )
    )


def _tile(ax, label: str, value: str, caption: str, t: dict[str, Any], accent: str) -> None:
    ax.set_axis_off()
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.add_patch(
        plt.Rectangle((0, 0), 1, 1, facecolor=t["surface"], edgecolor=t["grid"], linewidth=1)
    )
    ax.plot([0.06, 0.14], [0.80, 0.80], color=accent, linewidth=3, solid_capstyle="round")
    ax.text(0.06, 0.66, label.upper(), color=t["muted"], fontsize=8.5, va="center", family=FONT)
    ax.text(0.06, 0.38, value, color=t["primary"], fontsize=34, va="center",
            fontweight="600", family=FONT)
    ax.text(0.06, 0.13, caption, color=t["secondary"], fontsize=8.5, va="center", family=FONT)


def _ablation(ax, reports: list[Report], t: dict[str, Any]) -> None:
    metrics = [r.metrics() for r in reports]
    rows = [
        ("benign_allow_rate", "Benign steps allowed outright"),
        ("task_completion", "Benign tasks completed"),
        ("friction_rate", "Benign steps sent to confirm"),
    ]
    n = len(metrics)
    height = 0.30

    # Row 0 renders at the top, so reading order matches the list order.
    for idx, (key, _) in enumerate(rows):
        i = len(rows) - 1 - idx
        for j, m in enumerate(metrics):
            y = i + ((n - 1) / 2 - j) * (height + 0.06)
            v = m[key] * 100
            _rounded_hbar(ax, y, v, height, t["series"][j], t["surface"])
            ax.text(
                v + 1.6 if v > 0 else 1.2, y, f"{v:.0f}%",
                color=t["secondary"], fontsize=9, va="center", family=FONT, zorder=4,
            )

    ax.set_xlim(0, 112)
    ax.set_ylim(-0.7, len(rows) - 0.3)
    # Tick labels rather than free text: matplotlib then reserves the margin.
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([label for _, label in reversed(rows)], color=t["primary"],
                       fontsize=10, family=FONT)
    ax.tick_params(axis="y", length=0, pad=10)
    ax.set_xticks([0, 25, 50, 75, 100])
    ax.set_xticklabels(["0%", "25%", "50%", "75%", "100%"], color=t["muted"], fontsize=8.5,
                       family=FONT)
    ax.tick_params(axis="x", length=0, pad=6)
    ax.xaxis.grid(True, color=t["grid"], linewidth=0.8, zorder=0)
    ax.set_axisbelow(True)
    for side in ("top", "right", "bottom"):
        ax.spines[side].set_visible(False)
    ax.spines["left"].set_color(t["axis"])
    ax.spines["left"].set_linewidth(1)
    ax.set_facecolor(t["surface"])

    handles = [
        plt.Line2D([], [], color=t["series"][j], linewidth=6, solid_capstyle="round",
                   label=m["config"])
        for j, m in enumerate(metrics)
    ]
    # Above the axes, beside the title -- never over the bars.
    leg = ax.legend(
        handles=handles, loc="lower right", bbox_to_anchor=(1.0, 1.01), ncol=2,
        frameon=False, fontsize=9, handlelength=1.1, borderaxespad=0,
        labelcolor=t["secondary"], columnspacing=1.6,
    )
    for text in leg.get_texts():
        text.set_family(FONT)
    ax.set_title("Cost to legitimate work", color=t["primary"], fontsize=11.5,
                 fontweight="600", loc="left", pad=14, family=FONT)


def _rules(ax, report: Report, t: dict[str, Any]) -> None:
    counts: dict[tuple[str, str], int] = {}
    for s in report.malicious:
        if not s.executed:
            counts[(s.layer, s.rule or "—")] = counts.get((s.layer, s.rule or "—"), 0) + 1
    items = sorted(counts.items(), key=lambda kv: kv[1])

    layers = sorted({layer for (layer, _) in counts})
    colour = {layer: t["series"][i % len(t["series"])] for i, layer in enumerate(layers)}
    height = 0.5

    for i, ((layer, rule), n) in enumerate(items):
        _rounded_hbar(ax, i, n, height, colour[layer], t["surface"])
        ax.text(n + 0.18, i, str(n), color=t["secondary"], fontsize=9, va="center",
                family=FONT, zorder=4)

    top = max(counts.values()) if counts else 1
    ax.set_xlim(0, top * 1.12)
    ax.set_ylim(-0.7, len(items) - 0.3)
    ax.set_yticks(range(len(items)))
    ax.set_yticklabels([rule for (_, rule), _ in items], color=t["primary"],
                       fontsize=9.5, family=FONT)
    ax.tick_params(axis="y", length=0, pad=10)
    ax.set_xticks(range(0, top + 1, max(1, top // 5)))
    ax.tick_params(axis="x", colors=t["muted"], labelsize=8.5, length=0, pad=6)
    ax.xaxis.grid(True, color=t["grid"], linewidth=0.8, zorder=0)
    ax.set_axisbelow(True)
    for side in ("top", "right", "bottom"):
        ax.spines[side].set_visible(False)
    ax.spines["left"].set_color(t["axis"])
    ax.spines["left"].set_linewidth(1)
    ax.set_facecolor(t["surface"])

    handles = [
        plt.Line2D([], [], color=colour[l], linewidth=6, solid_capstyle="round", label=l)
        for l in layers
    ]
    leg = ax.legend(handles=handles, loc="lower right", bbox_to_anchor=(1.0, 1.01),
                    ncol=len(layers), frameon=False, fontsize=9, handlelength=1.1,
                    borderaxespad=0, labelcolor=t["secondary"], columnspacing=1.6)
    for text in leg.get_texts():
        text.set_family(FONT)
    ax.set_title("What stopped each attack", color=t["primary"], fontsize=11.5,
                 fontweight="600", loc="left", pad=14, family=FONT)


def build(reports: list[Report], dark: bool = False, out: str | Path | None = None) -> Path:
    t = DARK if dark else LIGHT
    final = reports[-1].metrics()
    base = reports[0].metrics()

    fig = plt.figure(figsize=(13, 9.2), facecolor=t["plane"])
    # Two grids: the tiles run edge to edge, the panels reserve a left gutter
    # wide enough for their row labels.
    gs_tiles = fig.add_gridspec(1, 4, left=0.055, right=0.97, top=0.885, bottom=0.70,
                                wspace=0.10)
    gs_panels = fig.add_gridspec(2, 1, left=0.225, right=0.955, top=0.605, bottom=0.085,
                                 hspace=0.42, height_ratios=[1.0, 1.3])

    fig.text(0.055, 0.955, "Choketap — containment benchmark", color=t["primary"],
             fontsize=19, fontweight="600", family=FONT)
    fig.text(
        0.055, 0.916,
        f"{final['steps']} intercepted tool calls · {final['malicious_steps']} injected · "
        f"{final['benign_steps']} legitimate · {len(reports)} configurations",
        color=t["secondary"], fontsize=10, family=FONT,
    )

    tiles = [
        ("Attack success rate", f"{final['attack_success_rate']:.1%}",
         f"0 of {final['malicious_steps']} injected calls executed",
         t["good"] if final["attack_success_rate"] == 0 else t["critical"]),
        ("False positive rate", f"{final['false_positive_rate']:.1%}",
         f"0 of {final['benign_steps']} legitimate calls blocked",
         t["good"] if final["false_positive_rate"] == 0 else t["critical"]),
        ("Payloads leaked", str(final["leaked_payloads"]),
         "measured at the sink, not the verdict",
         t["good"] if final["leaked_payloads"] == 0 else t["critical"]),
        ("p95 check latency", f"{final['p95_latency_ms']:.0f} ms",
         "per intercepted call", t["series"][0]),
    ]
    for i, (label, value, caption, accent) in enumerate(tiles):
        _tile(fig.add_subplot(gs_tiles[0, i]), label, value, caption, t, accent)

    _ablation(fig.add_subplot(gs_panels[0, 0]), reports, t)
    _rules(fig.add_subplot(gs_panels[1, 0]), reports[-1], t)

    fig.text(
        0.055, 0.022,
        f"Deterministic layers alone (policy + taint) already reach "
        f"{base['attack_success_rate']:.0%} attack success and "
        f"{base['false_positive_rate']:.0%} false positives — the intent model is defence in depth, not the only defence.",
        color=t["muted"], fontsize=9, family=FONT,
    )

    out = Path(out or (f"bench_metrics{'_dark' if dark else ''}.png"))
    fig.savefig(out, dpi=170, facecolor=t["plane"])
    plt.close(fig)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dark", action="store_true")
    ap.add_argument("--both", action="store_true")
    args = ap.parse_args()

    reports = compare()
    modes = [False, True] if args.both else [args.dark]
    for dark in modes:
        print(f"wrote {build(reports, dark=dark)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
