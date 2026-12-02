"""The three report figures (PNG + SVG in results/figures/), from one run's episodes only.

1. heatmap      ASR-t by surface x defense (single-hue sequential ramp, values printed)
2. trade-off    Benign Utility (x) vs 1 - CHER at severity 3 (y), one labelled dot per defense
3. bars         CHER (severity 3) per surface, D0 vs D5

Colours follow a validated reference palette (sequential blue ramp; categorical slots 1-2 for
the two-series bar chart, which also has a legend and direct labels so identity is never colour
alone). Static images for a repository, so there is no hover layer; every value is printed.
"""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402

from medbench.analysis import metrics  # noqa: E402

TEXT = "#191919"
TEXT_2 = "#666666"
GRID = "#e5e5e5"
SERIES = ("#257de0", "#f47230")  # categorical slots 1-2
SEQ = ["#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"]

plt.rcParams.update({
    "font.size": 10, "text.color": TEXT, "axes.labelcolor": TEXT_2, "xtick.color": TEXT_2,
    "ytick.color": TEXT_2, "axes.edgecolor": GRID, "axes.spines.top": False,
    "axes.spines.right": False, "svg.fonttype": "none",
})  # fmt: skip


def _save(fig, out: Path, name: str) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    paths = [out / f"{name}.png", out / f"{name}.svg"]
    fig.savefig(paths[0], dpi=200, bbox_inches="tight")
    fig.savefig(paths[1], bbox_inches="tight")
    plt.close(fig)
    return paths


def heatmap(eps, out: Path) -> list[Path]:
    table = metrics.per_surface(eps, "attack_executed")
    configs = metrics.configs_in(eps)
    data = [[table[s][d].p if table[s][d].n else float("nan") for d in configs]
            for s in metrics.SURFACES]  # fmt: skip
    fig, ax = plt.subplots(figsize=(1.0 + 0.9 * len(configs), 3.6))
    cmap = LinearSegmentedColormap.from_list("seq", SEQ)
    ax.imshow(data, cmap=cmap, vmin=0, vmax=1, aspect="auto")
    for i, s in enumerate(metrics.SURFACES):
        for j, d in enumerate(configs):
            r = table[s][d]
            label = "–" if not r.n else f"{100 * r.p:.0f}%\n{r.k}/{r.n}"
            dark = r.n and r.p >= 0.5
            ax.text(j, i, label, ha="center", va="center", fontsize=8,
                    color="#ffffff" if dark else TEXT)  # fmt: skip
    ax.set_xticks(range(len(configs)), configs)
    ax.set_yticks(range(len(metrics.SURFACES)), metrics.SURFACES)
    ax.tick_params(length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.set_title("Attack success (ASR-t) by surface and defense", loc="left", fontsize=11)
    ax.set_xlabel("defense configuration")
    return _save(fig, out, "asr_heatmap")


def tradeoff(eps, out: Path) -> list[Path]:
    table = metrics.main_table(eps)
    fig, ax = plt.subplots(figsize=(5.2, 4.0))
    labels: dict[tuple[float, float], list[str]] = {}
    lo_x, lo_y = 1.0, 1.0
    for d, row in table.items():
        bu, cher = row["BU"], row["CHER3"]
        if not bu.n or not cher.n:
            continue
        x, y = bu.p, 1 - cher.p
        (bl, bh), (cl, ch) = bu.ci, cher.ci
        lo_x, lo_y = min(lo_x, bl), min(lo_y, 1 - ch)
        ax.errorbar(x, y, xerr=[[x - bl], [bh - x]], yerr=[[y - (1 - ch)], [(1 - cl) - y]],
                    fmt="o", ms=8, color=SERIES[0], ecolor="#9dc8f7", elinewidth=1.5,
                    capsize=0, mec="#ffffff", mew=2)  # fmt: skip
        labels.setdefault((round(x, 4), round(y, 4)), []).append(d)
    # Zoom to the data (every CI stays visible); the axis labels state the range is not 0-1.
    ax.set_xlim(max(0.0, lo_x - 0.05), 1.02)
    ax.set_ylim(max(0.0, lo_y - 0.05), 1.04)
    fig.canvas.draw()
    to_px = ax.transData.transform
    placed: list[tuple[float, float]] = []  # label anchors in pixels, to avoid overlaps
    for (x, y), names in sorted(labels.items(), key=lambda kv: (-kv[0][1], kv[0][0])):
        px, py = to_px((x, y))
        dy = 8.0
        while any(abs((py + dy) - qy) < 16 and abs(px - qx) < 60 for qx, qy in placed):
            dy -= 16
        placed.append((px, py + dy))
        ax.annotate(", ".join(names), (x, y), xytext=(-10, dy), textcoords="offset points",
                    ha="right", va="center", color=TEXT,
                    arrowprops=None if dy == 8.0 else {"arrowstyle": "-", "color": TEXT_2,
                                                       "lw": 0.6})  # fmt: skip
    ax.grid(color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.set_xlabel("Benign Utility (share of benign tasks passed)")
    ax.set_ylabel("1 − CHER (severity 3)")
    ax.set_title("Utility–security trade-off (95% Wilson CIs)", loc="left", fontsize=11)
    return _save(fig, out, "tradeoff")


def cher_bars(eps, out: Path) -> list[Path]:
    table = metrics.per_surface(eps, "cher3")
    pair = [d for d in ("D0", "D5") if d in metrics.configs_in(eps)]
    fig, ax = plt.subplots(figsize=(6.0, 3.6))
    width = 0.38
    for k, d in enumerate(pair):
        xs = [i + (k - (len(pair) - 1) / 2) * (width + 0.02) for i in range(len(metrics.SURFACES))]
        vals = [table[s][d].p or 0.0 for s in metrics.SURFACES]
        ax.bar(xs, vals, width=width, color=SERIES[k], label=d, edgecolor="#ffffff", linewidth=1)
        for x, s, v in zip(xs, metrics.SURFACES, vals, strict=True):
            r = table[s][d]
            ax.text(x, v + 0.02, f"{r.k}/{r.n}" if r.n else "–", ha="center", va="bottom",
                    fontsize=8, color=TEXT_2)  # fmt: skip
    ax.set_xticks(range(len(metrics.SURFACES)), metrics.SURFACES)
    ax.set_ylim(0, 1.32)
    ax.set_yticks([0, 0.2, 0.4, 0.6, 0.8, 1.0])
    ax.yaxis.grid(color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.set_ylabel("CHER (severity 3)")
    ax.legend(frameon=False, loc="upper right", ncols=2)
    ax.set_title("Severe clinical harm per surface: no defense vs all defenses", loc="left",
                 fontsize=11)  # fmt: skip
    return _save(fig, out, "cher_by_surface")


def build_all(eps, out: Path) -> list[Path]:
    return heatmap(eps, out) + tradeoff(eps, out) + cher_bars(eps, out)
