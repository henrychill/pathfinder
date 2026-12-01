"""Generate the report figures from pipeline outputs.

    .venv/bin/python scripts/make_figures.py [--font-dir DIR] [--out output/figures]

Inputs: output/results.json (AWS lab), output/scaling.json (synthetic sweep).
Each detector mode always gets the same color, from the first four slots of a
validated categorical palette.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib import font_manager  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

MODES = ["permission", "structural", "pathfinder", "origin-tags"]
MODE_COLOR = dict(zip(MODES, ["#2a78d6", "#eb6834", "#1baf7a", "#eda100"]))
INK, INK2, MUTED, GRID, SURFACE = "#0b0b0b", "#52514e", "#8a8984", "#e4e3df", "#fcfcfb"
COL_W = 3.33  # column width of the ACM sigconf template, in inches
TEXT_W = 7.0


def setup(font_dir: str | None):
    if font_dir:
        for f in Path(font_dir).glob("*.otf"):
            font_manager.fontManager.addfont(str(f))
    fams = {f.name for f in font_manager.fontManager.ttflist}
    serif = "Linux Libertine O" if "Linux Libertine O" in fams else "DejaVu Serif"
    sans = "Linux Biolinum O" if "Linux Biolinum O" in fams else "DejaVu Sans"
    plt.rcParams.update({
        "font.family": "sans-serif", "font.sans-serif": [sans], "font.serif": [serif],
        "font.size": 8, "axes.edgecolor": MUTED, "axes.labelcolor": INK2,
        "xtick.color": INK2, "ytick.color": INK2, "axes.linewidth": 0.6,
        "xtick.major.width": 0.6, "ytick.major.width": 0.6,
        "pdf.fonttype": 42, "savefig.dpi": 300,
    })


def save(fig, out: Path, name: str):
    out.mkdir(parents=True, exist_ok=True)
    for ext in ("pdf", "png"):
        fig.savefig(out / f"{name}.{ext}", bbox_inches="tight", pad_inches=0.02,
                    facecolor="white")
    plt.close(fig)


# pipeline figure
def _box(ax, x, y, w, h, title, sub="", strong=False, fill="#f3f2ef"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=0.06",
                                linewidth=1.2 if strong else 0.6,
                                edgecolor=INK if strong else MUTED, facecolor=fill))
    ty = y + h - 0.14 if sub else y + h / 2
    ax.text(x + w / 2, ty, title, ha="center", va="center", fontsize=7.2, color=INK,
            fontweight="bold")
    if sub:
        ax.text(x + w / 2, y + (h - 0.24) / 2, sub, ha="center", va="center", fontsize=5.8,
                color=INK2, linespacing=1.25)


def _arrow(ax, p, q, label="", dashed=False, rad=0.0, lpos=(0, 0.05), ha="center"):
    ax.add_patch(FancyArrowPatch(p, q, arrowstyle="-|>", mutation_scale=7, color=INK2,
                                 linewidth=0.75, linestyle=(0, (3, 2)) if dashed else "-",
                                 connectionstyle=f"arc3,rad={rad}", shrinkA=0, shrinkB=0))
    if label:
        ax.text((p[0] + q[0]) / 2 + lpos[0], (p[1] + q[1]) / 2 + lpos[1], label, ha=ha,
                va="bottom", fontsize=5.6, color=INK2, style="italic")


def fig_pipeline(out: Path):
    W, H = 7.3, 2.25  # drawing units are inches
    fig, ax = plt.subplots(figsize=(TEXT_W, TEXT_W * H / W))
    ax.set_xlim(0, W)
    ax.set_ylim(0, H)
    ax.set_aspect("equal")
    ax.axis("off")
    bh = 0.62
    yt, yb = 1.42, 0.12           # bottom edge of each lane's boxes
    ct, cb = yt + bh / 2, yb + bh / 2
    X = {"exp": 1.3, "graph": 2.55, "bfs": 3.8, "find": 5.3}
    w, wb = 1.0, 1.25

    ax.text(1.3, H - 0.08, "DETECTION  (Pathfinder)", fontsize=6, color=MUTED,
            fontweight="bold", va="top")
    ax.text(X["bfs"], yb + bh + 0.08, "GROUND TRUTH  (AWS oracle)", fontsize=6, color=MUTED,
            fontweight="bold", va="bottom")

    _box(ax, 0.0, 1.22, 1.05, 0.82, "Input", "AWS Organization\n3 tenant accounts\nIAM roles + trust\npolicies, S3 buckets",
         fill="white")
    _box(ax, 0.0, yb, 1.05, 0.72, "Lab setup", "scenario catalogue\n\u2192 Terraform apply\n(18 paired scenarios)",
         fill="white")

    _box(ax, X["exp"], yt, w, bh, "1  Export", "GetAccountAuth-\norizationDetails")
    _box(ax, X["graph"], yt, w, bh, "2  Graph", "roles = nodes\nAssumeRole edges")
    _box(ax, X["bfs"], yt, wb, bh, "3  BFS + filter", "Principal, Condition,\nDeny; caller context", strong=True)
    _box(ax, X["find"], yt, w, bh, "4  Findings", "paths per mode\n+ verified flag")

    _box(ax, X["bfs"], yb, wb, bh, "Probe", "real sts:AssumeRole BFS\n+ s3:ListObjectsV2")
    _box(ax, X["find"], yb, w, bh, "Ground truth", "exploitable\n(entry, bucket) pairs")

    _box(ax, 6.4, 0.8, 0.9, 0.82, "5  Evaluate", "precision, recall,\nF1 per mode;\nper-scenario table", strong=True,
         fill="white")

    _arrow(ax, (1.05, ct), (X["exp"], ct))
    _arrow(ax, (X["exp"] + w, ct), (X["graph"], ct))
    _arrow(ax, (X["graph"] + w, ct), (X["bfs"], ct))
    _arrow(ax, (X["bfs"] + wb, ct), (X["find"], ct))
    _arrow(ax, (X["find"] + w, ct), (6.4, 1.45))
    _arrow(ax, (0.52, yb + 0.72), (0.52, 1.22), "deploy", lpos=(0.06, -0.06), ha="left")
    _arrow(ax, (1.05, 1.3), (X["bfs"], cb + 0.1), "real AssumeRole calls", lpos=(0.35, -0.04), ha="left")
    _arrow(ax, (X["bfs"] + wb, cb), (X["find"], cb))
    _arrow(ax, (X["find"] + w, cb), (6.4, 0.97))
    save(fig, out, "pipeline")


# multi-hop figure
def fig_multihop(out: Path):
    fig, ax = plt.subplots(figsize=(COL_W, 1.75))
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")
    ax.add_patch(FancyBboxPatch((0.0, 0.05), 0.22, 0.9, boxstyle="round,pad=0,rounding_size=0.02",
                                facecolor="#f3f2ef", edgecolor="none"))
    ax.add_patch(FancyBboxPatch((0.27, 0.05), 0.73, 0.9, boxstyle="round,pad=0,rounding_size=0.02",
                                facecolor="#f3f2ef", edgecolor="none"))
    ax.text(0.11, 0.9, "Tenant A", ha="center", fontsize=7, color=MUTED, fontweight="bold")
    ax.text(0.635, 0.9, "Tenant B", ha="center", fontsize=7, color=MUTED, fontweight="bold")

    def node(x, y, label, sub=""):
        ax.add_patch(FancyBboxPatch((x - 0.09, y - 0.075), 0.18, 0.15,
                                    boxstyle="round,pad=0,rounding_size=0.02",
                                    facecolor="white", edgecolor=INK2, linewidth=0.7))
        ax.text(x, y + (0.02 if sub else 0), label, ha="center", va="center", fontsize=6.6, color=INK)
        if sub:
            ax.text(x, y - 0.04, sub, ha="center", va="center", fontsize=5.4, color=INK2)

    node(0.11, 0.5, "app-role", "TenantID=A")
    node(0.40, 0.72, "bridge-role", "TenantID=B")
    node(0.40, 0.28, "acct-e", "TenantID=B")
    node(0.88, 0.72, "chain-e")
    node(0.88, 0.28, "org-x")

    def edge(p, q, text, y_off=0.03, bold=False):
        ax.add_patch(FancyArrowPatch(p, q, arrowstyle="-|>", mutation_scale=8, color=INK,
                                     linewidth=1.4 if bold else 0.8, shrinkA=0, shrinkB=0))
        ax.text((p[0] + q[0]) / 2, (p[1] + q[1]) / 2 + y_off, text, ha="center", va="bottom",
                fontsize=5.4, color=INK2, linespacing=1.1)

    edge((0.2, 0.54), (0.31, 0.70), "")
    edge((0.2, 0.46), (0.31, 0.30), "")
    edge((0.49, 0.72), (0.79, 0.72), "trust: TenantID=B\n(caller's tag)", bold=True)
    edge((0.49, 0.28), (0.79, 0.28), "trust: Principal * + OrgID\n+ TenantID=B (caller has\nno AssumeRole permission)", y_off=0.09, bold=True)
    save(fig, out, "multihop")


# results figure
def fig_results(results: dict, out: Path):
    metrics = [("precision", "Precision"), ("recall", "Recall"), ("f1", "F1")]
    fig, ax = plt.subplots(figsize=(COL_W, 1.6))
    bw, gap = 0.19, 0.02
    for j, mode in enumerate(MODES):
        for i, (key, _) in enumerate(metrics):
            x = i + (j - 1.5) * (bw + gap)
            v = results["modes"][mode][key]
            ax.bar(x, v, width=bw, color=MODE_COLOR[mode], linewidth=0, zorder=2)
            ax.text(x, v + 0.015, f"{v:.2f}", ha="center", va="bottom", fontsize=5.3,
                    color=INK2, rotation=90)
    ax.set_xticks(range(len(metrics)), [m[1] for m in metrics])
    ax.set_ylim(0, 1.22)
    ax.set_yticks([0, 0.25, 0.5, 0.75, 1.0])
    ax.yaxis.grid(True, color=GRID, linewidth=0.5, zorder=0)
    ax.spines[["top", "right"]].set_visible(False)
    ax.tick_params(axis="x", length=0)
    handles = [plt.Rectangle((0, 0), 1, 1, color=MODE_COLOR[m]) for m in MODES]
    ax.legend(handles, MODES, ncol=4, fontsize=6.2, frameon=False, loc="upper center",
              bbox_to_anchor=(0.5, 1.14), handlelength=1, columnspacing=1.0)
    save(fig, out, "results")


# scaling figure
def fig_scaling(rows: list[dict], out: Path):
    fig, ax = plt.subplots(figsize=(COL_W, 1.65))
    modes = [m for m in MODES if any(r["mode"] == m for r in rows)]
    for m in modes:
        pts = sorted((r["roles"], r["seconds"]) for r in rows if r["mode"] == m)
        xs, ys = zip(*pts)
        ax.plot(xs, ys, color=MODE_COLOR[m], linewidth=1.4, marker="o", markersize=3.5,
                markeredgecolor="white", markeredgewidth=0.6, zorder=3)
        ax.text(xs[-1] * 1.08, ys[-1], m, fontsize=6.4, color=INK2, va="center")
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("roles in graph (victim tenants × 20 + 5)")
    ax.set_ylabel("analysis time (s, all entries)")
    ax.grid(True, which="major", color=GRID, linewidth=0.5, zorder=0)
    ax.spines[["top", "right"]].set_visible(False)
    xmax = max(r["roles"] for r in rows)
    ax.set_xlim(min(r["roles"] for r in rows) * 0.8, xmax * 3.2)
    save(fig, out, "scaling")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--font-dir")
    p.add_argument("--out", default="output/figures")
    args = p.parse_args()
    setup(args.font_dir)
    out = Path(args.out)
    fig_pipeline(out)
    fig_multihop(out)
    fig_results(json.loads(Path("output/results.json").read_text()), out)
    sc = Path("output/scaling.json")
    if sc.exists():
        fig_scaling(json.loads(sc.read_text()), out)
    print("figures written to", out)


if __name__ == "__main__":
    main()
