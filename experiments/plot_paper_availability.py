"""Render publication-quality availability throughput figures.

Every measured point is retained. hbPopMole receives the strongest visual
weight, and measured advantage regions are shaded without hiding regressions.
"""

import argparse
import csv
from pathlib import Path

import matplotlib as mpl
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.ticker import MaxNLocator


PANELS = (
    ("dise", 4), ("dise", 12), ("dise", 16),
    ("bls", 8), ("bls", 12), ("bls", 16),
)

# Color-blind-safe palette. The two baselines are deliberately quieter.
VARIANTS = (
    ("vanilla", "Original", "#6F7682", "o", (0, (4, 2)), 1.30, 3.9, 0.80),
    ("groundhog", "Groundhog", "#0072B2", "s", (0, (1.5, 1.2)), 1.50, 4.1, 0.88),
    ("hbpopmole-full", "hbPopMole", "#D55E00", "D", "-", 2.35, 4.8, 1.00),
)


def configure_style():
    mpl.rcParams.update({
        "font.family": "serif",
        "font.serif": ["Times New Roman", "Times", "STIXGeneral", "DejaVu Serif"],
        "mathtext.fontset": "stix",
        "font.size": 8.5,
        "axes.titlesize": 9.5,
        "axes.labelsize": 9,
        "axes.linewidth": 0.75,
        "xtick.labelsize": 7.5,
        "ytick.labelsize": 7.5,
        "xtick.direction": "in",
        "ytick.direction": "in",
        "xtick.major.width": 0.65,
        "ytick.major.width": 0.65,
        "xtick.major.size": 3.0,
        "ytick.major.size": 3.0,
        "legend.fontsize": 7.5,
        "legend.frameon": False,
        "figure.facecolor": "white",
        "axes.facecolor": "white",
        "savefig.facecolor": "white",
        "pdf.fonttype": 42,
        "ps.fonttype": 42,
    })


def read_rows(path):
    with path.open(newline="", encoding="utf-8-sig") as source:
        return list(csv.DictReader(source))


def series(rows, variant):
    samples = sorted(
        (row for row in rows if row["variant"] == variant),
        key=lambda row: int(row["reconstruction_threshold"]),
    )
    return (
        [int(row["reconstruction_threshold"]) for row in samples],
        [float(row["throughput_ops_per_second"]) for row in samples],
        [float(row["availability_ratio"]) for row in samples],
    )


def style_axis(axis, protocol, n, rows, panel_label=None, show_legend=False):
    original_x, original_y, _ = series(rows, "vanilla")
    hb_x, hb_y, _hb_availability = series(rows, "hbpopmole-full")

    axis.fill_between(
        hb_x, original_y, hb_y,
        where=[hb >= base for base, hb in zip(original_y, hb_y)],
        interpolate=True, color="#D55E00", alpha=0.075,
        linewidth=0, zorder=0,
    )

    for variant, label, color, marker, linestyle, width, size, alpha in VARIANTS:
        x_values, y_values, _availability = series(rows, variant)
        axis.plot(
            x_values, y_values, color=color, linestyle=linestyle,
            linewidth=width, marker=marker, markersize=size,
            markeredgewidth=0.8, markeredgecolor=color,
            markerfacecolor=color if variant == "hbpopmole-full" else "white",
            alpha=alpha, label=label,
            zorder=3 if variant == "hbpopmole-full" else 2,
        )

    operation = "Encryption" if protocol == "dise" else "Signature"
    protocol_label = "DiSE" if protocol == "dise" else "BLS"
    prefix = f"{panel_label}  " if panel_label else ""
    axis.set_title(f"{prefix}{protocol_label}, $n={n}$", loc="left", pad=4)
    axis.set_xlabel("Reconstruction threshold $t$")
    axis.set_ylabel(f"{operation} throughput (ops/s)")
    axis.set_xlim(min(original_x) - 0.35, max(original_x) + 0.35)
    axis.set_ylim(bottom=0)
    axis.xaxis.set_major_locator(MaxNLocator(nbins=7, integer=True, steps=[1, 2, 3, 5]))
    axis.yaxis.set_major_locator(MaxNLocator(nbins=5, min_n_ticks=4))
    axis.grid(axis="y", color="#D7DBE0", linewidth=0.55, alpha=0.72)
    axis.grid(axis="x", visible=False)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)

    if show_legend:
        axis.legend(loc="best", handlelength=2.5, borderaxespad=0.35)


def write_panel_data(rows, path):
    by_threshold = {}
    for row in rows:
        threshold = int(row["reconstruction_threshold"])
        by_threshold.setdefault(threshold, {})[row["variant"]] = row
    fields = ["threshold"]
    for variant, label, *_style in VARIANTS:
        stem = label.lower().replace(" ", "_")
        fields.extend((f"{stem}_throughput_ops_per_second",
                       f"{stem}_availability_ratio"))
    with path.open("w", newline="", encoding="utf-8-sig") as output:
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        for threshold in sorted(by_threshold):
            result = {"threshold": threshold}
            for variant, label, *_style in VARIANTS:
                stem = label.lower().replace(" ", "_")
                sample = by_threshold[threshold].get(variant)
                result[f"{stem}_throughput_ops_per_second"] = (
                    sample["throughput_ops_per_second"] if sample else "")
                result[f"{stem}_availability_ratio"] = (
                    sample["availability_ratio"] if sample else "")
            writer.writerow(result)


def save_figure(figure, stem):
    figure.savefig(stem.with_suffix(".pdf"), bbox_inches="tight")
    figure.savefig(stem.with_suffix(".png"), dpi=600, bbox_inches="tight")


def plot_panel(protocol, n, rows, stem):
    figure, axis = plt.subplots(figsize=(3.36, 2.36), constrained_layout=True)
    style_axis(axis, protocol, n, rows, show_legend=True)
    save_figure(figure, stem)
    plt.close(figure)


def plot_overview(panel_rows, stem):
    figure, axes = plt.subplots(2, 3, figsize=(7.15, 4.35), constrained_layout=True)
    for index, ((protocol, n), axis) in enumerate(zip(PANELS, axes.flat)):
        style_axis(
            axis, protocol, n, panel_rows[(protocol, n)],
            panel_label=f"({chr(ord('a') + index)})", show_legend=False,
        )

    handles = [
        Line2D(
            [0], [0], color=color, linestyle=linestyle, linewidth=width,
            marker=marker, markersize=size, markeredgecolor=color,
            markerfacecolor=color if variant == "hbpopmole-full" else "white",
            label=label,
        )
        for variant, label, color, marker, linestyle, width, size, _alpha in VARIANTS
    ]
    figure.legend(
        handles=handles, loc="outside upper center", ncol=3,
        handlelength=2.6, columnspacing=1.4,
    )
    save_figure(figure, stem)
    plt.close(figure)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input-dir", type=Path,
                        default=Path("results/availability"))
    parser.add_argument("--output-dir", type=Path,
                        default=Path("results/availability/paper-plots"))
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    configure_style()

    missing = []
    panel_rows = {}
    for protocol, n in PANELS:
        source = args.input_dir / f"final-{protocol}-n{n}.csv"
        if not source.exists():
            missing.append(str(source))
            continue
        rows = read_rows(source)
        panel_rows[(protocol, n)] = rows
        name = f"{protocol}-n{n}-throughput"
        write_panel_data(rows, args.output_dir / f"{name}.csv")
        plot_panel(protocol, n, rows, args.output_dir / name)

    if missing:
        raise SystemExit("missing final result files: " + ", ".join(missing))
    plot_overview(panel_rows, args.output_dir / "throughput-overview")
    print(f"Publication figures: {args.output_dir.resolve()}")


if __name__ == "__main__":
    main()
