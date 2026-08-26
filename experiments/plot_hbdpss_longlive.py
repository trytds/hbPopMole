"""Plot the same-machine hbDPSS comparison with LongLive-Ped."""

import argparse
import csv
import json
from pathlib import Path


CASES = {
    "No Crashes": {
        "fault_case": "fault-free",
        "hb": {
            10: Path("results/dpss-smoke.csv"),
            100: Path("results/dpss-n4-b100.csv"),
        },
        "long_live": {
            10: Path("results/longlive-n4-b10-single.json"),
            100: Path("results/longlive-n4-b100-single.json"),
        },
    },
    "$t$ Crashes": {
        "fault_case": "t-crash",
        "hb": {
            10: Path("results/dpss-n4-b10-tcrash.csv"),
            100: Path("results/dpss-n4-b100-tcrash.csv"),
        },
        "long_live": {
            10: Path("results/longlive-n4-b10-tcrash-single.json"),
            100: Path("results/longlive-n4-b100-tcrash-single.json"),
        },
    },
}


def read_hb(path):
    with path.open("r", encoding="utf-8-sig", newline="") as source:
        rows = list(csv.DictReader(source))
    if len(rows) != 1:
        raise ValueError(f"expected one hbPopMole row in {path}")
    row = rows[0]
    return {
        "n": int(row["n"]),
        "t": int(row["t"]),
        "degree": int(row["degree"]),
        "batch_size": int(row["batch_size"]),
        "elapsed_seconds": float(row["elapsed_seconds"]),
        "fault_case": row["fault_case"],
    }


def read_long_live(path):
    with path.open("r", encoding="utf-8") as source:
        row = json.load(source)
    return {
        "n": int(row["n"]),
        "t": int(row["t"]),
        "degree": int(row["degree"]),
        "batch_size": int(row["batch_size"]),
        "elapsed_seconds": float(row["elapsed_seconds"]),
        "fault_case": row["fault_case"],
    }


def load_points():
    by_case = {}
    for case_label, inputs in CASES.items():
        points = []
        for batch_size in sorted(inputs["hb"]):
            hb = read_hb(inputs["hb"][batch_size])
            long_live = read_long_live(inputs["long_live"][batch_size])
            expected = (4, 1, 2, batch_size, inputs["fault_case"])
            for name, row in (("hbDPSS", hb), ("LongLive-Ped", long_live)):
                actual = (
                    row["n"], row["t"], row["degree"], row["batch_size"],
                    row["fault_case"],
                )
                if actual != expected:
                    raise ValueError(
                        f"incompatible {name} parameters: {actual}"
                    )
            points.append({
                "fault_case": inputs["fault_case"],
                "batch_size": batch_size,
                "hb_seconds": hb["elapsed_seconds"],
                "long_live_seconds": long_live["elapsed_seconds"],
                "speedup": (
                    long_live["elapsed_seconds"] / hb["elapsed_seconds"]
                ),
            })
        by_case[case_label] = points
    return by_case


def write_csv(by_case, path):
    points = [point for values in by_case.values() for point in values]
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=tuple(points[0]))
        writer.writeheader()
        writer.writerows(points)


def plot(by_case, output):
    import matplotlib.pyplot as plt
    import numpy as np

    plt.rcParams.update({
        "font.family": "serif",
        "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
        "mathtext.fontset": "stix",
        "font.size": 9.5,
        "axes.labelsize": 10,
        "xtick.labelsize": 9,
        "ytick.labelsize": 9,
        "legend.fontsize": 9,
        "axes.linewidth": 0.8,
        "savefig.dpi": 300,
    })

    width = 0.32

    figure, axes = plt.subplots(
        1, 2, figsize=(7.2, 3.05), sharey=True, constrained_layout=True,
    )
    all_long_live = [
        point["long_live_seconds"]
        for points in by_case.values() for point in points
    ]
    legend_handles = None
    for axis, (case_label, points) in zip(axes, by_case.items()):
        batches = [point["batch_size"] for point in points]
        hb = [point["hb_seconds"] for point in points]
        long_live = [point["long_live_seconds"] for point in points]
        x = np.arange(len(points))
        bars_hb = axis.bar(
            x - width / 2, hb, width,
            color="#D55E00", edgecolor="#A54500", linewidth=0.8,
            label="hbDPSS",
        )
        bars_ll = axis.bar(
            x + width / 2, long_live, width,
            color="#E2E5E9", edgecolor="#5F6670", linewidth=0.9,
            hatch="///", label="LongLive-Ped",
        )
        legend_handles = (bars_hb[0], bars_ll[0])
        axis.set_title(case_label, fontweight="bold", pad=7)
        axis.set_yscale("log")
        axis.set_ylim(1.0, max(all_long_live) * 4.0)
        axis.set_xticks(x, [f"{batch:,}" for batch in batches])
        axis.set_xlabel("Batch size $B$")
        axis.grid(axis="y", which="major", color="#D9DCE1", linewidth=0.65)
        axis.set_axisbelow(True)
        axis.spines["top"].set_visible(False)
        axis.spines["right"].set_visible(False)

        for bars, values in ((bars_hb, hb), (bars_ll, long_live)):
            for bar, value in zip(bars, values):
                axis.text(
                    bar.get_x() + bar.get_width() / 2, value * 1.10,
                    f"{value:,.2f}", ha="center", va="bottom", fontsize=7.5,
                    color="#34383E",
                )
        for index, point in enumerate(points):
            axis.text(
                x[index], point["long_live_seconds"] * 1.75,
                f'{point["speedup"]:.1f}$\\times$',
                ha="center", va="bottom", color="#B24E0B",
                fontweight="bold", fontsize=8.5,
            )

    axes[0].set_ylabel("Resharing time (s, log scale)")
    figure.legend(
        legend_handles, ("hbDPSS", "LongLive-Ped"), frameon=False,
        ncols=2, loc="upper center", bbox_to_anchor=(0.5, 1.06),
    )

    output.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(output, bbox_inches="tight", facecolor="white")
    plt.close(figure)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output", type=Path,
        default=Path("results/hbdpss-longlive-comparison.png"),
    )
    parser.add_argument(
        "--data-output", type=Path,
        default=Path("results/hbdpss-longlive-comparison.csv"),
    )
    args = parser.parse_args()
    by_case = load_points()
    write_csv(by_case, args.data_output)
    plot(by_case, args.output)
    print(args.output.resolve())
    print(args.data_output.resolve())


if __name__ == "__main__":
    main()
