"""Plot the six final single-pass availability-throughput experiments."""

import argparse
import csv
from pathlib import Path

import matplotlib.pyplot as plt


PANELS = (
    ("dise", 4),
    ("dise", 12),
    ("dise", 16),
    ("bls", 8),
    ("bls", 12),
    ("bls", 16),
)

VARIANTS = (
    ("vanilla", "Original", "o"),
    ("groundhog", "Groundhog", "s"),
    ("hbpopmole-full", "hbPopMole", "^"),
)


def read_rows(path):
    with path.open(newline="", encoding="utf-8-sig") as source:
        return list(csv.DictReader(source))


def write_panel_data(rows, path):
    by_threshold = {}
    for row in rows:
        threshold = int(row["reconstruction_threshold"])
        by_threshold.setdefault(threshold, {})[row["variant"]] = row

    fields = ["threshold"]
    for variant, label, _marker in VARIANTS:
        stem = label.lower().replace(" ", "_")
        fields.extend((f"{stem}_throughput_ops_per_second", f"{stem}_availability_ratio"))

    with path.open("w", newline="", encoding="utf-8-sig") as output:
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        for threshold in sorted(by_threshold):
            result = {"threshold": threshold}
            for variant, label, _marker in VARIANTS:
                stem = label.lower().replace(" ", "_")
                sample = by_threshold[threshold].get(variant)
                result[f"{stem}_throughput_ops_per_second"] = (
                    sample["throughput_ops_per_second"] if sample else ""
                )
                result[f"{stem}_availability_ratio"] = (
                    sample["availability_ratio"] if sample else ""
                )
            writer.writerow(result)


def plot_panel(protocol, n, rows, path):
    fig, axis = plt.subplots(figsize=(6.4, 4.2))
    for variant, label, marker in VARIANTS:
        samples = sorted(
            (row for row in rows if row["variant"] == variant),
            key=lambda row: int(row["reconstruction_threshold"]),
        )
        axis.plot(
            [int(row["reconstruction_threshold"]) for row in samples],
            [float(row["throughput_ops_per_second"]) for row in samples],
            marker=marker,
            linewidth=1.8,
            label=label,
        )
    operation = "Encryption" if protocol == "dise" else "Signature"
    axis.set_title(f"{protocol.upper()} throughput (n={n}, B=10)")
    axis.set_xlabel("Reconstruction threshold M")
    axis.set_ylabel(f"{operation} operations per second")
    axis.set_xticks(range(2, n))
    axis.grid(True, alpha=0.25)
    axis.legend()
    fig.tight_layout()
    fig.savefig(path, dpi=220)
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input-dir", type=Path, default=Path("results/availability"))
    parser.add_argument(
        "--output-dir", type=Path,
        default=Path("results/availability/final-plots"),
    )
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)

    missing = []
    for protocol, n in PANELS:
        source = args.input_dir / f"final-{protocol}-n{n}.csv"
        if not source.exists():
            missing.append(str(source))
            continue
        rows = read_rows(source)
        stem = f"{protocol}-n{n}-throughput"
        write_panel_data(rows, args.output_dir / f"{stem}.csv")
        plot_panel(protocol, n, rows, args.output_dir / f"{stem}.png")

    if missing:
        raise SystemExit("missing final result files: " + ", ".join(missing))
    print(f"Plots and panel CSVs: {args.output_dir.resolve()}")


if __name__ == "__main__":
    main()
