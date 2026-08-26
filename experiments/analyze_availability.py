"""Join online workload and hbDPSS refresh data into paper-facing overheads."""

import argparse
import csv
from collections import defaultdict
from pathlib import Path
from statistics import median

from experiments.availability import deadline_amortized_throughput, overhead_percent


def _number(row, name):
    return float(row[name])


def _key(row):
    return (
        row["protocol"], int(row["n"]), int(row["reconstruction_threshold"]),
        int(row.get("batch_size", 1)),
        float(row["network_latency_ms"]), float(row["network_jitter_ms"]),
        float(row.get("control_latency_ms", 0)), float(row["slot_seconds"]),
    )


def _medians(rows):
    grouped = defaultdict(list)
    for row in rows:
        grouped[(_key(row), row["variant"])].append(row)
    result = {}
    for key, samples in grouped.items():
        result[key] = {
            "throughput": median(_number(row, "throughput_ops_per_second") for row in samples),
            "availability": median(_number(row, "availability_ratio") for row in samples),
            "latency_p95_ms": median(_number(row, "latency_p95_ms") for row in samples),
            "repetitions": len(samples),
            "refresh_count": median(
                _number(row, "refresh_count")
                for row in samples if row.get("refresh_count", "") != ""
            ) if any(row.get("refresh_count", "") != "" for row in samples) else 0,
            "refresh_seconds_total": median(
                _number(row, "refresh_seconds_total")
                for row in samples if row.get("refresh_seconds_total", "") != ""
            ) if any(row.get("refresh_seconds_total", "") != "" for row in samples) else 0,
            "refresh_seconds_max": median(
                _number(row, "refresh_seconds_max")
                for row in samples if row.get("refresh_seconds_max", "") != ""
            ) if any(row.get("refresh_seconds_max", "") != "" for row in samples) else 0,
        }
    return result


def _refresh_index(rows):
    grouped = defaultdict(list)
    for row in rows:
        if row.get("status") != "ok":
            continue
        target = row.get("target_protocol") or "*"
        grouped[(target, int(row["n"]), int(row["reconstruction_threshold"]))].append(row)
    return {
        key: {
            "seconds": median(_number(row, "elapsed_seconds") for row in samples),
            "interval": median(_number(row, "refresh_interval_seconds") for row in samples),
            "repetitions": len(samples),
        }
        for key, samples in grouped.items()
    }


def analyze(workload_rows, refresh_rows):
    online = _medians(workload_rows)
    refresh = _refresh_index(refresh_rows)
    output = []
    cells = sorted({key for key, _variant in online})
    for cell in cells:
        vanilla = online.get((cell, "vanilla"))
        groundhog = online.get((cell, "groundhog"))
        if not vanilla:
            continue
        (protocol, n, threshold, batch_size, latency, jitter,
         control_latency, slot) = cell
        refresh_data = (refresh.get((protocol, n, threshold)) or
                        refresh.get(("*", n, threshold)))
        for variant in ("groundhog", "hbpopmole-online", "hbpopmole-full"):
            sample = online.get((cell, variant))
            if not sample:
                continue
            row = {
                "protocol": protocol, "variant": variant, "n": n,
                "reconstruction_threshold": threshold,
                "batch_size": batch_size,
                "network_latency_ms": latency, "network_jitter_ms": jitter,
                "control_latency_ms": control_latency,
                "slot_seconds": slot,
                "vanilla_throughput": vanilla["throughput"],
                "variant_online_throughput": sample["throughput"],
                "online_overhead_vs_vanilla_percent": overhead_percent(
                    sample["throughput"], vanilla["throughput"]),
                "availability_ratio": sample["availability"],
                "latency_p95_ms": sample["latency_p95_ms"],
                "online_repetitions": sample["repetitions"],
                "measured_refresh_count": sample["refresh_count"],
                "measured_refresh_seconds_total": sample["refresh_seconds_total"],
                "measured_refresh_seconds_max": sample["refresh_seconds_max"],
                "framework_overhead_vs_groundhog_percent": "",
                "refresh_seconds": "", "refresh_interval_seconds": "",
                "refresh_repetitions": "", "refresh_feasible": "",
                "estimated_blocking_throughput": "",
                "estimated_blocking_overhead_vs_vanilla_percent": "",
            }
            if variant in ("hbpopmole-online", "hbpopmole-full") and groundhog:
                row["framework_overhead_vs_groundhog_percent"] = overhead_percent(
                    sample["throughput"], groundhog["throughput"])
                if variant == "hbpopmole-online" and refresh_data:
                    full = deadline_amortized_throughput(
                        sample["throughput"], refresh_data["seconds"],
                        refresh_data["interval"])
                    row.update({
                        "refresh_seconds": refresh_data["seconds"],
                        "refresh_interval_seconds": refresh_data["interval"],
                        "refresh_repetitions": refresh_data["repetitions"],
                        "refresh_feasible": refresh_data["seconds"] < refresh_data["interval"],
                        "estimated_blocking_throughput": full,
                        "estimated_blocking_overhead_vs_vanilla_percent": overhead_percent(
                            full, vanilla["throughput"]),
                    })
            output.append(row)
    return output


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workload", type=Path, required=True)
    parser.add_argument("--refresh", type=Path,
                        help="optional separate refresh CSV for an explicitly labelled estimate")
    parser.add_argument("--output", type=Path,
                        default=Path("results/availability/summary.csv"))
    args = parser.parse_args()
    with args.workload.open(newline="", encoding="utf-8-sig") as source:
        workload_rows = list(csv.DictReader(source))
    refresh_rows = []
    if args.refresh:
        with args.refresh.open(newline="", encoding="utf-8-sig") as source:
            refresh_rows = list(csv.DictReader(source))
    rows = analyze(workload_rows, refresh_rows)
    if not rows:
        raise SystemExit("no matching workload rows")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8-sig") as output:
        writer = csv.DictWriter(output, fieldnames=tuple(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"CSV: {args.output.resolve()}")


if __name__ == "__main__":
    main()
