"""CLI for the same-machine BLS/DiSE availability workload."""

import argparse
import csv
import json
import sys
from pathlib import Path

from experiments.availability_workload import run_workload


def _items(value, cast=str):
    return tuple(cast(item) for item in value.split(",") if item)


def variant_order(variants, repetition, policy):
    variants = tuple(variants)
    if policy == "fixed" or not variants:
        return variants
    offset = repetition % len(variants)
    return variants[offset:] + variants[:offset]


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--protocols", default="bls,dise")
    parser.add_argument("--variants", default="vanilla,groundhog,hbpopmole-online")
    parser.add_argument("--variant-order", choices=("latin", "fixed"), default="latin",
                        help="rotate the first/second/third position across repetitions")
    parser.add_argument("--nodes", default="4")
    parser.add_argument("--thresholds", default="2")
    parser.add_argument("--duration", type=float, default=3.0)
    parser.add_argument("--slot-seconds", type=float, default=1.0)
    parser.add_argument("--latency-ms", type=float, default=0.0)
    parser.add_argument("--jitter-ms", type=float, default=0.0)
    parser.add_argument("--control-latency-ms", type=float, default=0.0,
                        help="one-way delay for liveness/control-plane observations")
    parser.add_argument("--operation-timeout", type=float,
                        help="client accounting deadline; not a protocol timeout")
    parser.add_argument("--batch-size", type=int, default=1,
                        help="number of independent application keys")
    parser.add_argument("--refresh-f", type=int,
                        help="hbDPSS asynchronous fault threshold")
    parser.add_argument("--refresh-interval", type=float,
                        help="seconds between hbDPSS epochs; default max(r,a)")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--output", type=Path,
                        default=Path("results/availability/workload-smoke.csv"))
    return parser.parse_args()


def main():
    args = parse_args()
    # Older hbMPC images parse their own CLI as an import side effect when the
    # BLS module is first loaded.  Our arguments are already captured.
    sys.argv[:] = sys.argv[:1]
    rows = []
    variants = _items(args.variants)
    for protocol in _items(args.protocols):
        for n in _items(args.nodes, int):
            thresholds = range(2, n) if args.thresholds == "all" else _items(args.thresholds, int)
            for threshold in thresholds:
                for repetition in range(args.repeat):
                    for variant in variant_order(variants, repetition, args.variant_order):
                        result = run_workload(
                            protocol, variant, n, threshold,
                            duration_seconds=args.duration,
                            slot_seconds=args.slot_seconds,
                            latency_ms=args.latency_ms,
                            jitter_ms=args.jitter_ms,
                            control_latency_ms=args.control_latency_ms,
                            operation_timeout_seconds=args.operation_timeout,
                            batch_size=args.batch_size,
                            refresh_fault_threshold=args.refresh_f,
                            refresh_interval_seconds=args.refresh_interval,
                            seed=args.seed + repetition,
                        )
                        row = {**result.as_row(), "repetition": repetition}
                        rows.append(row)
                        print(json.dumps(row, ensure_ascii=False), flush=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8-sig") as output:
        writer = csv.DictWriter(output, fieldnames=tuple(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"CSV: {args.output.resolve()}")


if __name__ == "__main__":
    main()
