"""CLI for reproducible high-threshold ACSS/DPSS experiments."""

import argparse
import csv
import json
import platform
import sys
from pathlib import Path

from experiments.high_threshold import run_acss, run_dpss


LONG_LIVE_DPSS_SECONDS = {
    (4, "fault-free"): 3172.75,
    (4, "t-crash"): 2456.61,
    (10, "fault-free"): 7687.48,
    (10, "t-crash"): 5703.75,
    (19, "fault-free"): 14557.51,
    (19, "t-crash"): 10366.71,
}


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--protocol", choices=("acss", "dpss", "all"), default="all")
    parser.add_argument("--n", type=int, nargs="+", default=[4, 10, 19])
    parser.add_argument("--batch-size", type=int, default=1000)
    parser.add_argument("--fault-case", choices=("fault-free", "t-crash"), default="fault-free")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--output", type=Path, default=Path("results/high_threshold.csv"))
    return parser.parse_args()


def main():
    args = parse_args()
    runners = []
    if args.protocol in ("acss", "all"):
        runners.append(run_acss)
    if args.protocol in ("dpss", "all"):
        runners.append(run_dpss)
    rows = []
    for n in args.n:
        for runner in runners:
            for repetition in range(args.repeat):
                result = runner(n, args.batch_size, args.fault_case)
                row = result.as_row()
                row.update({
                    "repetition": repetition,
                    "python": sys.version.split()[0],
                    "platform": platform.platform(),
                    "long_live_seconds": None,
                    "speedup_vs_long_live": None,
                })
                # Long Live Table 3 reports DPSS only for B=1000.  Do not
                # attach that baseline to exploratory runs at other batches.
                if result.protocol == "hbDPSS" and args.batch_size == 1000:
                    baseline = LONG_LIVE_DPSS_SECONDS.get((n, args.fault_case))
                    row["long_live_seconds"] = baseline
                    if baseline is not None:
                        row["speedup_vs_long_live"] = baseline / result.elapsed_seconds
                rows.append(row)
                print(json.dumps(row, ensure_ascii=False, default=str), flush=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8-sig") as output:
        writer = csv.DictWriter(output, fieldnames=tuple(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"CSV: {args.output.resolve()}")


if __name__ == "__main__":
    main()
