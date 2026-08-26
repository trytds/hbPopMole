"""Plan and execute hbDPSS refresh measurements for availability experiments."""

import argparse
import csv
import json
import sys
from pathlib import Path

from experiments.availability import experiment_plan
from experiments.high_threshold import run_dpss


PLAN_FIELDS = (
    "protocol", "n", "reconstruction_threshold", "sharing_degree",
    "fixed_fault_threshold", "fixed_fault_valid", "adaptive_fault_threshold",
    "adaptive_fault_valid", "slot_seconds", "attack_seconds",
    "refresh_interval_seconds", "groundhog_paper_cell",
)


def _int_list(value):
    return tuple(int(item) for item in value.split(",") if item)


def parse_args():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "refresh"):
        command = sub.add_parser(name)
        command.add_argument("--nodes", type=_int_list, default=(4, 8, 12, 16, 18))
        command.add_argument("--protocols", default="dise,bls")
        command.add_argument("--slot-seconds", type=float, default=30.0)
        command.add_argument("--output", type=Path)
    refresh = sub.choices["refresh"]
    refresh.add_argument("--batch-size", type=int, default=1,
                         help="number of independent threshold keys refreshed together")
    refresh.add_argument("--repeat", type=int, default=1)
    refresh.add_argument("--fault-policy", choices=("fixed", "adaptive"), default="fixed")
    refresh.add_argument("--include-invalid", action="store_true")
    return parser.parse_args()


def _cells(args):
    protocols = tuple(item for item in args.protocols.split(",") if item)
    return experiment_plan(args.nodes, protocols, args.slot_seconds)


def write_rows(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = []
    for row in rows:
        for field in row:
            if field not in fields:
                fields.append(field)
    with path.open("w", newline="", encoding="utf-8-sig") as output:
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def main():
    args = parse_args()
    sys.argv[:] = sys.argv[:1]
    cells = _cells(args)
    if args.command == "plan":
        rows = [cell.as_row() for cell in cells]
        output = args.output or Path("results/availability/plan.csv")
        write_rows(output, rows)
        print(f"CSV: {output.resolve()}")
        return

    rows = []
    for cell in cells:
        f = (cell.fixed_fault_threshold if args.fault_policy == "fixed"
             else cell.adaptive_fault_threshold)
        valid = (cell.fixed_fault_valid if args.fault_policy == "fixed"
                 else cell.adaptive_fault_valid)
        if not valid and not args.include_invalid:
            continue
        if not valid:
            rows.append({**cell.as_row(), "fault_policy": args.fault_policy,
                         "target_protocol": cell.protocol,
                         "batch_size": args.batch_size, "repetition": 0,
                         "status": "unsupported", "elapsed_seconds": "",
                         "logical_bytes": ""})
            continue
        for repetition in range(args.repeat):
            result = run_dpss(
                cell.n, args.batch_size, t=f,
                degree=cell.sharing_degree,
            )
            row = {**cell.as_row(), "target_protocol": cell.protocol,
                   "fault_policy": args.fault_policy,
                   "batch_size": args.batch_size, "repetition": repetition,
                   "status": "ok", **result.as_row()}
            rows.append(row)
            print(json.dumps(row, ensure_ascii=False), flush=True)
    if not rows:
        raise SystemExit("no valid refresh cells selected")
    output = args.output or Path("results/availability/refresh.csv")
    write_rows(output, rows)
    print(f"CSV: {output.resolve()}")


if __name__ == "__main__":
    main()
