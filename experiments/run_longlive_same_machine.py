"""Single-shot timing wrapper for the published Long Live implementation.

Run this file inside the authors' ``dpss`` Docker image.  It reproduces the
fault-free and t-crash paths in ``benchmark/test_benchmark_dpss_ped_batch.py``
but replaces pytest-benchmark with one explicit ``perf_counter`` interval,
avoiding its costly calibration reruns for multi-minute executions.
"""

import argparse
import asyncio
import json
import platform
import sys
from pathlib import Path
from pickle import dumps
from time import perf_counter

# The historical dpss package parses process arguments when imported outside
# pytest.  Preserve our arguments while importing it with an empty argv.
_argv = sys.argv
sys.argv = [sys.argv[0]]
from dpss.dpss_ped_batch import DPSS_PED_BATCH
from dpss.polynomial import polynomials_over
from dpss.router import SimpleRouter
from dpss.utils.misc import print_exception_callback
import phe
from pypairing import Curve25519G as G1, Curve25519ZR as ZR
sys.argv = _argv


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--n", type=int, default=4)
    parser.add_argument("--batch-size", type=int, required=True)
    parser.add_argument(
        "--fault-case", choices=("fault-free", "t-crash"),
        default="fault-free",
    )
    parser.add_argument("--output", type=Path, required=True)
    return parser.parse_args()


def make_router(n):
    router = SimpleRouter(n)
    return router.sends, router.recvs, router.broadcasts


def prepare_inputs(n, t, degree, batch_size):
    ids = list(range(2 * n))
    g, h = G1.rand(), G1.rand()
    keypairs = [phe.paillier.generate_paillier_keypair() for _ in ids]
    public_keys = {party: keypairs[party][0] for party in ids}
    private_keys = {party: keypairs[party][1] for party in ids}

    secrets = [ZR.random() for _ in range(batch_size)]
    secrets_hat = [ZR.random() for _ in range(batch_size)]
    polynomial = polynomials_over(ZR)
    polynomials = [polynomial.random(degree, secret) for secret in secrets]
    polynomials_hat = [
        polynomial.random(degree, secret) for secret in secrets_hat
    ]
    old_ids = list(range(n))
    shares = [[phi(party + 1) for phi in polynomials] for party in old_ids]
    shares_hat = [
        [phi(party + 1) for phi in polynomials_hat] for party in old_ids
    ]
    commitments = [
        [
            g ** phi(party + 1) * h ** phi_hat(party + 1)
            for party in [-1] + old_ids
        ]
        for phi, phi_hat in zip(polynomials, polynomials_hat)
    ]
    return g, h, public_keys, private_keys, shares, shares_hat, commitments


async def transfer_once(
    n, t, degree, g, h, public_keys, private_keys,
    shares, shares_hat, commitments, fault_case,
):
    old_committee = {"ids": list(range(n)), "t": t, "degree": degree}
    new_committee = {
        "ids": list(range(n, 2 * n)), "t": t, "degree": degree,
    }
    all_ids = old_committee["ids"] + new_committee["ids"]
    if fault_case == "fault-free":
        participants = all_ids
    elif fault_case == "t-crash":
        # Match the authors' test_benchmark_dpss_t_faults: the last t
        # members of each committee crash before the protocol begins.
        participants = (
            old_committee["ids"][:-t] + new_committee["ids"][:-t]
        )
    else:
        raise ValueError("unknown fault case")
    sends, recvs, _ = make_router(len(all_ids))
    instances, tasks, receivers = [], [], []
    for party in participants:
        instance = DPSS_PED_BATCH(
            public_keys, private_keys[party], g, h,
            old_committee, new_committee, party, G1, ZR,
            sends[party], recvs[party],
        )
        instances.append(instance)
        if party in old_committee["ids"]:
            task = asyncio.create_task(instance.dpss(
                0,
                values=(shares[party], shares_hat[party]),
                comms=commitments,
            ))
        else:
            receivers.append(instance)
            task = asyncio.create_task(instance.dpss(0))
        task.add_done_callback(print_exception_callback)
        tasks.append(task)

    outputs = await asyncio.gather(
        *[receiver.output_queue.get() for receiver in receivers]
    )
    expected_outputs = n if fault_case == "fault-free" else n - t
    if len(outputs) != expected_outputs:
        raise AssertionError("not every live new-committee member produced output")

    # Cleanup is deliberately outside the measured result in ``main``.
    for task in tasks:
        if not task.done():
            task.cancel()
    for instance in instances:
        if not instance.subscribe_recv_task.done():
            instance.subscribe_recv_task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    return len(outputs)


def main():
    args = parse_args()
    t = (args.n - 1) // 3
    if args.n != 3 * t + 1:
        raise ValueError("n must equal 3t+1")
    degree = args.n - t - 1

    setup_started = perf_counter()
    prepared = prepare_inputs(args.n, t, degree, args.batch_size)
    setup_seconds = perf_counter() - setup_started

    loop = asyncio.get_event_loop()
    started = perf_counter()
    output_count = loop.run_until_complete(transfer_once(
        args.n, t, degree, *prepared, args.fault_case,
    ))
    elapsed_seconds = perf_counter() - started
    row = {
        "protocol": "Long Live high-threshold DPSS",
        "n": args.n,
        "t": t,
        "degree": degree,
        "batch_size": args.batch_size,
        "fault_case": args.fault_case,
        "elapsed_seconds": elapsed_seconds,
        "setup_seconds": setup_seconds,
        "secrets_per_second": args.batch_size / elapsed_seconds,
        "output_count": output_count,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as output:
        json.dump(row, output, ensure_ascii=False, indent=2)
        output.write("\n")
    print(json.dumps(row, ensure_ascii=False), flush=True)
    print("JSON: {}".format(args.output.resolve()), flush=True)


if __name__ == "__main__":
    main()
