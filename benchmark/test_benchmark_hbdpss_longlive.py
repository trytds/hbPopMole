"""hbDPSS experiments matching Long Live Sections 6.2 and 6.3.

This file benchmarks *our hbDPSS implementation*.  Published Long Live times
are included only as reference columns; no Long Live code is executed here.

Table 3 reproduction:
    python -m pytest -m longlive_comparison \
      benchmark/test_benchmark_hbdpss_longlive.py -k table3 -s

Network considerations:
    python -m pytest -m longlive_comparison \
      benchmark/test_benchmark_hbdpss_longlive.py -k network -s

Set HBDPSS_COMPARISON_CSV to append machine-readable result rows.
"""

import asyncio
import csv
import os
import time
from pathlib import Path

import pytest

from benchmark.longlive_comparison import (
    ComparisonScenario, long_live_table3_scenarios, measure_scenario,
)


# Long Live Table 3, high-threshold column: no crashes / t crashes.
LONG_LIVE_PUBLISHED_SECONDS = {
    (4, "fault-free"): 3172.75,
    (4, "t-crash"): 2456.61,
    (10, "fault-free"): 7687.48,
    (10, "t-crash"): 5703.75,
    (19, "fault-free"): 14557.51,
    (19, "t-crash"): 10366.71,
    (31, "fault-free"): None,
    (31, "t-crash"): None,
}


class _BenchmarkRecorder:
    """Small pytest-benchmark-compatible recorder with no plugin dependency."""

    def __init__(self):
        self.extra_info = {}
        self.elapsed_seconds = None

    def pedantic(self, function, rounds=1, iterations=1):
        result = None
        started = time.perf_counter()
        for _ in range(rounds):
            for _ in range(iterations):
                result = function()
        self.elapsed_seconds = time.perf_counter() - started
        return result


@pytest.fixture
def hbdpss_benchmark():
    """Local timing fixture; works with or without pytest-benchmark installed."""
    return _BenchmarkRecorder()


def _native_dependencies():
    """Load native crypto only when an actual protocol benchmark is run."""
    pypairing = pytest.importorskip("pypairing")
    pytest.importorskip("honeybadgermpc.ntl._hbmpc_ntl_helpers")
    return pypairing


def _append_csv(row):
    destination = os.environ.get("HBDPSS_COMPARISON_CSV")
    if not destination:
        return
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    exists = path.exists()
    with path.open("a", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=tuple(row))
        if not exists:
            writer.writeheader()
        writer.writerow(row)


async def _run_hbdpss(router, scenario):
    """Run hbDPSS and verify all B refreshed secrets before returning.

    This adapter uses the public ``HbDPSS.dpss`` network entry.  It refuses to
    benchmark the inherited legacy path: only an end-to-end implementation of
    paper Algorithms 1--4 may produce comparison rows.
    """
    pypairing = _native_dependencies()
    from honeybadgermpc.hbdpss import HbDPSS
    from honeybadgermpc.poly_commit_log import PolyCommitLog
    from honeybadgermpc.polynomial import polynomials_over

    if HbDPSS.NETWORK_IMPLEMENTATION != "paper-algorithms-1-4":
        pytest.skip(
            "HbDPSS.dpss is still the legacy compatibility transport; "
            "publishing its timing as Algorithms 1--4 would be invalid"
        )

    G1, ZR = pypairing.G1, pypairing.ZR
    n, t, degree, batch_size = (
        scenario.n, scenario.t, scenario.degree, scenario.batch_size
    )
    old_ids = tuple(range(n))
    new_ids = tuple(range(n, 2 * n))
    crashed_old = set(old_ids[-scenario.crashed_old:]) if scenario.crashed_old else set()
    crashed_new = set(new_ids[-scenario.crashed_new:]) if scenario.crashed_new else set()
    active_old = [party for party in old_ids if party not in crashed_old]
    active_new = [party for party in new_ids if party not in crashed_new]
    if len(active_new) < degree + 1:
        raise ValueError("not enough surviving new parties to verify degree-d output")

    g, h = G1.rand(), G1.rand()
    private_keys = {party: ZR.rand() for party in old_ids + new_ids}
    public_keys = {party: g ** private_keys[party] for party in old_ids + new_ids}
    old_committee = {"ids": list(old_ids), "t": t, "degree": degree}
    new_committee = {"ids": list(new_ids), "t": t, "degree": degree}

    poly = polynomials_over(ZR)
    secrets = [ZR.random() for _ in range(batch_size)]
    secrets_hat = [ZR.random() for _ in range(batch_size)]
    secret_polys = [poly.random(degree, secret) for secret in secrets]
    secret_polys_hat = [poly.random(degree, secret) for secret in secrets_hat]
    old_shares = {
        party: [sharing(party + 1) for sharing in secret_polys]
        for party in old_ids
    }
    old_shares_hat = {
        party: [sharing(party + 1) for sharing in secret_polys_hat]
        for party in old_ids
    }

    instances, tasks, new_instances = [], [], []
    for party in active_old + active_new:
        instance = HbDPSS(
            public_keys, private_keys[party], g, h,
            old_committee, new_committee, party, G1, ZR,
            router.send_for(party), router.recv_for(party),
            PolyCommitLog(degree_max=degree),
        )
        instances.append(instance)
        if party in old_ids:
            coroutine = instance.dpss(
                0, values=(old_shares[party], old_shares_hat[party])
            )
        else:
            new_instances.append((party, instance))
            coroutine = instance.dpss(0)
        tasks.append(asyncio.create_task(coroutine))

    try:
        # Long Live's experiments run to completion without a timeout.  The
        # optional guard prevents a faulty benchmark from hanging CI forever.
        timeout = float(os.environ.get("HBDPSS_BENCHMARK_TIMEOUT", "21600"))
        outputs = await asyncio.wait_for(asyncio.gather(*[
            instance.output_queue.get() for _, instance in new_instances
        ]), timeout=timeout)

        output_by_party = {
            party: output for (party, _), output in zip(new_instances, outputs)
        }
        verification_parties = active_new[:degree + 1]
        for secret_index, expected in enumerate(secrets):
            points = [
                (ZR(party + 1), output_by_party[party][1][secret_index])
                for party in verification_parties
            ]
            assert poly.interpolate_at(points, ZR(0)) == expected
        for secret_index, expected in enumerate(secrets_hat):
            points = [
                (ZR(party + 1), output_by_party[party][2][secret_index])
                for party in verification_parties
            ]
            assert poly.interpolate_at(points, ZR(0)) == expected
        return batch_size
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for instance in instances:
            instance.subscribe_recv_task.cancel()


TABLE3_SCENARIOS = long_live_table3_scenarios(
    "hbDPSS", high_threshold=True, batch_size=1000
)


@pytest.mark.longlive_comparison
@pytest.mark.parametrize(
    "scenario",
    TABLE3_SCENARIOS,
    ids=lambda item: f"n{item.n}-{item.fault_case}",
)
def test_hbdpss_table3(scenario, hbdpss_benchmark):
    """Our hbDPSS result corresponding to Long Live Section 6.3 Table 3."""
    result_holder = {}

    def run_once():
        result = asyncio.run(measure_scenario(scenario, _run_hbdpss))
        result_holder["result"] = result
        return result

    hbdpss_benchmark.pedantic(run_once, rounds=1, iterations=1)
    result = result_holder["result"]
    published = LONG_LIVE_PUBLISHED_SECONDS[(scenario.n, scenario.fault_case)]
    row = result.as_row()
    row["long_live_published_seconds"] = published
    row["speedup_vs_published"] = (
        published / result.elapsed_seconds if published is not None else None
    )
    hbdpss_benchmark.extra_info.update(row)
    _append_csv(row)


NETWORK_SCENARIOS = tuple(
    ComparisonScenario(
        "hbDPSS", n=10, t=3, degree=6, batch_size=batch_size,
        one_way_latency_ms=rtt_ms / 2, bandwidth_mbps=27.06,
    )
    for batch_size in (10, 100, 1000)
    for rtt_ms in (0, 100, 200, 400)
)


@pytest.mark.longlive_comparison
@pytest.mark.parametrize(
    "scenario",
    NETWORK_SCENARIOS,
    ids=lambda item: f"B{item.batch_size}-rtt{2*item.one_way_latency_ms:g}",
)
def test_hbdpss_network_considerations(scenario, hbdpss_benchmark):
    """Our hbDPSS experiment corresponding to Long Live Section 6.2."""
    result_holder = {}

    def run_once():
        result = asyncio.run(measure_scenario(scenario, _run_hbdpss))
        result_holder["result"] = result
        return result

    hbdpss_benchmark.pedantic(run_once, rounds=1, iterations=1)
    result = result_holder["result"]
    row = result.as_row()
    hbdpss_benchmark.extra_info.update(row)
    _append_csv(row)
