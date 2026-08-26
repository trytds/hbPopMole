"""Fair comparison harness following Long Live Sections 6.1--6.3.

This module contains no protocol-specific code.  Both Long Live and hbDPSS
must use the same router, scenario, Python process, core count, serializer and
security parameters for a result to be placed in the same comparison table.
"""

import asyncio
from dataclasses import asdict, dataclass
from pickle import dumps
from time import perf_counter


LONG_LIVE_COMMITTEE_SIZES = (4, 10, 19, 31)
LONG_LIVE_BATCH_SIZE = 1000


@dataclass(frozen=True)
class ComparisonScenario:
    protocol: str
    n: int
    t: int
    degree: int
    batch_size: int = LONG_LIVE_BATCH_SIZE
    crashed_old: int = 0
    crashed_new: int = 0
    one_way_latency_ms: float = 0.0
    bandwidth_mbps: float = 0.0

    @property
    def fault_case(self):
        return "t-crash" if self.crashed_old or self.crashed_new else "fault-free"


@dataclass
class ComparisonResult:
    scenario: ComparisonScenario
    elapsed_seconds: float
    transmitted_bytes: int
    message_count: int
    completed_secrets: int

    @property
    def shares_per_second(self):
        return self.completed_secrets / self.elapsed_seconds

    @property
    def bytes_per_secret(self):
        return self.transmitted_bytes / self.completed_secrets

    def as_row(self):
        row = asdict(self.scenario)
        row.update({
            "fault_case": self.scenario.fault_case,
            "elapsed_seconds": self.elapsed_seconds,
            "transmitted_bytes": self.transmitted_bytes,
            "message_count": self.message_count,
            "completed_secrets": self.completed_secrets,
            "shares_per_second": self.shares_per_second,
            "bytes_per_secret": self.bytes_per_secret,
        })
        return row


class CountingDelayRouter:
    """Async router that counts actual serialized point-to-point traffic.

    Latency is one-way.  Bandwidth throttling is applied per message as
    serialization_size * 8 / bandwidth.  Crashed senders and destinations are
    dropped immediately, matching Long Live Section 6.3's crash model.
    """

    def __init__(self, party_ids, crashed=(), one_way_latency_ms=0.0,
                 bandwidth_mbps=0.0, serializer=dumps):
        self.party_ids = tuple(party_ids)
        self.crashed = set(crashed)
        self.latency = one_way_latency_ms / 1000.0
        self.bandwidth_bps = bandwidth_mbps * 1_000_000
        self.serializer = serializer
        self.queues = {party: asyncio.Queue() for party in self.party_ids}
        self.transmitted_bytes = 0
        self.message_count = 0
        self.bytes_by_sender = {party: 0 for party in self.party_ids}
        self.messages_by_sender = {party: 0 for party in self.party_ids}

    def send_for(self, sender):
        def send(destination, message):
            if sender in self.crashed or destination in self.crashed:
                return
            payload_size = len(self.serializer(message, protocol=5))
            self.transmitted_bytes += payload_size
            self.message_count += 1
            self.bytes_by_sender[sender] += payload_size
            self.messages_by_sender[sender] += 1
            serialization_delay = (
                payload_size * 8 / self.bandwidth_bps
                if self.bandwidth_bps else 0.0
            )
            delay = self.latency + serialization_delay
            loop = asyncio.get_running_loop()
            loop.call_later(
                delay, self.queues[destination].put_nowait,
                (sender, message),
            )
        return send

    def recv_for(self, party):
        return self.queues[party].get


def long_live_table3_scenarios(protocol, high_threshold=True, batch_size=1000):
    """Generate the exact committee/crash matrix used by Long Live Table 3."""
    scenarios = []
    for n in LONG_LIVE_COMMITTEE_SIZES:
        t = (n - 1) // 3
        degree = 2 * t if high_threshold else t
        for crashed in (0, t):
            scenarios.append(ComparisonScenario(
                protocol=protocol, n=n, t=t, degree=degree,
                batch_size=batch_size, crashed_old=crashed,
                crashed_new=crashed,
            ))
    return tuple(scenarios)


def wan_scenarios(protocol, n=10, batch_sizes=(1, 10, 100, 1000)):
    """Section 6.2 extension: batch/latency matrix up to 400 ms RTT."""
    t = (n - 1) // 3
    degree = 2 * t
    scenarios = []
    for batch_size in batch_sizes:
        for rtt_ms in (0, 50, 100, 200, 400):
            scenarios.append(ComparisonScenario(
                protocol, n, t, degree, batch_size=batch_size,
                one_way_latency_ms=rtt_ms / 2,
                bandwidth_mbps=27.06,
            ))
    return tuple(scenarios)


async def measure_scenario(scenario, run_protocol):
    """Measure one protocol callback and return comparison-ready metrics.

    ``run_protocol(router, scenario)`` must complete only after all surviving
    new-committee outputs have been collected and verified.
    """
    old_ids = tuple(range(scenario.n))
    new_ids = tuple(range(scenario.n, 2 * scenario.n))
    crashed = (
        set(old_ids[-scenario.crashed_old:]) if scenario.crashed_old else set()
    ) | (
        set(new_ids[-scenario.crashed_new:]) if scenario.crashed_new else set()
    )
    router = CountingDelayRouter(
        old_ids + new_ids, crashed=crashed,
        one_way_latency_ms=scenario.one_way_latency_ms,
        bandwidth_mbps=scenario.bandwidth_mbps,
    )
    started = perf_counter()
    completed = await run_protocol(router, scenario)
    elapsed = perf_counter() - started
    if completed != scenario.batch_size:
        raise AssertionError("protocol did not verify the full secret batch")
    return ComparisonResult(
        scenario, elapsed, router.transmitted_bytes,
        router.message_count, completed,
    )


__all__ = [
    "ComparisonResult", "ComparisonScenario", "CountingDelayRouter",
    "long_live_table3_scenarios", "measure_scenario", "wan_scenarios",
]
