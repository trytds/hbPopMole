"""Self-tests for the Long Live comparison harness (not protocol results)."""

import asyncio

from benchmark.longlive_comparison import (
    CountingDelayRouter, long_live_table3_scenarios, wan_scenarios,
)


def test_table3_matrix_matches_long_live_section_6_3():
    scenarios = long_live_table3_scenarios("hbDPSS")
    assert len(scenarios) == 8
    assert {scenario.n for scenario in scenarios} == {4, 10, 19, 31}
    assert {scenario.batch_size for scenario in scenarios} == {1000}
    assert {scenario.fault_case for scenario in scenarios} == {
        "fault-free", "t-crash",
    }


def test_wan_matrix_covers_section_6_2_rtt_range():
    scenarios = wan_scenarios("hbDPSS")
    assert {2 * scenario.one_way_latency_ms for scenario in scenarios} == {
        0, 50, 100, 200, 400,
    }
    assert {scenario.bandwidth_mbps for scenario in scenarios} == {27.06}


def test_counting_router_counts_serialized_point_to_point_bytes():
    async def run():
        router = CountingDelayRouter((0, 1))
        message = ("TEST", [1, 2, 3])
        router.send_for(0)(1, message)
        sender, received = await router.recv_for(1)()
        assert sender == 0 and received == message
        assert router.transmitted_bytes > 0
        assert router.message_count == 1
        assert router.bytes_by_sender[0] == router.transmitted_bytes
    asyncio.run(run())
