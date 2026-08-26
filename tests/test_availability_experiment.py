import pytest

from experiments.availability import (
    application_secret_count, attack_time_seconds,
    deadline_amortized_throughput, experiment_plan,
    make_cell, overhead_percent,
)
from experiments.high_threshold import validate_parameters
from experiments.availability_workload import (
    _combine_bls, _combine_dise, _dise_share, _prepare_material,
    groundhog_permutation, reboot_group_size,
)
from experiments.analyze_availability import analyze
from experiments.run_availability_workload import variant_order


def test_groundhog_attack_time_example():
    assert attack_time_seconds(12, 6, 30) == 30


def test_plan_covers_requested_matrix():
    plan = experiment_plan()
    assert len(plan) == 2 * sum(n - 2 for n in (4, 8, 12, 16, 18))
    assert make_cell("bls", 18, 17).groundhog_paper_cell
    assert make_cell("dise", 18, 17).groundhog_paper_cell is False


def test_fixed_async_fault_budget_excludes_extreme_thresholds():
    low = make_cell("bls", 18, 2)
    high = make_cell("bls", 18, 17)
    middle = make_cell("bls", 18, 9)
    assert not low.fixed_fault_valid
    assert not high.fixed_fault_valid
    assert middle.fixed_fault_valid
    assert high.adaptive_fault_threshold == 1
    assert high.adaptive_fault_valid


def test_overhead_and_deadline_amortization():
    assert overhead_percent(93, 100) == pytest.approx(7)
    assert deadline_amortized_throughput(100, 3, 30) == pytest.approx(90)
    assert deadline_amortized_throughput(100, 30, 30) == 0


def test_explicit_hbdpss_parameters():
    assert validate_parameters(8, 2, 5) == (2, 5)
    with pytest.raises(ValueError):
        validate_parameters(8, 2, 6)


def test_application_batch_maps_to_actual_hbdpss_secret_count():
    assert application_secret_count("bls", 4, 2, 10) == 10
    assert application_secret_count("dise", 4, 2, 10) == 40
    assert application_secret_count("dise", 4, 3, 10) == 60


def test_groundhog_schedule_is_a_permutation_and_preserves_quorum():
    for n in (4, 8, 12, 16, 18):
        assert sorted(groundhog_permutation(n)) == list(range(n))
        for threshold in range(2, n):
            assert reboot_group_size(n, threshold) <= n - threshold


def test_analysis_separates_online_and_refresh_overhead():
    common = {
        "protocol": "bls", "n": "4", "reconstruction_threshold": "2",
        "network_latency_ms": "0", "network_jitter_ms": "0",
        "slot_seconds": "30", "availability_ratio": "1",
        "latency_p95_ms": "1",
    }
    workload = [
        {**common, "variant": "vanilla", "throughput_ops_per_second": "100"},
        {**common, "variant": "groundhog", "throughput_ops_per_second": "95"},
        {**common, "variant": "hbpopmole-online", "throughput_ops_per_second": "90"},
    ]
    refresh = [{
        "target_protocol": "bls", "n": "4", "reconstruction_threshold": "2",
        "status": "ok", "elapsed_seconds": "3", "refresh_interval_seconds": "30",
    }]
    rows = analyze(workload, refresh)
    hb = next(row for row in rows if row["variant"] == "hbpopmole-online")
    assert hb["framework_overhead_vs_groundhog_percent"] == pytest.approx(100 * (1 - 90 / 95))
    assert hb["estimated_blocking_throughput"] == pytest.approx(81)
    assert hb["estimated_blocking_overhead_vs_vanilla_percent"] == pytest.approx(19)


def test_latin_variant_order_rotates_measurement_position():
    variants = ("vanilla", "groundhog", "hbpopmole-online")
    orders = [variant_order(variants, repetition, "latin") for repetition in range(3)]
    assert [order[0] for order in orders] == list(variants)
    assert variant_order(variants, 2, "fixed") == variants


@pytest.mark.parametrize("n,threshold", [(4, 2), (4, 3), (8, 7)])
def test_any_threshold_coalition_completes_dise(n, threshold):
    import itertools

    expected, materials = _prepare_material("dise", n, threshold, seed=7)
    message = (42).to_bytes(16, "big")
    # Check every coalition at n=4 and representative edge coalitions at n=8.
    coalitions = list(itertools.combinations(range(n), threshold))
    if n > 4:
        coalitions = (coalitions[0], coalitions[len(coalitions) // 2], coalitions[-1])
    for coalition in coalitions:
        shares = {
            node: _dise_share(node, message, *materials[node][0])
            for node in coalition
        }
        assert len(_combine_dise(expected, shares)) == 16


def test_bls_backend_uses_hbdpss_field_and_verifies_threshold_signature():
    from honeybadgermpc.betterpairing import G1, ZR

    public_key, private_shares = _prepare_material("bls", 4, 3, seed=11)
    message = b"availability-test"
    shares = {
        node: G1.hash(message) ** ZR(private_shares[node][0])
        for node in (0, 2, 3)
    }
    assert _combine_bls(public_key, message, shares) is not None


def test_refreshed_hbdpss_shares_produce_the_same_bls_public_key():
    from honeybadgermpc.betterpairing import G1, G2, ZR
    from experiments.dpss_refresh_session import HbDPSSRefreshSession

    secret = ZR.random(12345)
    session = HbDPSSRefreshSession(
        n=4, fault_threshold=1, degree=2,
        secrets=(int(secret),), seed=19,
    )
    refreshed = session.refresh()
    generator = G2.hash(b"hbpopmole-bls-generator-v1")
    public_key = (generator, generator ** secret)
    message = b"post-refresh-signature"
    selected = (0, 1, 3)
    shares = {
        node: G1.hash(message) ** ZR(refreshed.node_shares[node][0])
        for node in selected
    }
    assert _combine_bls(
        public_key, message, shares, refreshed.receiver_ids
    ) is not None
