"""Correctness gates for the Algorithms 1--4 experiment executor."""

import pytest

from experiments.high_threshold import (
    high_threshold_parameters, structural_row,
)


@pytest.mark.parametrize("n,expected", [(4, (1, 2)), (10, (3, 6)), (19, (6, 12))])
def test_long_live_high_threshold_parameters(n, expected):
    assert high_threshold_parameters(n) == expected


def test_non_3t_plus_1_parameter_is_rejected():
    with pytest.raises(ValueError):
        high_threshold_parameters(5)


def test_packed_recovery_is_smaller_than_unpacked():
    row = structural_row(10, 1000)
    assert row["packed_recovery_polynomials"] < row["naive_recovery_polynomials"]


def test_acss_algorithms_1_and_2_end_to_end():
    pytest.importorskip("pypairing")
    pytest.importorskip("honeybadgermpc.ntl._hbmpc_ntl_helpers")
    from experiments.high_threshold import run_acss
    result = run_acss(4, 4)
    assert result.protocol == "hbPopMole-ACSS"
    assert result.logical_bytes > 0


def test_dcacss_and_dpss_algorithms_3_and_4_end_to_end():
    pytest.importorskip("pypairing")
    pytest.importorskip("honeybadgermpc.ntl._hbmpc_ntl_helpers")
    from experiments.high_threshold import run_dpss
    result = run_dpss(4, 2)
    assert result.protocol == "hbDPSS"
    assert result.logical_bytes > 0

