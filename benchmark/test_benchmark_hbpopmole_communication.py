"""Communication-complexity tests for paper Algorithms 1--4.

Run with:
    pytest -q benchmark/test_benchmark_hbpopmole_communication.py -s

The structural tests do not time cryptography.  The measured-byte tests should
be enabled in an environment with the repository's pypairing/NTL extensions.
"""

from math import ceil

from pytest import mark

from honeybadgermpc.communication_cost import theoretical_counts


def _build_acss_state(n, t, degree, batch_size):
    """Construct Algorithm 1 state without starting the legacy network tasks."""
    pypairing = __import__("pypairing")
    from honeybadgermpc.hbpopmole_acss import HbPopMoleACSS
    from honeybadgermpc.poly_commit_log import HbPolyCommit
    from honeybadgermpc.polynomial import polynomials_over

    ZR, G1 = pypairing.ZR, pypairing.G1
    acss = object.__new__(HbPopMoleACSS)
    acss.t, acss.degree = t, degree
    acss.receiver_ids = tuple(range(n))
    acss.field, acss.poly = ZR, polynomials_over(ZR)
    acss.g, acss.h, acss.G1 = G1.rand(), G1.rand(), G1
    acss.poly_commit = HbPolyCommit(degree_max=degree)
    values = (
        [ZR.random() for _ in range(batch_size)],
        [ZR.random() for _ in range(batch_size)],
    )
    return acss, acss.prepare_dealer_state("communication-benchmark", values)


@mark.parametrize("n", [4, 10, 22, 46])
def test_algorithm_1_packing_reduces_recovery_polynomials(n):
    """Algorithm 1 Lines 1,5--6 packs t+1 shares in each Q polynomial."""
    t = (n - 1) // 3
    degree = 2 * t
    batch_size = 16 * n
    result = theoretical_counts(n, t, degree, batch_size)
    assert result["packed_recovery_polynomials"] == (
        n * ceil(batch_size / (t + 1))
    )
    assert result["packed_recovery_polynomials"] < (
        result["naive_recovery_polynomials"]
    )


@mark.parametrize("n", [4, 10, 22, 46])
def test_acss_amortization_at_linear_batch(n):
    """For B=Theta(n), fixed overhead n^2 log n amortizes to n log n."""
    t = (n - 1) // 3
    degree = 2 * t
    small = theoretical_counts(n, t, degree, n)
    large = theoretical_counts(n, t, degree, 16 * n)
    # Increasing B suppresses the fixed n^2 log n term per secret.
    assert large["acss_units_per_secret"] < small["acss_units_per_secret"]


@mark.parametrize("n", [4, 10, 22, 46])
def test_hbdpss_amortization_at_quadratic_batch(n):
    """For B=Theta(n^2), fixed n^3 log n amortizes to n log n."""
    t = (n - 1) // 3
    degree = 2 * t
    small = theoretical_counts(n, t, degree, n * n)
    large = theoretical_counts(n, t, degree, 16 * n * n)
    assert large["dpss_units_per_secret"] < small["dpss_units_per_secret"]


def test_report_columns_are_stable():
    """Keep CSV/plot inputs stable across benchmark revisions."""
    result = theoretical_counts(10, 3, 6, 1000)
    expected = {
        "packed_recovery_polynomials", "naive_recovery_polynomials",
        "packing_ratio", "acss_units_per_secret", "dpss_units_per_secret",
    }
    assert expected <= set(result)


def test_measured_acss_bytes_per_secret_decrease_with_batch():
    """Real serialized bytes/secret should fall as fixed proofs amortize."""
    import pytest
    pytest.importorskip("pypairing")
    from honeybadgermpc.communication_cost import measure_hbpopmole_acss

    _, small_state = _build_acss_state(4, 1, 2, 8)
    _, large_state = _build_acss_state(4, 1, 2, 32)
    small = measure_hbpopmole_acss(small_state)
    large = measure_hbpopmole_acss(large_state)
    assert large.bytes_per_secret < small.bytes_per_secret


def test_cross_layer_proof_growth_is_logarithmic_not_per_secret():
    """Batch growth must not create one cross-layer proof per secret."""
    import pytest
    pytest.importorskip("pypairing")
    from honeybadgermpc.communication_cost import measure_hbpopmole_acss

    _, small_state = _build_acss_state(4, 1, 2, 8)
    _, large_state = _build_acss_state(4, 1, 2, 32)
    small = measure_hbpopmole_acss(small_state)
    large = measure_hbpopmole_acss(large_state)
    # Algorithm 1 creates one CL proof per receiver, not per secret/block.
    assert len(small_state.public.cross_layer_proofs) == 4
    assert len(large_state.public.cross_layer_proofs) == 4
    assert large.proof_bytes <= 2 * small.proof_bytes
