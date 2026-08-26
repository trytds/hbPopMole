"""Single-core reference execution of paper Algorithms 1--4.

This module deliberately calls the paper-state implementations instead of the
historical ``avss``/``dpss`` compatibility coroutines.  It is an in-process
experiment, matching Long Live Section 6.1's asyncio/single-machine style, and
reports computation and serialized logical communication separately.
"""

from dataclasses import asdict, dataclass
from math import ceil
from time import perf_counter

@dataclass(frozen=True)
class ExperimentResult:
    protocol: str
    n: int
    t: int
    degree: int
    batch_size: int
    elapsed_seconds: float
    setup_seconds: float
    verify_seconds: float
    logical_bytes: int
    bytes_per_secret: float
    secrets_per_second: float
    fault_case: str
    commitment_backend: str = "HbPolyCommit"
    zk_backend: str = "BatchBulletproof"

    def as_row(self):
        return asdict(self)


def high_threshold_parameters(n):
    """Return Long Live-compatible n=3t+1, d=2t parameters."""
    t = (n - 1) // 3
    if n != 3 * t + 1:
        raise ValueError("high-threshold experiments require n = 3t + 1")
    degree = 2 * t
    if not t < degree < n - t:
        raise ValueError("paper requires t < d < n-t")
    return t, degree


def validate_parameters(n, t, degree, require_strict_high_threshold=False):
    """Validate explicit asynchronous-fault and sharing parameters.

    ``t`` is the asynchronous fault budget and ``degree + 1`` is the
    reconstruction threshold.  Availability experiments must keep these
    separate because Groundhog calls the reconstruction threshold ``t``.
    """
    if n < 2:
        raise ValueError("n must be at least 2")
    if not 0 <= t < n:
        raise ValueError("fault threshold must satisfy 0 <= t < n")
    lower_ok = t < degree if require_strict_high_threshold else t <= degree
    if not lower_ok or not degree < n - t:
        relation = "t < degree < n-t" if require_strict_high_threshold else "t <= degree < n-t"
        raise ValueError("parameters must satisfy " + relation)
    return t, degree


def _resolve_parameters(n, t, degree):
    if t is None and degree is None:
        return high_threshold_parameters(n)
    if t is None or degree is None:
        raise ValueError("t and degree must be supplied together")
    return validate_parameters(n, t, degree)


def _paper_acss(n, t, degree, g, h, G1, ZR, poly_commit, receiver_ids=None):
    """Construct Algorithm 1 without starting the legacy receive dispatcher."""
    from honeybadgermpc.hbpopmole_acss import HbPopMoleACSS
    from honeybadgermpc.polynomial import polynomials_over

    acss = object.__new__(HbPopMoleACSS)
    acss.t, acss.degree = t, degree
    acss.receiver_ids = tuple(range(n)) if receiver_ids is None else tuple(receiver_ids)
    acss.n = n
    acss.field, acss.poly = ZR, polynomials_over(ZR)
    acss.g, acss.h, acss.G1 = g, h, G1
    acss.poly_commit = poly_commit
    return acss


def _cauchy_rows(field, row_count, column_count):
    """Generate rows of a Cauchy matrix; every square minor is invertible.

    This is the hyper-invertible extraction matrix H used at Algorithm 4
    Lines 10--12.  The x and y domains are disjoint, so no denominator is 0.
    """
    xs = [field(i + 1) for i in range(row_count)]
    ys = [field(row_count + j + 1) for j in range(column_count)]
    return tuple(tuple(field(1) / (x + y) for y in ys) for x in xs)


def run_acss(n, batch_size, fault_case="fault-free", t=None, degree=None):
    """Execute and verify hbPopMole-ACSS Algorithms 1--2."""
    from pypairing import G1, ZR
    from honeybadgermpc.communication_cost import measure_hbpopmole_acss
    from honeybadgermpc.poly_commit_log import HbPolyCommit

    t, degree = _resolve_parameters(n, t, degree)
    g, h = G1.rand(), G1.rand()
    acss = _paper_acss(
        n, t, degree, g, h, G1, ZR,
        HbPolyCommit(degree_max=degree),
    )
    values = (
        tuple(ZR.random() for _ in range(batch_size)),
        tuple(ZR.random() for _ in range(batch_size)),
    )
    started = perf_counter()
    state = acss.prepare_dealer_state("acss-experiment", values)
    setup_elapsed = perf_counter() - started

    verify_started = perf_counter()
    if not acss.verify_dealer_state(state):
        raise AssertionError("Algorithm 1 transcript verification failed")
    # Algorithm 2 recovery must reconstruct a deliberately omitted holder.
    target = acss.receiver_ids[-1]
    helpers = [
        state.local_states[party]
        for party in acss.receiver_ids[:t + 1]
    ]
    recovered, recovered_hat = acss.recover(target, helpers)
    expected = tuple(poly(ZR(target + 1)) for poly in state.data_polynomials)
    expected_hat = tuple(
        poly(ZR(target + 1)) for poly in state.data_polynomials_hat
    )
    if recovered != expected or recovered_hat != expected_hat:
        raise AssertionError("Algorithm 2 packed recovery failed")
    verify_elapsed = perf_counter() - verify_started
    elapsed = setup_elapsed + verify_elapsed
    report = measure_hbpopmole_acss(state)
    return ExperimentResult(
        "hbPopMole-ACSS", n, t, degree, batch_size, elapsed,
        setup_elapsed, verify_elapsed, report.total_logical_bytes,
        report.bytes_per_secret, batch_size / elapsed, fault_case,
    )


def run_dpss(n, batch_size, fault_case="fault-free", t=None, degree=None):
    """Execute and verify DCACSS + hbDPSS Algorithms 3--4.

    Input sharing construction is reported as ``setup_seconds`` but excluded
    from ``elapsed_seconds`` because Long Live Table 3 starts with existing
    shares.  The timed interval starts with dual-committee random sharing.
    """
    from pypairing import G1, ZR
    from honeybadgermpc.communication_cost import (
        measure_hbdpss, measure_hbpopmole_acss,
    )
    from honeybadgermpc.dcacss import DCACSS
    from honeybadgermpc.hbdpss import HbDPSS
    from honeybadgermpc.poly_commit_log import HbPolyCommit

    t, degree = _resolve_parameters(n, t, degree)
    g, h = G1.rand(), G1.rand()
    old_acss = _paper_acss(
        n, t, degree, g, h, G1, ZR,
        HbPolyCommit(degree_max=degree), tuple(range(n)),
    )
    new_acss = _paper_acss(
        n, t, degree, g, h, G1, ZR,
        HbPolyCommit(degree_max=degree), tuple(range(n, 2 * n)),
    )
    secrets = tuple(ZR.random() for _ in range(batch_size))
    secrets_hat = tuple(ZR.random() for _ in range(batch_size))

    setup_started = perf_counter()
    source = old_acss.prepare_dealer_state(
        "dpss-input", (secrets, secrets_hat)
    )
    if not old_acss.verify_dealer_state(source):
        raise AssertionError("invalid input ACSS state")
    setup_elapsed = perf_counter() - setup_started

    # Algorithm 4 Lines 1--3 and 6--9.
    started = perf_counter()
    m = ceil(batch_size / (n - 2 * t))
    required = n - t
    dealer_count = n if fault_case == "fault-free" else required
    if fault_case not in ("fault-free", "t-crash"):
        raise ValueError("fault_case must be fault-free or t-crash")
    selected_dealers = tuple(range(required))
    dual_states, completion = {}, {}
    all_dual_states = []
    for dealer in range(dealer_count):
        random_pairs = (
            tuple(ZR.random() for _ in range(m)),
            tuple(ZR.random() for _ in range(m)),
        )
        dual = DCACSS.prepare_dual_state(
            f"dpss-mask-{dealer}", random_pairs, old_acss, new_acss
        )
        dual.old_certificate = DCACSS.certify(
            dual, "old", range(n, n + t + 1), t
        )
        dual.new_certificate = DCACSS.certify(
            dual, "new", range(t + 1), t
        )
        if not DCACSS.verify_certificate(dual, dual.old_certificate, t):
            raise AssertionError("invalid old-committee anchor certificate")
        if not DCACSS.verify_certificate(dual, dual.new_certificate, t):
            raise AssertionError("invalid new-committee anchor certificate")
        all_dual_states.append(dual)
        dual_states[dealer] = dual
        completion[dealer] = (dual.old_certificate, dual.new_certificate)

    width = required * m
    extraction_rows = _cauchy_rows(ZR, batch_size, width)
    output = HbDPSS.reshare_reference(
        "dpss-experiment", source, dual_states, completion,
        extraction_rows, required, new_acss,
    )
    elapsed = perf_counter() - started

    verify_started = perf_counter()
    refreshed = output.refreshed_state
    if not new_acss.verify_dealer_state(refreshed):
        raise AssertionError("derived Algorithm 4 ACSS state is invalid")
    zero = ZR(0)
    actual = tuple(poly(zero) for poly in refreshed.data_polynomials)
    actual_hat = tuple(poly(zero) for poly in refreshed.data_polynomials_hat)
    if actual != secrets or actual_hat != secrets_hat:
        raise AssertionError("Algorithm 4 changed the shared secrets")
    verify_elapsed = perf_counter() - verify_started
    elapsed += verify_elapsed
    report = measure_hbdpss(output)
    # Count both ACSS invocations in every completed DCACSS instance, plus
    # Algorithm 4's refreshed state/opening transcript.
    dcacss_bytes = sum(
        measure_hbpopmole_acss(dual.old_state).total_logical_bytes
        + measure_hbpopmole_acss(dual.new_state).total_logical_bytes
        for dual in all_dual_states
    )
    logical_bytes = report.total_logical_bytes + dcacss_bytes
    return ExperimentResult(
        "hbDPSS", n, t, degree, batch_size, elapsed, setup_elapsed,
        verify_elapsed, logical_bytes, logical_bytes / batch_size,
        batch_size / elapsed, fault_case,
    )


def structural_row(n, batch_size, t=None, degree=None):
    from honeybadgermpc.communication_cost import theoretical_counts
    t, degree = _resolve_parameters(n, t, degree)
    return theoretical_counts(n, t, degree, batch_size)


__all__ = [
    "ExperimentResult", "high_threshold_parameters", "validate_parameters",
    "run_acss", "run_dpss", "structural_row",
]
