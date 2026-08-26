"""Reusable Algorithm 1--4 reference refresh session.

The existing high-threshold benchmark constructs a fresh input sharing for
every sample.  Availability experiments instead need a long-lived state: the
output of epoch e is the input of epoch e+1, and initial key sharing is outside
the measured interval.  This module provides that stateful boundary while the
paper network transport is being integrated.
"""

from dataclasses import asdict, dataclass
from math import ceil
from time import perf_counter

from experiments.high_threshold import _cauchy_rows, _paper_acss, validate_parameters


@dataclass(frozen=True)
class RefreshEpochResult:
    epoch: int
    n: int
    fault_threshold: int
    degree: int
    batch_size: int
    elapsed_seconds: float
    verify_seconds: float
    logical_bytes: int
    receiver_ids: tuple
    node_shares: tuple

    def as_row(self):
        return asdict(self)


class HbDPSSRefreshSession:
    """Keep and repeatedly refresh one batch of shared field elements."""

    def __init__(self, n, fault_threshold, degree, secrets, seed=1):
        from pypairing import G1, ZR
        from honeybadgermpc.poly_commit_log import HbPolyCommit

        validate_parameters(n, fault_threshold, degree)
        secrets = tuple(ZR(int(value)) for value in secrets)
        if not secrets:
            raise ValueError("at least one secret is required")
        self.n = n
        self.t = fault_threshold
        self.degree = degree
        self.secrets = secrets
        self.secrets_hat = tuple(
            ZR.hash(f"hbdpss-refresh-hat:{seed}:{index}".encode())
            for index in range(len(secrets))
        )
        self.field, self.group = ZR, G1
        self.g = G1.hash(b"hbdpss-refresh-g-v1")
        self.h = G1.hash(b"hbdpss-refresh-h-v1")
        self.poly_commit_type = HbPolyCommit
        self.epoch = 0
        self.receiver_ids = tuple(range(n))
        self.acss = self._make_acss(self.receiver_ids)
        self.source = self.acss.prepare_dealer_state(
            "availability-input", (self.secrets, self.secrets_hat)
        )
        if not self.acss.verify_dealer_state(self.source):
            raise AssertionError("invalid initial hbDPSS application sharing")

    def _make_acss(self, receiver_ids):
        return _paper_acss(
            self.n, self.t, self.degree, self.g, self.h,
            self.group, self.field,
            self.poly_commit_type(degree_max=self.degree),
            receiver_ids,
        )

    def _next_receiver_ids(self):
        # Alternate two disjoint logical committee namespaces.  Logical
        # application node i maps to receiver_ids[i] in the current epoch.
        offset = self.n if self.receiver_ids[0] == 0 else 0
        return tuple(range(offset, offset + self.n))

    def refresh(self, fault_case="fault-free"):
        from honeybadgermpc.communication_cost import (
            measure_hbdpss, measure_hbpopmole_acss,
        )
        from honeybadgermpc.dcacss import DCACSS
        from honeybadgermpc.hbdpss import HbDPSS

        if fault_case not in ("fault-free", "t-crash"):
            raise ValueError("fault_case must be fault-free or t-crash")
        next_ids = self._next_receiver_ids()
        next_acss = self._make_acss(next_ids)
        required = self.n - self.t
        dealer_count = self.n if fault_case == "fault-free" else required
        random_batch = ceil(len(self.secrets) / (self.n - 2 * self.t))
        dual_states, completion, all_dual_states = {}, {}, []

        started = perf_counter()
        for dealer in range(dealer_count):
            random_pairs = (
                tuple(self.field.random() for _ in range(random_batch)),
                tuple(self.field.random() for _ in range(random_batch)),
            )
            dual = DCACSS.prepare_dual_state(
                f"availability-mask-{self.epoch}-{dealer}",
                random_pairs, self.acss, next_acss,
            )
            dual.old_certificate = DCACSS.certify(
                dual, "old", next_ids[:self.t + 1], self.t
            )
            dual.new_certificate = DCACSS.certify(
                dual, "new", self.receiver_ids[:self.t + 1], self.t
            )
            if not DCACSS.verify_certificate(
                    dual, dual.old_certificate, self.t):
                raise AssertionError("invalid old-committee certificate")
            if not DCACSS.verify_certificate(
                    dual, dual.new_certificate, self.t):
                raise AssertionError("invalid new-committee certificate")
            all_dual_states.append(dual)
            dual_states[dealer] = dual
            completion[dealer] = (
                dual.old_certificate, dual.new_certificate,
            )

        width = required * random_batch
        extraction_rows = _cauchy_rows(
            self.field, len(self.secrets), width
        )
        output = HbDPSS.reshare_reference(
            f"availability-refresh-{self.epoch}", self.source,
            dual_states, completion, extraction_rows, required, next_acss,
        )
        transition_elapsed = perf_counter() - started

        verify_started = perf_counter()
        if not next_acss.verify_dealer_state(output.refreshed_state):
            raise AssertionError("invalid refreshed application sharing")
        zero = self.field(0)
        actual = tuple(
            polynomial(zero)
            for polynomial in output.refreshed_state.data_polynomials
        )
        if actual != self.secrets:
            raise AssertionError("hbDPSS refresh changed an application secret")
        verify_elapsed = perf_counter() - verify_started

        report = measure_hbdpss(output)
        logical_bytes = report.total_logical_bytes + sum(
            measure_hbpopmole_acss(dual.old_state).total_logical_bytes
            + measure_hbpopmole_acss(dual.new_state).total_logical_bytes
            for dual in all_dual_states
        )
        node_shares = tuple(
            tuple(
                int(value)
                for value in output.refreshed_state.local_states[
                    receiver_id
                ].shares
            )
            for receiver_id in next_ids
        )

        self.epoch += 1
        self.receiver_ids = next_ids
        self.acss = next_acss
        self.source = output.refreshed_state
        return RefreshEpochResult(
            self.epoch, self.n, self.t, self.degree, len(self.secrets),
            transition_elapsed + verify_elapsed, verify_elapsed,
            logical_bytes, next_ids, node_shares,
        )


__all__ = ["HbDPSSRefreshSession", "RefreshEpochResult"]
