"""Communication accounting for hbPopMole Algorithms 1--4.

The functions separate wire-size measurements from asymptotic model units.
Do not use Python object size (``sys.getsizeof``): it measures interpreter
memory, not bytes transmitted by the protocol.
"""

from dataclasses import asdict, dataclass, is_dataclass
from math import ceil, log2
from pickle import dumps


def wire_size(value):
    """Return deterministic pickle payload bytes for one logical message."""
    return len(dumps(value, protocol=4))


def _local_payload(state):
    """Exclude the public transcript, which is broadcast only once."""
    return {
        "party_id": state.party_id,
        "shares": state.shares,
        "shares_hat": state.shares_hat,
        "mask_shares": state.mask_shares,
        "mask_shares_hat": state.mask_shares_hat,
        "recovery_evaluations": state.recovery_evaluations,
        "recovery_evaluations_hat": state.recovery_evaluations_hat,
        "data_evaluation_proof": state.data_evaluation_proof,
        "mask_evaluation_proof": state.mask_evaluation_proof,
        "recovery_evaluation_proof": state.recovery_evaluation_proof,
        "certificate": state.certificate,
    }


@dataclass(frozen=True)
class CommunicationReport:
    protocol: str
    n: int
    t: int
    degree: int
    batch_size: int
    public_bytes: int
    private_payload_bytes: int
    proof_bytes: int
    auxiliary_bytes: int

    @property
    def total_logical_bytes(self):
        return (
            self.public_bytes + self.private_payload_bytes
            + self.auxiliary_bytes
        )

    @property
    def bytes_per_secret(self):
        return self.total_logical_bytes / self.batch_size

    def as_row(self):
        row = asdict(self)
        row["total_logical_bytes"] = self.total_logical_bytes
        row["bytes_per_secret"] = self.bytes_per_secret
        return row


def measure_hbpopmole_acss(dealer_state):
    """Measure Algorithm 1 transcript and all dealer-to-holder payloads."""
    public = dealer_state.public
    proof_bytes = sum(wire_size(proof) for proof in public.cross_layer_proofs)
    public_bytes = wire_size(public)
    private_bytes = sum(
        wire_size(_local_payload(state))
        for state in dealer_state.local_states.values()
    )
    return CommunicationReport(
        "hbPopMole-ACSS", len(dealer_state.local_states), public.t,
        public.degree, public.batch_size, public_bytes, private_bytes,
        proof_bytes, 0,
    )


def measure_hbdpss(dpss_state):
    """Measure Algorithm 4 output state plus MVBA/opening information."""
    refreshed = measure_hbpopmole_acss(dpss_state.refreshed_state)
    auxiliary = (
        wire_size(dpss_state.mvba_certificate)
        + wire_size(dpss_state.masked_values)
        + wire_size(dpss_state.masked_values_hat)
    )
    return CommunicationReport(
        "hbDPSS", refreshed.n, refreshed.t, refreshed.degree,
        refreshed.batch_size, refreshed.public_bytes,
        refreshed.private_payload_bytes, refreshed.proof_bytes, auxiliary,
    )


def theoretical_counts(n, t, degree, batch_size):
    """Return paper-relevant structural and normalized complexity counters.

    Model units omit the security parameter kappa.  They are intended for
    scaling plots, not as a substitute for measured bytes.
    """
    if not (0 <= t < degree < n - t):
        raise ValueError("high-threshold parameters require t < d < n-t")
    if batch_size <= 0:
        raise ValueError("batch_size must be positive")
    log_n = log2(max(n, 2))
    packed_polynomials = n * ceil(batch_size / (t + 1))
    naive_polynomials = n * batch_size

    # Table 1: O(B n log n + n^2 log n), amortized over B secrets.
    acss_units = batch_size * n * log_n + n * n * log_n
    # Algorithm 4 / Section 5: O(B n log n + n^3 log n).
    dpss_units = batch_size * n * log_n + n ** 3 * log_n
    return {
        "n": n,
        "t": t,
        "degree": degree,
        "batch_size": batch_size,
        "packed_recovery_polynomials": packed_polynomials,
        "naive_recovery_polynomials": naive_polynomials,
        "packing_ratio": packed_polynomials / naive_polynomials,
        "acss_model_units": acss_units,
        "acss_units_per_secret": acss_units / batch_size,
        "dpss_model_units": dpss_units,
        "dpss_units_per_secret": dpss_units / batch_size,
    }


__all__ = [
    "CommunicationReport", "measure_hbdpss", "measure_hbpopmole_acss",
    "theoretical_counts", "wire_size",
]
