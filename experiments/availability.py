"""Parameter planning and accounting for Groundhog-style availability tests."""

from dataclasses import asdict, dataclass
from math import factorial, floor


PAPER_NODE_SETS = {
    "dise": {4, 8, 12, 16},
    "bls": {8, 12, 18},
}


@dataclass(frozen=True)
class AvailabilityCell:
    protocol: str
    n: int
    reconstruction_threshold: int
    sharing_degree: int
    fixed_fault_threshold: int
    fixed_fault_valid: bool
    adaptive_fault_threshold: int
    adaptive_fault_valid: bool
    slot_seconds: float
    attack_seconds: float
    refresh_interval_seconds: float
    groundhog_paper_cell: bool

    def as_row(self):
        return asdict(self)


def attack_time_seconds(n, reconstruction_threshold, slot_seconds):
    """Groundhog Eq. (1): a = M*r/(n-M)."""
    if not 1 <= reconstruction_threshold < n:
        raise ValueError("reconstruction threshold must satisfy 1 <= M < n")
    return reconstruction_threshold * slot_seconds / (n - reconstruction_threshold)


def parameter_valid(n, fault_threshold, sharing_degree):
    return 0 <= fault_threshold <= sharing_degree < n - fault_threshold


def adaptive_fault_threshold(n, sharing_degree):
    """Largest f no greater than the asynchronous n/3 bound for this degree."""
    return min((n - 1) // 3, sharing_degree, n - sharing_degree - 1)


def make_cell(protocol, n, reconstruction_threshold, slot_seconds=30.0):
    m = reconstruction_threshold
    degree = m - 1
    fixed_f = (n - 1) // 3
    adaptive_f = adaptive_fault_threshold(n, degree)
    attack = attack_time_seconds(n, m, slot_seconds)
    # Groundhog runs proactive refresh once every max(1, a/r) slots.
    refresh_interval = max(slot_seconds, attack)
    return AvailabilityCell(
        protocol=protocol,
        n=n,
        reconstruction_threshold=m,
        sharing_degree=degree,
        fixed_fault_threshold=fixed_f,
        fixed_fault_valid=parameter_valid(n, fixed_f, degree),
        adaptive_fault_threshold=adaptive_f,
        adaptive_fault_valid=adaptive_f >= 1 and parameter_valid(n, adaptive_f, degree),
        slot_seconds=slot_seconds,
        attack_seconds=attack,
        refresh_interval_seconds=refresh_interval,
        groundhog_paper_cell=n in PAPER_NODE_SETS.get(protocol, set()),
    )


def experiment_plan(nodes=(4, 8, 12, 16, 18), protocols=("dise", "bls"), slot_seconds=30.0):
    return [
        make_cell(protocol, n, m, slot_seconds)
        for protocol in protocols
        for n in nodes
        for m in range(2, n)
    ]


def overhead_percent(candidate_throughput, baseline_throughput):
    if baseline_throughput <= 0:
        raise ValueError("baseline throughput must be positive")
    return 100.0 * (1.0 - candidate_throughput / baseline_throughput)


def deadline_amortized_throughput(online_throughput, refresh_seconds, refresh_interval_seconds):
    """Conservative throughput when refresh blocks service inside a fixed epoch."""
    if min(online_throughput, refresh_seconds, refresh_interval_seconds) < 0:
        raise ValueError("times and throughput must be non-negative")
    if refresh_interval_seconds == 0 or refresh_seconds >= refresh_interval_seconds:
        return 0.0
    return online_throughput * (1.0 - refresh_seconds / refresh_interval_seconds)


def refresh_feasible(refresh_seconds, refresh_interval_seconds):
    return refresh_seconds < refresh_interval_seconds


def application_secret_count(protocol, n, reconstruction_threshold, key_batch_size):
    """Number of field secrets hbDPSS must transfer for an application batch.

    One BLS key is one shared scalar.  NPR03 DiSE represents one DPRF master
    key by C(n, n-M+1) replicated AES subkeys, each of which must be transferred
    to its authorized holders without changing the DPRF.
    """
    if key_batch_size < 1:
        raise ValueError("key batch size must be positive")
    if protocol == "bls":
        return key_batch_size
    if protocol == "dise":
        selected = n - reconstruction_threshold + 1
        combinations = factorial(n) // (factorial(selected) * factorial(n - selected))
        return key_batch_size * combinations
    raise ValueError("protocol must be bls or dise")


__all__ = [
    "AvailabilityCell", "PAPER_NODE_SETS", "adaptive_fault_threshold",
    "application_secret_count",
    "attack_time_seconds", "deadline_amortized_throughput", "experiment_plan",
    "make_cell", "overhead_percent", "parameter_valid", "refresh_feasible",
]
