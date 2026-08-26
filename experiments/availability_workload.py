"""Same-machine distributed BLS and DiSE-style DPRF availability workload.

Each threshold node is a separate process reached over a persistent TCP
connection.  Reboots make a process temporarily drop requests, while the
client either broadcasts (vanilla), performs a synchronous liveness lookup
(Groundhog), or uses an asynchronously refreshed liveness cache (hbPopMole).
"""

import hashlib
import itertools
import math
import multiprocessing as mp
import os
import pickle
import random
import queue
import select
import socket
import struct
import threading
import time
from dataclasses import asdict, dataclass


HEADER = struct.Struct("!I")


@dataclass(frozen=True)
class WorkloadResult:
    protocol: str
    variant: str
    n: int
    reconstruction_threshold: int
    batch_size: int
    duration_seconds: float
    successful_operations: int
    attempted_operations: int
    throughput_ops_per_second: float
    attempted_ops_per_second: float
    availability_ratio: float
    latency_p50_ms: float
    latency_p95_ms: float
    network_latency_ms: float
    network_jitter_ms: float
    control_latency_ms: float
    operation_timeout_seconds: float
    slot_seconds: float
    seed: int
    fallback_operations: int
    refresh_count: int
    refresh_seconds_total: float
    refresh_seconds_max: float
    refresh_logical_bytes: int

    def as_row(self):
        return asdict(self)


def _send_frame(sock, value):
    payload = pickle.dumps(value, protocol=4)
    sock.sendall(HEADER.pack(len(payload)) + payload)


def _recv_exact(sock, length):
    chunks = []
    remaining = length
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise EOFError("peer closed")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _recv_frame(sock):
    length = HEADER.unpack(_recv_exact(sock, HEADER.size))[0]
    return pickle.loads(_recv_exact(sock, length))


def _delay(rng, latency_ms, jitter_ms):
    delay_ms = max(0.0, latency_ms + rng.uniform(-jitter_ms, jitter_ms))
    if delay_ms:
        time.sleep(delay_ms / 1000.0)


def _xor_blocks(blocks):
    value = bytearray(16)
    for block in blocks:
        for index, byte in enumerate(block):
            value[index] ^= byte
    return bytes(value)


def _dise_share(node_id, message, subsets, keys):
    """Return this node's NPR03 subkey evaluations.

    The response is independent of the eventual M-party coalition.  This is
    important for the Groundhog baseline: it sends a request to all N nodes
    and consumes the first M responses.  Any M responses cover every
    combinatorial subkey because each subkey is held by n-M+1 nodes.
    """
    from Crypto.Cipher import AES

    return tuple(
        (index, AES.new(key, AES.MODE_ECB).encrypt(message))
        for index, (subset, key) in enumerate(zip(subsets, keys))
        if node_id in subset
    )


def _node_main(node_id, port, online, protocol, material, latency_ms, jitter_ms,
               seed, share_updates=None):
    rng = random.Random(seed + node_id * 104729)
    if protocol == "bls":
        private_keys = tuple(material)
        current_epoch = 0
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(1)
    connection, _ = listener.accept()
    try:
        while True:
            request = _recv_frame(connection)
            if request is None:
                return
            sequence, coalition, key_id, message, requested_epoch = request
            if not online[node_id]:
                continue
            if protocol == "bls" and share_updates is not None:
                while current_epoch < requested_epoch:
                    try:
                        current_epoch, private_keys = share_updates.get(timeout=1)
                    except queue.Empty:
                        continue
            _delay(rng, latency_ms, jitter_ms)
            if protocol == "bls":
                from honeybadgermpc.betterpairing import G1, ZR
                share = G1.hash(message) ** ZR(private_keys[key_id])
            else:
                subsets, keys = material[key_id]
                share = _dise_share(node_id, message, subsets, keys)
            _delay(rng, latency_ms, jitter_ms)
            _send_frame(connection, (sequence, node_id, requested_epoch, share))
    except (EOFError, OSError):
        return
    finally:
        connection.close()
        listener.close()


def _next_prime(value):
    def prime(candidate):
        if candidate <= 1:
            return False
        divisor = 2
        while divisor * divisor <= candidate:
            if candidate % divisor == 0:
                return False
            divisor += 1
        return True
    candidate = max(1, value)
    while True:
        candidate += 1
        if prime(candidate):
            return candidate


def groundhog_permutation(n):
    """Port of Groundhog's first multiplicative-generator reboot sequence."""
    prime = _next_prime(n)
    for generator in range(1, n + 1):
        seen, output, value = set(), [], 1
        for _ in range(prime):
            if value not in seen:
                seen.add(value)
                if 1 <= value <= n:
                    output.append(value - 1)
            value = value * generator % prime
        if len(output) == n:
            return tuple(output)
    raise ValueError("no Groundhog permutation found")


def reboot_group_size(n, reconstruction_threshold):
    intervals = max(1, math.floor(reconstruction_threshold / (n - reconstruction_threshold)))
    return min(n - reconstruction_threshold, math.ceil(reconstruction_threshold / intervals))


def _scheduler(online, n, threshold, slot_seconds, stop):
    sequence = groundhog_permutation(n)
    group_size = reboot_group_size(n, threshold)
    cursor, previous = 0, ()
    while not stop.wait(slot_seconds):
        for node in previous:
            online[node] = 1
        group = tuple(sequence[(cursor + offset) % n] for offset in range(group_size))
        cursor = (cursor + group_size) % n
        for node in group:
            online[node] = 0
        previous = group
    for node in range(n):
        online[node] = 1


def _cache_updater(online, cache, heartbeat_seconds, observation_delay_seconds, stop):
    while not stop.wait(heartbeat_seconds):
        snapshot = tuple(bool(value) for value in online)
        if stop.wait(observation_delay_seconds):
            break
        for index, value in enumerate(snapshot):
            cache[index] = int(value)


def _refresh_process_main(n, fault_threshold, degree, secrets, seed,
                          interval_seconds, start, stop, ready, results):
    """Run hbDPSS outside the client GIL while sharing the same CPU budget."""
    from experiments.dpss_refresh_session import HbDPSSRefreshSession

    session = HbDPSSRefreshSession(
        n, fault_threshold, degree, secrets, seed=seed
    )
    ready.set()
    start.wait()
    while not stop.wait(interval_seconds):
        results.put(session.refresh())


def _percentile(values, fraction):
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int((len(ordered) - 1) * fraction))]


def _free_ports(count):
    holders, ports = [], []
    for _ in range(count):
        holder = socket.socket()
        holder.bind(("127.0.0.1", 0))
        holders.append(holder)
        ports.append(holder.getsockname()[1])
    for holder in holders:
        holder.close()
    return ports


def _prepare_material(protocol, n, threshold, seed, batch_size=1):
    if batch_size < 1:
        raise ValueError("batch size must be positive")
    if protocol == "bls":
        # Use the same BLS12-381 scalar field as hbDPSS.  This allows a later
        # epoch transition to install the actual ACSS/DPSS output shares,
        # instead of benchmarking a cryptographically unrelated BLS library.
        from honeybadgermpc.betterpairing import G2, ZR
        from honeybadgermpc.polynomial import polynomials_over

        generator = G2.hash(b"hbpopmole-bls-generator-v1")
        polynomials = tuple(
            polynomials_over(ZR)([
                ZR.random(seed + key_id * 1000003 + index)
                for index in range(threshold)
            ])
            for key_id in range(batch_size)
        )
        secrets = tuple(polynomial(ZR(0)) for polynomial in polynomials)
        public_material = {
            "keys": tuple((generator, generator ** secret) for secret in secrets),
            "secrets": tuple(int(secret) for secret in secrets),
        }
        private_keys = [
            tuple(int(polynomial(ZR(node + 1))) for polynomial in polynomials)
            for node in range(n)
        ]
        return public_material, private_keys
    subset_size = n - threshold + 1
    subsets = tuple(itertools.combinations(range(n), subset_size))
    key_batches = tuple(
        tuple(
            hashlib.sha256(f"dise:{seed}:{key_id}:{index}".encode()).digest()[:16]
            for index in range(len(subsets))
        )
        for key_id in range(batch_size)
    )
    from pypairing import ZR
    return ({
                "expected_subkeys": (len(subsets),) * batch_size,
                # The application adapter keeps DiSE's replicated DPRF keys
                # unchanged while hbDPSS refreshes the configured batch of
                # framework-managed master secrets concurrently.
                "secrets": tuple(
                    int(ZR.hash(f"dise-master:{seed}:{key_id}".encode()))
                    for key_id in range(batch_size)
                ),
            },
            [tuple((subsets, keys) for keys in key_batches)] * n)


def _lagrange_at_zero(node_ids, node_id, receiver_ids=None):
    from honeybadgermpc.betterpairing import ZR

    point_id = node_id if receiver_ids is None else receiver_ids[node_id]
    point = ZR(point_id + 1)
    numerator, denominator = ZR(1), ZR(1)
    for other_id in node_ids:
        if other_id == node_id:
            continue
        other_point_id = (
            other_id if receiver_ids is None else receiver_ids[other_id]
        )
        other = ZR(other_point_id + 1)
        numerator *= -other
        denominator *= point - other
    return numerator / denominator


def _combine_bls(public_material, message, shares, receiver_ids=None, key_id=0):
    from honeybadgermpc.betterpairing import G1, pair

    node_ids = tuple(shares)
    signature = G1.identity()
    for node_id, share in shares.items():
        signature *= share ** _lagrange_at_zero(
            node_ids, node_id, receiver_ids
        )
    if isinstance(public_material, dict):
        generator, verification_key = public_material["keys"][key_id]
    else:
        # Compatibility with focused unit tests and older callers.
        generator, verification_key = public_material
    if pair(signature, generator) != pair(G1.hash(message), verification_key):
        raise ValueError("invalid combined BLS signature")
    return signature


def _combine_dise(public_material, shares, key_id=0):
    expected_subkeys = (
        public_material["expected_subkeys"][key_id]
        if isinstance(public_material, dict) else public_material
    )
    evaluations = {}
    for partials in shares.values():
        for subkey_id, evaluation in partials:
            previous = evaluations.setdefault(subkey_id, evaluation)
            if previous != evaluation:
                raise ValueError("inconsistent DiSE subkey evaluation")
    if len(evaluations) != expected_subkeys:
        raise ValueError("M DiSE responses did not cover every subkey")
    return _xor_blocks(evaluations[index] for index in range(expected_subkeys))


def _connect(port, deadline):
    while True:
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=0.2)
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


def run_workload(protocol, variant, n, threshold, duration_seconds=3.0,
                 slot_seconds=1.0, latency_ms=0.0, jitter_ms=0.0,
                 control_latency_ms=0.0, operation_timeout_seconds=None,
                 batch_size=1, refresh_fault_threshold=None,
                 refresh_interval_seconds=None, seed=1):
    if protocol not in ("bls", "dise"):
        raise ValueError("protocol must be bls or dise")
    if variant == "hbpopmole":
        # Backwards-compatible CLI alias.  Keep the result label explicit so
        # diagnostic liveness-only data cannot be mistaken for full hbDPSS.
        variant = "hbpopmole-online"
    if variant not in (
            "vanilla", "groundhog", "hbpopmole-online", "hbpopmole-full"):
        raise ValueError("unknown variant")
    if not 2 <= threshold < n:
        raise ValueError("threshold must satisfy 2 <= M < n")

    public_key, materials = _prepare_material(
        protocol, n, threshold, seed, batch_size
    )
    refresh_parameters = None
    if variant == "hbpopmole-full":
        from experiments.availability import (
            adaptive_fault_threshold, attack_time_seconds,
        )
        degree = threshold - 1
        refresh_f = (
            adaptive_fault_threshold(n, degree)
            if refresh_fault_threshold is None else refresh_fault_threshold
        )
        if refresh_interval_seconds is None:
            refresh_interval_seconds = max(
                slot_seconds, attack_time_seconds(n, threshold, slot_seconds)
            )
        refresh_parameters = (
            n, refresh_f, degree, public_key["secrets"], seed,
            refresh_interval_seconds,
        )
    online = mp.Array("b", [1] * n, lock=False)
    cache = mp.Array("b", [1] * n, lock=False)
    share_updates = [mp.Queue() for _ in range(n)] if protocol == "bls" else None
    ports = _free_ports(n)
    processes = [
        mp.Process(target=_node_main,
                   args=(node, ports[node], online, protocol, materials[node],
                         latency_ms, jitter_ms, seed,
                         None if share_updates is None else share_updates[node]),
                   daemon=True)
        for node in range(n)
    ]
    for process in processes:
        process.start()
    deadline = time.monotonic() + 10
    sockets = [_connect(port, deadline) for port in ports]
    for sock in sockets:
        sock.setblocking(False)

    refresh_results = mp.Queue()
    refresh_start = mp.Event()
    refresh_stop = mp.Event()
    refresh_ready = mp.Event()
    refresh_process = None
    if refresh_parameters is not None:
        refresh_process = mp.Process(
            target=_refresh_process_main,
            args=refresh_parameters + (
                refresh_start, refresh_stop, refresh_ready, refresh_results,
            ),
            daemon=True,
        )
        refresh_process.start()
        if not refresh_ready.wait(600):
            raise RuntimeError("hbDPSS refresh worker failed to initialize")

    stop = threading.Event()
    threads = []
    if variant != "vanilla":
        threads.append(threading.Thread(
            target=_scheduler, args=(online, n, threshold, slot_seconds, stop), daemon=True))
    if variant in ("hbpopmole-online", "hbpopmole-full"):
        heartbeat = max(0.01, slot_seconds / 10)
        observation_delay = max(0.0, control_latency_ms * 2 / 1000.0)
        threads.append(threading.Thread(
            target=_cache_updater,
            args=(online, cache, heartbeat, observation_delay, stop), daemon=True))
    for thread in threads:
        thread.start()

    buffers = {sock: bytearray() for sock in sockets}
    socket_to_node = {sock: node for node, sock in enumerate(sockets)}
    sequence = successes = attempts = fallback_operations = 0
    current_epoch = 0
    receiver_ids = tuple(range(n))
    refresh_durations = []
    refresh_logical_bytes = 0
    latencies = []
    operation_timeout = (operation_timeout_seconds
                         if operation_timeout_seconds is not None
                         else max(1.0, 8 * (latency_ms + jitter_ms) / 1000.0))
    if operation_timeout <= 0:
        raise ValueError("operation timeout must be positive")
    started = time.monotonic()
    if refresh_process is not None:
        refresh_start.set()

    def collect(current_sequence, coalition, key_id, message, required, epoch):
        for node in coalition:
            _send_frame(sockets[node], (
                current_sequence, coalition, key_id, message, epoch,
            ))
        responses = {}
        wait_until = time.monotonic() + operation_timeout
        while len(responses) < required and time.monotonic() < wait_until:
            ready, _, _ = select.select(
                sockets, [], [], max(0.0, wait_until - time.monotonic()))
            for sock in ready:
                try:
                    chunk = sock.recv(65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    continue
                buffer = buffers[sock]
                buffer.extend(chunk)
                while len(buffer) >= HEADER.size:
                    size = HEADER.unpack(buffer[:HEADER.size])[0]
                    if len(buffer) < HEADER.size + size:
                        break
                    payload = bytes(buffer[HEADER.size:HEADER.size + size])
                    del buffer[:HEADER.size + size]
                    reply_sequence, node, reply_epoch, share = pickle.loads(payload)
                    if (reply_sequence == current_sequence
                            and reply_epoch == epoch):
                        responses[node] = share
        return responses

    try:
        while time.monotonic() - started < duration_seconds:
            while True:
                try:
                    refreshed = refresh_results.get_nowait()
                except queue.Empty:
                    break
                if share_updates is not None:
                    for node in range(n):
                        share_updates[node].put((
                            refreshed.epoch, refreshed.node_shares[node],
                        ))
                current_epoch = refreshed.epoch
                receiver_ids = refreshed.receiver_ids
                refresh_durations.append(refreshed.elapsed_seconds)
                refresh_logical_bytes += refreshed.logical_bytes
            attempts += 1
            sequence += 1
            key_id = (attempts - 1) % batch_size
            operation_started = time.monotonic()
            if variant == "vanilla":
                # Match Groundhog Figures 10--11: the unmodified threshold
                # application broadcasts to N and consumes the first M
                # replies.  Framework variants use liveness knowledge to
                # contact only M online nodes.
                coalition = tuple(range(n))
                required = threshold
            elif variant == "groundhog":
                _delay(random, control_latency_ms, 0.0)
                live = [node for node in range(n) if online[node]]
                _delay(random, control_latency_ms, 0.0)
                coalition = tuple(live[:threshold])
                required = threshold
            else:
                live = [node for node in range(n) if cache[node]]
                coalition = tuple(live[:threshold])
                required = threshold
            if len(coalition) < required:
                continue
            message = (hashlib.sha256(f"message:{sequence}".encode()).digest()
                       if protocol == "bls" else sequence.to_bytes(16, "big"))
            responses = collect(
                sequence, coalition, key_id, message, required, current_epoch
            )
            if len(responses) < required and variant in (
                    "groundhog", "hbpopmole-online", "hbpopmole-full"):
                # A liveness observation can straddle a reboot boundary.  Use
                # a bounded slow path that re-observes and retries the *same*
                # logical operation.  Three attempts are far shorter than a
                # 30-second paper slot, but cover consecutive boundary races.
                for _ in range(3):
                    fallback_operations += 1
                    _delay(random, control_latency_ms, 0.0)
                    live = [node for node in range(n) if online[node]]
                    _delay(random, control_latency_ms, 0.0)
                    coalition = tuple(live[:threshold])
                    sequence += 1
                    if len(coalition) >= required:
                        responses = collect(
                            sequence, coalition, key_id, message, required,
                            current_epoch,
                        )
                    if len(responses) >= required:
                        break
            if len(responses) < required:
                continue
            chosen = dict(list(responses.items())[:required])
            if protocol == "bls":
                _combine_bls(
                    public_key, message, chosen, receiver_ids, key_id
                )
            else:
                _combine_dise(public_key, chosen, key_id)
            successes += 1
            latencies.append((time.monotonic() - operation_started) * 1000)
    finally:
        elapsed = time.monotonic() - started
        stop.set()
        refresh_stop.set()
        for thread in threads:
            thread.join(timeout=1)
        for sock in sockets:
            try:
                sock.setblocking(True)
                _send_frame(sock, None)
            except OSError:
                pass
            sock.close()
        for process in processes:
            process.join(timeout=2)
            if process.is_alive():
                process.terminate()
        if refresh_process is not None:
            refresh_process.join(timeout=2)
            if refresh_process.is_alive():
                refresh_process.terminate()

    return WorkloadResult(
        protocol, variant, n, threshold, batch_size,
        elapsed, successes, attempts,
        successes / elapsed, attempts / elapsed,
        successes / attempts if attempts else 0.0,
        _percentile(latencies, 0.50), _percentile(latencies, 0.95),
        latency_ms, jitter_ms, control_latency_ms, operation_timeout,
        slot_seconds, seed, fallback_operations, len(refresh_durations),
        sum(refresh_durations), max(refresh_durations or (0.0,)),
        refresh_logical_bytes,
    )


__all__ = [
    "WorkloadResult", "groundhog_permutation", "reboot_group_size",
    "run_workload",
]
