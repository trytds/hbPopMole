# Same-machine hbDPSS vs. Long Live at n=4

Configuration: fault-free, `n=4`, `t=1`, `d=2`, and Docker CPU affinity set
to logical CPU 0. Each implementation uses its native Docker environment:
hbDPSS uses Python 3.7.3 on Debian 9, while the locally available authors'
Long Live image uses Python 3.7.13 on Debian 11.

| Batch | hbDPSS elapsed (s) | Long Live local elapsed (s) | Same-machine speedup | hbDPSS secrets/s | Long Live secrets/s |
|---:|---:|---:|---:|---:|---:|
| 10 | 3.557 | 134.326 | 37.759x | 2.811 | 0.074 |
| 100 | 23.929 | 1,252.548 | 52.344x | 4.179 | 0.080 |
| 1000 | 541.273 | Interrupted; no result | Pending | 1.847 | Pending |

The first local `B=1000` Long Live attempt ran for about 2 hours 53 minutes but
was interrupted by a Windows reboot at 2026-08-17 03:09 CST. The container was
marked `Exited (255)` without a Python traceback, `OOMKilled` was false, and no
result JSON was written. The protocol has no checkpoint, so this partial wall
time is not a benchmark result. Container `longlive-n4-b1000` is preserved and
configured with restart policy `unless-stopped`, but its restart is currently
awaiting user authorization.

## Measurement method

- hbDPSS uses `experiments.run_high_threshold` and its `elapsed_seconds`
  interval, which excludes construction of the existing input shares.
- Long Live uses the local `dpss-dpss:latest` image with image ID
  `sha256:8e23ae5597b2f1c8d99153c5e7d3bbb13b0ebb0a442070457fc68c11af1ff25d`.
  Its embedded Git origin is `https://github.com/tyurek/dpss.git` and its
  checked-out commit is `e1438b37a4d80a4a23ebea63bfdc47583ae3a827`.
- `experiments/run_longlive_same_machine.py` reproduces the fault-free body of
  the image's `benchmark/test_benchmark_dpss_ped_batch.py`. It replaces only
  pytest-benchmark's repeated calibration with one explicit `perf_counter`
  interval and makes batch size configurable.
- The single-shot wrapper was checked at `B=10`: it measured 134.326 seconds,
  versus 134.936 seconds from the unmodified pytest-benchmark path (0.45%
  difference).
- Paillier key generation and construction of initial shares are recorded as
  `setup_seconds` but excluded from the DPSS transfer interval in both the
  table and the speedup.

## Published-paper reference (not the same-machine result)

Long Live Table 3 reports 3,172.75 seconds for high-threshold, fault-free,
`n=4`, `B=1000` on the paper authors' Intel i5-1135G7 laptop. This value is
retained only for provenance and must not be used as the primary speedup once
the local `B=1000` run completes.

All current rows are single runs. Run at least three repetitions and report
medians before using the numbers as final paper results.
