# Groundhog-style hbPopMole availability evaluation

## Question and primary metric

The experiment asks how much application throughput hbPopMole spends to keep
threshold cryptosystems available during randomized reboots in an asynchronous
network.  The primary outcomes are successful DiSE encryptions/second and
successful BLS threshold signatures/second, measured over wall-clock time.

For protocol `P`, node count `n`, application threshold `M`, batch size `B`,
and network profile `L`, report

```
overhead = 100 * (1 - Q_hbPopMole(P,n,M,B,L) / Q_vanilla(P,n,M,B,L))
```

where `Q` counts only successfully completed and verified operations.  Also
report attempted operations/second, success ratio, p50/p95/p99 latency, and
the longest interval with no successful operation.  Groundhog's published
"less than 7%" result is a paper reference, not a same-machine baseline.  The
public Groundhog artifact contains reboot/liveness integration for DiSE but no
executable proactive-share-refresh implementation.  Its Figure 10/11 result
must therefore be compared first with `hbpopmole-online`; the additional
hbDPSS cost is reported separately and in `hbpopmole-full`, rather than
silently treating Groundhog's number as if it included PSS.

## Independent variables

- Applications: DiSE encryption and BLS threshold signing.
- Nodes: `n = 4, 8, 12, 16, 18`.
- Application threshold: `M = 2, ..., n-1`.
- Batch of independent master secrets: main curve `B=1`; batch sensitivity
  `B=10,100,1000` (or exactly the batch sizes in the completed hbDPSS study).
- Reboot slot: `r=30s`, matching Groundhog.
- Network profiles:
  - `local`: no injected delay, used to reproduce Groundhog's direction and
    approximate overhead on this machine;
  - `async-mild`: 10 ms one-way median with 5 ms jitter;
  - `async-tail`: the same median plus reproducible long-tail delays and
    temporary link stalls.  Protocol correctness must not depend on a delay
    bound.  A client deadline is used only to account for failed requests.

`B` is not the graph's threshold axis.  It is the number of independent
application keys whose shares hbDPSS refreshes in one batch.  A request stream
cycles through the `B` keys, so vanilla and framework runs process the same
key mix and offered load.  Both aggregate ops/s and per-key ops/s are retained.
For BLS this is exactly `B` field secrets.  One NPR03 DiSE master key contains
`C(n,n-M+1)` replicated AES subkeys, so a batch of `B` DiSE instances requires
hbDPSS to transfer `B*C(n,n-M+1)` secrets.  Reporting only `B` for DiSE would
substantially undercount its refresh workload, especially near middle
thresholds.

## Paired variants

Every cell uses identical keys, requests, random seed, network trace, reboot
permutation, CPU allocation, and container image.

1. `vanilla`: no reboot framework.  As in Groundhog Figures 10--11, the client
   sends each request to all `N` nodes and accepts the first `M` valid replies.
2. `groundhog`: Groundhog's synchronous reboot schedule and liveness
   bookkeeping; the client contacts `M` known-live nodes.  This is a
   same-machine reproduction/control, not a reuse of the paper's numbers.
3. `hbpopmole-online`: asynchronous reboot/liveness path without share
   refresh.  This decomposition isolates scheduler and bookkeeping overhead.
4. `hbpopmole-full`: the same online path plus real hbDPSS refresh/recovery of
   all `B` application shares.  Only this variant is used for the paper's main
   hbPopMole overhead claim.

The main figures show `vanilla`, same-machine `groundhog`, and
`hbpopmole-full`.  The online-only variant appears only in a component-cost
figure.

Groundhog can outperform vanilla at high `M`: vanilla makes all `N` responders
compute and returns the first `M`, while liveness-aware variants contact only
`M` known-live responders.  The runner must preserve this distinction for
both BLS and DiSE.

## Measurement boundary

Key generation, initial secret sharing, container startup, and warm-up are
outside the timed region.  The timed region includes:

- application requests and verification;
- network delay and retransmission/reselection after a reboot boundary;
- liveness/reboot bookkeeping;
- every hbDPSS batch refresh, missing-share recovery, epoch switch, and the
  resulting CPU/network contention;
- downtime while nodes reboot.

Use a saturated single initiator for the Groundhog-compatible result.  A
pipelined-load sensitivity experiment may be added separately.  Run at least
four 30-second reboot slots after warm-up and ensure that every scheduled node
actually reboots at least once.  Use at least five paired repetitions.  Rotate
variant order within each `(protocol,n,M,B,network)` block and bootstrap a 95%
confidence interval over paired throughput ratios.

The primary throughput is

```
successful verified operations / timed wall-clock seconds
```

Do not use `attempts / seconds` as availability throughput.  Groundhog's
public DiSE driver prints `trials / elapsed` even when it records aborts, so
both counters are kept to make the reproduction auditable.

## Application and asynchronous fault thresholds

`M` and the hbDPSS asynchronous fault budget `f` are different parameters.
The application sharing degree is `d=M-1`, while the current construction
requires

```
f <= d < n-f.
```

Consequently, a full `M=2,...,n-1` sweep cannot keep one fixed maximal `f`.
The full-sweep figure must record

```
f_eff = min(f_max, M-1, n-M)
```

at every point.  A second fixed-f figure includes only the valid interval and
is the figure used for claims made at a constant fault guarantee.  Hiding this
change would incorrectly claim the same asynchronous resilience at `M=n-1`.

## Required output and plots

Each raw row contains protocol, variant, `n`, `M`, `d`, `f`, `B`, network
profile/trace seed, reboot seed, elapsed time, successful/attempted operations,
throughput, success ratio, latency quantiles, outage duration, refresh count,
refresh durations, recovered-share count, bytes sent/received, and software
revision.

Produce:

1. DiSE successful encryptions/s versus `M`, one panel per `n`.
2. BLS successful signatures/s versus `M`, one panel per `n`.
3. Overhead versus vanilla, with paired 95% confidence intervals.
4. Availability and p99 latency versus `M` under asynchronous profiles.
5. Batch sensitivity (`B=1,10,100,1000`) and refresh-time breakdown.
6. Fixed-f support region and the effective `f` used by the full sweep.

A negative overhead is a speedup, but is reported as such only when the paired
confidence interval remains below zero.

## Implementation gate in this workspace

`experiments.availability_workload` currently executes real distributed BLS
and DiSE-style DPRF requests and the reboot/liveness path.  Its BLS backend now
uses the BLS12-381 scalar field shared by hbDPSS, and vanilla sends to all `N`
nodes as required by the Groundhog comparison.

`experiments.dpss_refresh_session` now keeps Algorithm 1--4 state across
epochs.  The `hbpopmole-full` BLS path executes a real batch refresh in the
timed interval, atomically installs every refreshed local share, changes the
committee interpolation points, and verifies subsequent signatures under the
unchanged public key.  This is an integrated reference-executor measurement,
but `honeybadgermpc.hbdpss.HbDPSS.NETWORK_IMPLEMENTATION` remains
`paper-reference-executor`: encrypted network transport and real MVBA are not
yet connected, so the result is not yet the final distributed-network claim.

DiSE has an additional adapter boundary.  NPR03 uses replicated AES DPRF
subkeys, not Shamir shares.  Installing hbDPSS's Shamir output as though it
were a DiSE subkey would change the protocol and invalidate the comparison.
Until an explicit DPRF key-transfer/re-keying construction is selected,
`hbpopmole-full` rejects DiSE instead of reporting a misleading number.  The
DiSE `hbpopmole-online` experiment remains valid for the Groundhog-compatible
reboot/liveness overhead.  Separately timing hbDPSS and subtracting that time
from DiSE throughput is only an estimator and must be labelled as such.

## Staged execution

1. Correctness smoke: `n=4`, `M=2,3`, short slots, all operations verified.
2. Groundhog reproduction: local profile and exact Figure 10/11 node sets.
3. Integrated pilot: `n=4`, `M=2,3`, `B=1,10`, at least four real slots.
4. Threshold pilot: low/middle/high `M` for every `n` and both applications.
5. Full matrix only after refresh counters, epoch transitions, and availability
   invariants pass the pilot gates.

Example online-path diagnostic (not the full hbPopMole experiment):

```bash
python -m experiments.run_availability_workload \
  --protocols bls,dise --variants vanilla,groundhog,hbpopmole-online \
  --nodes 4 --thresholds all --duration 120 --slot-seconds 30 \
  --latency-ms 10 --jitter-ms 5 --control-latency-ms 10 \
  --operation-timeout 2 --repeat 5 \
  --output results/availability/workload-n4-online-only.csv
```
