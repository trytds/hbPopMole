# hbPopMole Algorithms 1--4 implementation map

The executable Algorithms 1--4 experiment is
`experiments/high_threshold.py`; correctness gates are in
`tests/test_paper_high_threshold_experiment.py`. The inherited asynchronous
`avss` and `dpss` coroutines remain compatibility code and are not used to
produce the paper comparison CSV.

The cryptographic backend is split explicitly into:

- `honeybadgermpc/poly_commit_log.py::HbPolyCommit`: the hbACSS-derived,
  paired polynomial commitment with independent data/recovery generator
  domains.
- `honeybadgermpc/proof.py::BatchBulletproof`: the improved double-batch
  Bulletproof/IPA transcript. The recursive IPA engine remains in
  `honeybadgermpc/proofs.py`.

## Legacy implementation

`acss_ped_lt_batch.py` dispersed one encrypted degree-`t` share vector and
used the same vector for reconstruction.  It had no separate recovery layer,
so changing the data polynomial to degree `d` made its `t+1` recovery invalid.

`acss_dcr_ped_batch.py` was a single-committee Pedersen ACSS.  The old DPSS
called it twice with the same constants, but did not bind the calls with a
common anchor digest or a cross-committee completion certificate.

`dpss_ped_ht_batch.py` selected completed dealers with one ABA per dealer,
applied a Vandermonde-like matrix to local shares, reconstructed each masked
degree-`d` secret, and sent the entire opening to the new committee.  It only
returned `(shares, shares_hat)`, losing the ACSS recovery state required for a
subsequent transition.

## Paper implementation

### Algorithms 1--2: `honeybadgermpc.hbpopmole_acss`

`ACSSDealerState` separates:

- degree-`d` data polynomials `Phi`;
- degree-`t` auxiliary masks `A`;
- degree-`t` recovery polynomials `Q[target][block]`, each packing `t+1`
  evaluations of `Psi = Phi + A`;
- public anchors and commitments;
- the complete retained local recovery state.

`prepare_dealer_state`, `verify_dealer_state`, and `recover` correspond to the
dealer, cross-layer verification, and packed recovery portions of Algorithms
1--2.  In particular, `recover` consumes exactly `t+1` helper states even when
the data degree is `d > t`.

### Algorithm 3: `honeybadgermpc.dcacss`

`prepare_dual_state` creates independent old/new hbPopMole-ACSS states bound
to the same Pedersen anchors. `certify` and `verify_certificate` implement the
cross-committee `ANCHOR` threshold condition.

### Algorithm 4: `honeybadgermpc.hbdpss`

`agree_completed` models the validated MVBA output, `extract_mask_pair`
applies identical hyper-invertible coefficients to ordinary, hatted, and
auxiliary state components, and `derive_refreshed_state` opens `S+R`, computes
`S' = M-R'`, sets `A_S'=-A_R'`, and derives a complete packed recovery state
for the new committee.

## Transport boundary

The original asyncio RBC/ABA classes remain as compatibility transports.  The
paper-level state code is intentionally separated from them so algebraic tests
can verify Algorithms 1--4 independently.  Integrating the new state objects
into encrypted AVID payloads and replacing the legacy per-dealer ABA wrapper
with the configured MVBA implementation are transport tasks, not changes to
the state equations above.

## Verification status (2026-08-14)

- `python -m compileall -q honeybadgermpc benchmark`: passes.
- Core files pass `py_compile` and Flake8 fatal-error checks.
- The current high-threshold benchmark imports `HbDPSS` but invokes the
  inherited legacy `dpss()` coroutine. It therefore does **not** establish
  end-to-end Algorithm 4 conformance.
- The Algorithm 1 cross-layer witness equation and logarithmic IPA are present,
  but the optimized `C_i^cl` still needs a proof-level binding to the existing
  `C^Phi`, `C^A`, and `C^Q` commitments before the network path is secure.
- Native end-to-end execution is currently blocked in this workspace by the
  missing `pypairing` and NTL extension builds.
