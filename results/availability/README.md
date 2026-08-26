# Availability result status

Only datasets explicitly marked `paper` after paired repetitions and artifact
verification may be used in the manuscript.  Current files are pilots.

- `workload-correctness-smoke.csv`: one-second transport/verification smoke.
- `bls-full-integration-smoke.csv`: first B=1 epoch-install smoke.
- `bls-full-b10-integration-smoke.csv`: first B=10 epoch-install smoke.
- `bls-n4-m2-b10-fourway-smoke.csv`: shortened two-second-slot diagnostic.
- `bls-n4-m2-b10-r30-pilot.csv`: first 30-second-slot pilot.  Vanilla,
  Groundhog and online-only rows are usable as diagnostics.  Its full row was
  launched before hbDPSS moved to a separate process and must not be reported.
- `bls-n4-m2-b10-r30-full-process-pilot.csv`: corrected separate-process full
  BLS rerun; still one repetition.
- `dise-n4-m2-b10-r30-online-pilot.csv`: DiSE online-layer pilot.  It does not
  include hbDPSS because NPR03 replicated subkeys need a protocol-specific
  transfer/re-key adapter.

The 10+/-5 ms application network with a 10 ms control plane is an asynchronous
stress profile.  It is not the Groundhog-paper reproduction profile.  The
same-machine Groundhog reproduction uses local application/control networking
and keeps the published 6--7% only as an external reference.
