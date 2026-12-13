# hbPopMole high-threshold experiments  

## 📄 Paper & Resources

| Resource | Link | Description |
| --- | --- | --- |
| **Full Paper (Local)** | [**Download PDF**](./Full_paper-hbPopMole.pdf?raw=true) | The full version of the hbPopMole paper, hosted in this repository. |

Data/mask and packed-recovery layers use independent generator domains so  
the public cross-layer commitment is homomorphically derived, not supplied  
independently by the dealer.
- ZK evaluation and cross-layer arguments use `BatchBulletproof` from  
`proof.py`, backed by the recursive IPA implementation in `proofs.py`.
- Algorithms 1--2: `HbPopMoleACSS.prepare_dealer_state`, transcript  
verification, and packed recovery from `t+1` helpers.
- Algorithm 3: two independent hbPopMole-ACSS states with common anchors and  
cross-committee anchor certificates.
- Algorithm 4: `m=ceil(B/(n-2t))`, `n-t` selected DCACSS dealers, Cauchy  
hyper-invertible extraction, masked opening, refreshed-state derivation,  
and final secret-preservation verification.
Every timed run aborts rather than writing a CSV row if transcript validation,
packed recovery, anchor certificates, or final secret reconstruction fails.
## Run one data point in VSCode
1. Install Docker Desktop and the VSCode extensions **Docker** and   
**Python**. Start Docker Desktop and wait until the engine is running.
2. Open this repository folder in VSCode.
3. Select **Terminal > Run Task**.
4. Run **hbDPSS: Build experiment image** once. The first build compiles the   
Rust BLS12-381 wrapper and NTL extension and can take a long time.
5. Run **hbDPSS: Smoke test Algorithms 1-4**.
6. Run **hbDPSS: One ACSS data point (n=4, B=10)** and then   
**hbDPSS: One DPSS data point (n=4, B=10)**.
7. Open `results/acss-smoke.csv` and `results/dpss-smoke.csv` in VSCode.
The Compose service pins the container to logical CPU 0 and sets the native
math/Rust thread counts to one, matching Long Live's single-core setup. Close
CPU-heavy applications and keep the laptop plugged in while collecting final
rows.
Equivalent terminal commands are:
```powershell
docker compose build honeybadgermpc
docker compose run --rm -e PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 honeybadgermpc python -m pytest -q tests/test_hbpolycommit_batch_bulletproof.py tests/test_paper_high_threshold_experiment.py
docker compose run --rm honeybadgermpc python -m experiments.run_high_threshold --protocol acss --n 4 --batch-size 10 --output results/acss-smoke.csv
docker compose run --rm honeybadgermpc python -m experiments.run_high_threshold --protocol dpss --n 4 --batch-size 10 --output results/dpss-smoke.csv
```
## Produce the comparison table
After smoke tests pass, run the VSCode task **hbDPSS: Long Live
high-threshold table (B=1000)**. It uses the Long Live committee sizes for
which high-threshold numbers were published (`n=4,10,19`), `d=2t`, `B=1000`,
and three repetitions.
The resulting `results/high-threshold-table.csv` contains computation time,
logical serialized communication, throughput, and the speedup over Long Live
Table 3. Long Live did not publish a standalone ACSS timing in Table 3, so the
baseline and speedup columns are intentionally empty for ACSS rows.
For crash experiments run:
```powershell
docker compose run --rm honeybadgermpc python -m experiments.run_high_threshold --protocol dpss --n 4 10 19 --batch-size 1000 --fault-case t-crash --repeat 3 --output results/high-threshold-crash.csv
```
Use the same physical machine, Docker image, CPU-affinity policy, batch size,
and repetition count for every scheme. Report medians as the primary result
and retain all raw rows. The CSV communication field is logical serialized
traffic; it is not a packet capture and should be labelled accordingly.
