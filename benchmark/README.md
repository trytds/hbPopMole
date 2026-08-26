# How to benchmark?

* Add a file in this folder with the prefix `test_benchmark` in the name.
* Follow other benchmarks already written on how to write benchmark code. You can also refer to the [official documentation](https://pytest-benchmark.readthedocs.io/en/latest/).
* To run all benchmarks: `pytest -v benchmark`
* To run a single benchmark: `pytest -v benchmark -k <benchmark_method_name>`

## hbPopMole communication complexity

Run the Algorithm 1--4 amortization checks with the repository Python:

```console
python -m pytest -q benchmark/test_benchmark_hbpopmole_communication.py -s
```

The test reports two different kinds of evidence:

- structural/model counters from `theoretical_counts`, suitable for asymptotic
  scaling plots over `(n,t,d,B)`;
- serialized transcript measurements from `measure_hbpopmole_acss` and
  `measure_hbdpss`, suitable for bytes/secret comparison plots.

Use `B=Theta(n)` for the ACSS amortization experiment and `B=Theta(n^2)` for
the hbDPSS experiment, matching the regimes stated in the paper. Always report
both total bytes and bytes per secret. The measured cryptographic tests require
the local `pypairing` and NTL extensions; they are skipped when those native
modules are unavailable.
