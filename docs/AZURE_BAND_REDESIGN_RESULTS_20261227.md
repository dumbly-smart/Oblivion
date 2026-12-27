# Azure band-window redesign: results (2026-12-27)

Protocol: [AZURE_BAND_REDESIGN_PROTOCOL_20261227.md](AZURE_BAND_REDESIGN_PROTOCOL_20261227.md),
frozen in commit `e603b9cb6` before this run. Output:
`experiments/results/scaler-azure-band-20261227/`. The earlier single-window run
([AUTOSCALER_AZURE_20261226.md](AUTOSCALER_AZURE_20261226.md)) is superseded and
not edited.

This is a descriptive comparison of three load regimes from one trace window. It
is not an inference result, the imported trace has no labelled sessions, and
prices are hypothetical.

## What changed

The earlier run saturated every policy at about 29 times configured capacity. The
redesigned inputs reach three achieved load ratios against the same configured
capacity (80 requests per second, 300 s horizon):

| Regime | Arrivals | Achieved offered load / capacity |
| --- | ---: | ---: |
| 050 | 12,035 | 0.50 |
| 100 | 24,205 | 1.01 |
| 150 | 34,035 | 1.42 (target was 1.5; see the protocol) |

## Results

Metrics are from trial 0. Every policy except `noisy` gave identical numbers in
all five trials. `noisy` varies with its per-trial seed, and its ranges are given
in the notes below.

### Regime 050 (0.50x)

| Policy | Completed | Dropped | Unfinished | Instance-s | Cost (hyp.) | p95 (s) | SLO violation | Cold starts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| naive | 12,024 | 0 | 11 | 3,722 | 0.0372 | 0.418 | 0.00241 | 369 |
| ewma | 12,024 | 0 | 11 | 3,736 | 0.0374 | 0.320 | 0.00241 | 136 |
| quantized | 12,024 | 0 | 11 | 4,205 | 0.0421 | 0.279 | 0.00241 | 74 |
| noisy | 12,024 | 0 | 11 | 3,747 | 0.0375 | 0.374 | 0.00241 | 299 |
| fixed | 2,998 | 8,779 | 258 | 600 | 0.0060 | 25.80 | 0.99867 | 0 |

### Regime 100 (1.01x)

| Policy | Completed | Dropped | Unfinished | Instance-s | Cost (hyp.) | p95 (s) | SLO violation | Cold starts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| naive | 20,595 | 3,399 | 211 | 4,567 | 0.0457 | 3.390 | 0.54770 | 116 |
| ewma | 20,596 | 3,397 | 212 | 4,576 | 0.0458 | 3.390 | 0.54385 | 53 |
| quantized | 20,602 | 3,390 | 213 | 4,748 | 0.0475 | 3.391 | 0.53253 | 28 |
| noisy | 20,596 | 3,397 | 212 | 4,560 | 0.0456 | 3.390 | 0.54385 | 109 |
| fixed | 2,998 | 20,949 | 258 | 600 | 0.0060 | 25.80 | 0.99930 | 0 |

### Regime 150 (1.42x)

| Policy | Completed | Dropped | Unfinished | Instance-s | Cost (hyp.) | p95 (s) | SLO violation | Cold starts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| naive | 23,872 | 9,905 | 258 | 4,786 | 0.0479 | 3.391 | 0.99956 | 14 |
| ewma | 23,872 | 9,905 | 258 | 4,786 | 0.0479 | 3.391 | 0.99956 | 14 |
| quantized | 23,872 | 9,905 | 258 | 4,786 | 0.0479 | 3.391 | 0.99956 | 14 |
| noisy | 23,872 | 9,905 | 258 | 4,786 | 0.0479 | 3.391 | 0.99956 | 14 |
| fixed | 2,998 | 30,779 | 258 | 600 | 0.0060 | 25.80 | 0.99956 | 0 |

Arrivals equal completed plus dropped plus unfinished in every row. Completed
counts at 1.42x match the earlier saturated run.

## Reading the results

- **0.50x:** every adaptive policy completes all but 11 requests with no drops.
  Their SLO violation rates are 0.00241 to 0.00258, a spread of 0.00017 across
  all adaptive policies and trials. Cost and cold starts still differ: naive
  records 369 cold starts and quantized uses the most instance-seconds (4,205).
  The fixed policy is cheapest but drops 73 percent of arrivals.
- **1.01x:** the adaptive policies separate. Their SLO violation rates run from
  0.53253 (quantized) to 0.54770 (naive), a spread of 0.01516 in trial 0. The
  `noisy` policy moves from 0.54385 to 0.55683 across trials. Cold starts range
  from 28 to 116. Drops are 3,390 to 3,399 for every adaptive policy.
- **1.42x:** all adaptive policies give identical outputs, so this regime does not
  separate them. Their maximum queue length is 256 in every case, the same as the
  earlier saturated run.

## The frozen decision rule

The protocol says a regime distinguishes the policies if the largest SLO
difference between any two policies is at least 0.01.

Taken literally, regimes 050 and 100 pass, but only because the `fixed` policy is
in the comparison. Regime 150 fails: all five policies read 0.99956, a spread of
0.00000. Its SLO violation rate is about 0.99 in every regime, against
0.00241 to 0.99956 for the others. The adaptive-only spreads are:

| Regime | Largest SLO difference, all policies | Largest SLO difference, adaptive only |
| --- | ---: | ---: |
| 050 | 0.99626 | 0.00017 (does not reach 0.01) |
| 100 | 0.46676 | 0.01516 (reaches 0.01) |
| 150 | 0.00000 | 0.00000 (does not reach 0.01) |

The protocol did not exclude `fixed` from the rule, which was a gap in the
protocol. The rule is reported as written, and this adaptive-only column is the
more informative reading. Under it, only the 1.01x regime separates the adaptive
policies, and only by 0.015 in one window.

## Limitations

- One five-minute window of one trace. The conclusions describe this window only.
- Only `noisy` varies across trials, through its seed. The other policies are
  deterministic on a fixed input, so five trials add little.
- The `noisy` policy is the legacy policy with no adjacency, sensitivity or
  composition guarantee in this run.
- Costs are hypothetical instance-seconds at 1e-5 per second, not a bill.
- Regime 150 reaches 1.42x, not 1.5x, because two functions cannot reach the
  target. This is stated in the protocol.
- The synthetic `uniform` workload in the same run passed its positive control
  (balanced accuracy 0.9993). It is a separate experiment.

## Files

Committed in `experiments/results/scaler-azure-band-20261227/`: `report.json`,
`config.json`, `artifact-sha256.json`, `observer.jsonl.gz`,
`pareto-intensity.png`. The files `private.jsonl.gz` and
`workloads-private.jsonl.gz` hold private records and are not committed, as in the
earlier run.

Reproduce: `.venv/bin/python -m research.simulation.run experiments/configs/scaler-azure-band-20261227.json OUTPUT_DIR`,
with `OUTPUT_DIR` new. The run took 28 seconds on this host.
