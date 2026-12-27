# Azure trace window redesign: frozen protocol (2026-12-27)

Status: frozen before any simulator run for this design. It replaces the single
window in [AUTOSCALER_AZURE_20261226.md](AUTOSCALER_AZURE_20261226.md), which
stays as a superseded record and is not edited.

## Why the window is redesigned

The 2026-12-26 window selected the two busiest functions in minutes 0 to 4 of
day 1. Their offered load was about 2,360 requests per second, against a
configured capacity of 80 requests per second (2 functions times 8 instances
times 5 requests per second). Every policy saturated, so that run did not
compare them.

A check of the day-1 counts, made before this protocol was written, showed
that the cause is the selection rule and not the choice of minutes. In all 288
non-overlapping five-minute windows of day 1, the two busiest functions alone
offer between 27 and 40 times the configured capacity. Moving the window cannot
fix this. The redesign therefore changes which functions are selected: it keeps
the simulator's capacity, service time, policies and horizon unchanged.

## Load band

Per-function capacity is maximum instances (8) divided by service time (0.2 s),
which is 40 requests per second. Over the 300 s horizon the band is 0.5x to
1.5x of that, or 6,000 to 18,000 requests per function.

## Window

Non-overlapping five-minute windows of day 1, starting at multiples of five
minutes (288 windows). The window is the one with the most functions whose
window total lies in the band; ties go to the earliest start. The scan is
`research/simulation/azure_window_scan.py`, and its output is
`experiments/results/azure-band-20261227/window-scan.json`.

Selected: start minute 860 (14:20 to 14:25 of day 1), with 63 in-band
functions. The next best windows have 62, 61 and 61 in-band functions.

## Load regimes

The same window is used for three regimes, each a separate imported trace:

| Regime | Target per function (requests) | Achieved requests (two functions) | Achieved offered load / configured capacity |
| --- | ---: | ---: | ---: |
| 050 | 6,000 | 12,035 | 0.50 |
| 100 | 12,000 | 24,205 | 1.01 |
| 150 | 18,000 | 34,035 | 1.42 |

Regime 150 does not reach its target. Its two nearest functions in the window
total 34,035 requests, below the 36,000 target, so its achieved ratio is 1.42.
This was found when the traces were generated, before any simulator run, and the
target is not changed to match. The achieved ratios above are the ones used in
the analysis.

For each regime, the converter (`research/simulation/azure_trace.py`, with the
`target_per_function` option) selects the two functions whose window totals are
closest to the target, with ties broken by row key. Functions with no requests
in the window are excluded. Arrivals inside each minute are placed uniformly at
random from seed 20270960, the same seed as the earlier converter run.

Configs: `experiments/configs/azure-band-050-20261227.json`,
`azure-band-100-20261227.json`, `azure-band-150-20261227.json`.

## Simulator run

`experiments/configs/scaler-azure-band-20261227.json` keeps the earlier
simulator settings: seed 20270970, 5 trials, 8 sessions, the synthetic `uniform`
workload, 300 s duration, 1 s epoch, 0.2 s service, 0.8 s cold start, 1 to 8
instances per function, 2 functions, queue limit 128, SLO 1.5 s, and the
hypothetical price of 1e-5 per instance-second. Its `imports` list holds the
three regime traces.

Output: `experiments/results/scaler-azure-band-20261227/`, which must not exist
before the run.

## Analysis

The analysis is descriptive. Each trial replays the same imported trace. In the
earlier run the five trials gave identical numbers, so they add no information
about spread, and the trials are not independent samples of the workload. The imported trace has no independent
labelled sessions, so no inference is evaluated. Report the same metrics as the
earlier run for each regime and policy: completed, dropped, instance-seconds,
hypothetical cost, p95 of completed requests, SLO violation rate, and cold
starts.

Checks before reading results:

1. Each regime's imported trace has two functions, each with a window total
   inside 6,000 to 18,000 requests, and the achieved offered-load ratio is within
   0.01 of the value in the table above.
2. The simulator completes all three imports without error.

A regime distinguishes the policies only if the largest difference in SLO
violation rate between any two policies is at least 0.01 (absolute). This
threshold is fixed here, before the run. A regime where all policies saturate is
reported as not distinguishing, whatever its numbers.

## Limitations

- The imported trace is one fixed window, so trial spread reflects only the
  simulator seed. Arrival placement inside each minute is fixed by the converter
  seed.
- Function selection uses counts from the public trace only. It does not use
  simulator outcomes.
- Prices are hypothetical. Simulated seconds are not measured latency.
- The result describes this window of one trace. It is not a general claim about
  the Azure workload.
