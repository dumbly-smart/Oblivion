# Azure Functions 2019 window in the autoscaler simulator (2026-12-26)

> Per-minute public counts with assumed arrival times inside each minute, run through a simulator with hypothetical prices.

This is a single five-minute replay. It is not a production trace replay and it
gives no real workload cost. The simulator's prices are hypothetical, and
arrival times inside each minute are assumed uniform. The imported trace has no
independent labelled sessions, so no inference is evaluated (the report says
`not evaluated: imported trace lacks independent labeled sessions`).

**Result in one line:** the selected window offers about 29 times the configured
capacity, so every policy saturates. The run therefore does not distinguish the
scaling policies on this trace.

## Source

- Dataset: Azure Functions 2019 trace (Shahrad et al., USENIX ATC 2020), release
  `dataset-functions-2019`:
  <https://github.com/Azure/AzurePublicDataset/releases/tag/dataset-functions-2019>
- Licence: CC-BY-4.0, from the `Azure/AzurePublicDataset` repository licence
  (checked with `gh api repos/Azure/AzurePublicDataset/license`).
- Archive: `azurefunctions_dataset2019_azurefunctions-dataset2019.tar.xz`,
  142,968,140 bytes, SHA-256
  `aff8b3ca7240a41a109e4ee598e0a96e45fcb92e7b8395ac19cb3748cd260d89`.
  The archive was downloaded to a scratch directory outside the repository and is
  not committed.

## Window and why it is this window

The converter (`research/simulation/azure_trace.py`) reads the per-minute counts
in place, refuses more than 1,000,000 imported requests, and ranks functions by
total count over the window. It uses at most 16 functions. The configuration
used the day-1 file, minutes 0 to 4 (five minutes), and the two busiest
functions by total count in that window.

Larger windows were refused by the 1,000,000-request cap, which is what forced
the choice:

| Window (day 1) | Requests, top-2 functions | Outcome |
| --- | ---: | --- |
| Hour 10 (minutes 600 to 659) | 9,089,717 | refused by the 1,000,000 cap |
| 10-minute windows (several) | 1.39M to 1.53M | refused by the cap |
| Minutes 0 to 4 (chosen) | 707,878 | imported |

So the window is set by the cap, not by a choice of load. The chosen window has
a load far above the configured simulator capacity (see below). A window with a
load the simulator can serve would need a different selection rule, and that is
a decision for the owner (see Decisions).

## Configuration

`experiments/configs/scaler-azure-20261226.json`: seed 20270970, 5 trials, 8
sessions, workload `uniform` (synthetic, also in the same run; see below),
simulation duration 300 s, epoch 1 s, service time 0.2 s, cold start 0.8 s,
initial 1 instance, maximum 8 instances per function, 2 functions, queue limit
128, SLO 1.5 s, price 1e-5 per instance-second (hypothetical).

The converter seed is 20270960 (`azure-trace-config.json`). It controls the
uniform placement of arrivals inside each minute.

Configured capacity: 2 functions × 8 instances × (1 / 0.2 s) = **80 requests per
second**. Offered load in the imported window: 707,878 requests / 300 s ≈
**2,360 requests per second**, about 29 times capacity.

## Result (imported window, trial 0 of 5)

Each trial replays the same imported file, so all five trials give identical
numbers. Five trials add no information for this input.

| Policy | Completed | Dropped | Instance-seconds | Cost (hypothetical) | p95 (s) | SLO violation rate | Cold starts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| naive | 23,872 | 683,748 | 4,786 | 0.04786 | 3.40 | 0.99998 | 14 |
| ewma | 23,872 | 683,748 | 4,786 | 0.04786 | 3.40 | 0.99998 | 14 |
| quantized | 23,872 | 683,748 | 4,786 | 0.04786 | 3.40 | 0.99998 | 14 |
| noisy (legacy) | 23,872 | 683,748 | 4,786 | 0.04786 | 3.40 | 0.99998 | 14 |
| fixed | 2,998 | 704,622 | 600 | 0.006 | 25.80 | 0.99998 | 0 |

Arrivals were 707,878 for every policy. Unfinished at the horizon: 258.
Maximum queue length: 256 (the queue limit is 128 per function).

What this shows:

- Every adaptive policy scales to the maximum and stays there. Their outputs are
  identical, so the run does not separate them.
- The adaptive policies drop 96.6 percent of arrivals at the queue limit, and
  the fixed policy drops 99.6 percent. The SLO violation rate counts drops,
  unfinished requests and late completions, over all arrivals, so it is 0.99998.
  The p95 and p99 columns cover completed requests only.
- The fixed policy's lower cost comes from running fewer instances (one per
  function), not from better scaling. Its completed count is far lower.
- The cost figures use a hypothetical price and simulated instance-seconds. They
  are not a bill and not a measured cost.

## Same run: synthetic `uniform` workload

The configuration also includes the synthetic `uniform` workload with five
trials. Its numbers are in `report.json` under `summary` and `trial_metrics`.
They are a separate experiment and are not the Azure result. The synthetic
positive control in the report passes (balanced accuracy 0.9993 on the intensity
task).

## Files

Committed (`experiments/results/scaler-azure-20261226/`): `report.json`,
`config.json`, `artifact-sha256.json`, `observer.jsonl.gz`,
`pareto-intensity.png`. Also committed, in `experiments/results/azure-trace-scenario-20261226/`:
`azure-trace-config.json` and `azure-trace-manifest.json`. The manifest records
the archive SHA-256, the window, the selected function keys and the output
SHA-256 (`e626662b6f5e81853a0b4875964d5ecf43987a18bd6b276b045d860f9b0215a2`).

Not committed:

- `azure-trace-imported.csv` (14.5 MB, derived from the archive; regenerate it
  from the archive and manifest).
- `private.jsonl.gz` (166 MB) and `workloads-private.jsonl.gz`. These hold the
  private records of the imported replay. Their hashes are in
  `artifact-sha256.json`. They stay local, as the private boundary requires.

## Reproduce

    python -I research/simulation/azure_trace.py ARCHIVE experiments/results/azure-trace-scenario-20261226/azure-trace-config.json OUTPUT.csv MANIFEST.json
    .venv/bin/python -m research.simulation.run experiments/configs/scaler-azure-20261226.json experiments/results/scaler-azure-20261226

`ARCHIVE` is the downloaded `.tar.xz`. The simulator output directory must not
exist beforehand.

Provenance recorded in `report.json`: the four simulator source files used by
this run have the SHA-256 values in `provenance.source_sha256`. I checked that
they match the current files. `provenance.git_head` is `ce6733ed2`, and
`git_dirty` is `true`, because the run was made before later commits. The
hashes, not the commit, identify the code.

## Limitations

- Function-affine, fixed-service, single-request workers. No runtime, ORAM or
  network integration. Times are simulated seconds, not measured latency.
- Requests still in the queue at the horizon count as SLO violations.
- Prices are hypothetical configuration inputs.
- The legacy noisy policy has no adjacency, sensitivity or composition guarantee
  in this run.
- Arrival times within each minute are assumed uniform. The public data gives
  counts per minute only.
- No user-level contribution bound is enforced.

## Decisions for the owner

1. Accept this overload result as the record. It correctly shows that this
   window is beyond the simulator's capacity.
2. Or redesign the scenario: choose functions whose load fits the configured
   capacity (for example by per-function rate rather than total count), or raise
   the configured capacity. Either changes the experiment, so it needs its own
   preregistration before any data is collected.
