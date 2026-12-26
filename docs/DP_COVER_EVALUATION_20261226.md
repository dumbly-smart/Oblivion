# DP cover evaluation: result (2026-12-26)

Preregistration: [DP_COVER_EVALUATION_PREREG_20261226.md](DP_COVER_EVALUATION_PREREG_20261226.md),
frozen at `a3c016175`, before collection. Design: [DP_COVER_DESIGN.md](DP_COVER_DESIGN.md).
Collector: `crates/oblivion-batcher/examples/dp_cover_measure.rs` (`2fcb2353b`). Analyzer:
`research/analysis/dp_cover.py`.

**Wording (H7):** (ε, δ)-differential privacy for the released egress batch count only,
under the stated adjacency and horizon, assuming a trusted noiser and hidden uniform
operating-system randomness. It does not cover ingress participation, timing or the full
transcript.

## What was measured

One released count per epoch, under one-submission adjacency. Hypotheses are loads `n`
and `n+1`, or `0` and `L`, with equal priors. The observer knows the mechanism and uses
the exact likelihood ratio. Population `N = 1024`. Each cell has 30 replicates of 2,000
draws per hypothesis, from OS randomness through `DpCoverSampler::sample`.

Raw observations: `experiments/results/dp-cover-evaluation-20261226/raw-observations.tar.gz`
(21.5 MB, deterministic gzip). Its expanded tree is local and untracked. `SHA256SUMS` covers
the committed files.

## Results

Balanced accuracy, mean over 30 replicates, 95% trial-bootstrap interval in brackets, and the exact optimum `(1+TV)/2`.

| Mode | Pair | Accuracy | Exact optimum |
| --- | --- | ---: | ---: |
| `unpadded` (control) | every pair | 1.000 [1.000, 1.000] | 1.000 |
| `fixed_rate` | every pair | 0.500 [0.500, 0.500] | 0.500 |
| `dp_eps1` (s = 15) | (0,1) | 0.731 [0.728, 0.733] | 0.731 |
| `dp_eps1` | (8,9), (32,33), (128,129) | 0.733, 0.732, 0.733 | 0.731 |
| `dp_eps1` | (0,64) | 1.000 [1.000, 1.000] | 1.000 |
| `dp_eps1` | (0,1024) | 1.000 [1.000, 1.000] | 1.000 |
| `dp_eps005` (s = 337) | (0,1) | 0.513 [0.510, 0.516] | 0.513 |
| `dp_eps005` | (8,9), (32,33), (128,129) | 0.509, 0.512, 0.514 | 0.513 |
| `dp_eps005` | (0,64) | 0.898 [0.896, 0.900] | 0.899 |
| `dp_eps005` | (0,1024) | 1.000 [1.000, 1.000] | 1.000 |
| `dp_eps001` (s = 1843) | (0,1) | 0.503 [0.500, 0.507] | 0.503 |
| `dp_eps001` | (8,9), (32,33), (128,129) | 0.502, 0.505, 0.501 | 0.503 |
| `dp_eps001` | (0,64) | 0.638 [0.635, 0.640] | 0.637 |
| `dp_eps001` | (0,1024) | 0.997 [0.997, 0.997] | 0.997 |

Every simulated value lies within its interval or within 0.01 of the exact optimum. The
control reached exactly 1.0 on all six pairs, so the study is valid.

Reading the results:

- **Adjacent loads.** With ε = 1 the released count separates adjacent loads with accuracy
  about 0.73. With ε = 0.05 or 0.01 it is close to chance. This is the intended effect of the
  wider noise, and it holds for one epoch at these settings only.
- **Large changes.** A change of 64 is detected with certainty at ε = 1 (the supports are
  disjoint), at 0.898 at ε = 0.05 and at 0.638 at ε = 0.01. A change of 1024 is detected
  almost surely in every DP mode. Large load changes remain detectable.
- **Fixed rate.** Chance by construction, at the cost below.

## Cost (mean messages per epoch)

| Mode | Load 0 | Load 8 | Load 32 | Load 128 | Load 1024 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `unpadded` | 0 | 8 | 32 | 128 | 1,024 |
| `fixed_rate` | 1,024 | 1,024 | 1,024 | 1,024 | 1,024 |
| `dp_eps1` | 15 | 23 | 47 | 143 | 1,039 |
| `dp_eps005` | 337 | 345 | 369 | 465 | 1,361 |
| `dp_eps001` | 1,843 | 1,851 | 1,875 | 1,971 | 2,867 |

DP cover is cheaper than fixed rate when `load + shift < N`, so the crossover population
is `N* = load + shift`. At ε = 1 it is `15 + load`. At ε = 0.05 it is `337 + load`. At ε = 0.01
it is `1843 + load`, which exceeds the batcher's 1,024-slot limit, so DP cover never beats
fixed rate there. At full load DP with ε = 1 costs more than fixed rate. These figures
apply only to the one-message-per-enrolled-client model of fixed-rate cover.

The runtime has one to four clients, so DP cover is not a runtime default. `EpochBatcher`
remains the default.

## Verification

- The analyzer rebuilt every weight table from the design formulas and matched the Rust
  manifest exactly. It also checked row counts, id links, and the schemas that keep
  hypotheses private.
- Pre-collection tests (`research/tests/test_dp_cover.py`, 8 tests) passed: weight values,
  brute-force total variation, disjoint and identical supports, tie handling, simulated
  against exact accuracy on a non-study seed, the unpadded control, and overwrite refusal.
- Rust: the noised batcher tests (`oblivion-batcher`, `tests/cover.rs`, 13 tests) pass.
- Gate for the collector commit (`2fcb2353b`): `cargo fmt --all --check` and
  `cargo clippy --locked --workspace --all-targets -- -D warnings` pass. The serial
  workspace test suite did **not** pass cleanly in this session. Across four full runs,
  a different real-deadline integration test failed each time: `oblivion-server` pipeline
  (open-loop underload), `oblivion-harness` system ablation (two runs) and the TCP system
  test. Each one passed when rerun on its own (`oblivion-harness` system 4/4, TCP 3/3, the
  full pipeline file once). Machine load was higher during these runs from unrelated VMs.
  This is an unresolved flake, not a verified pass.

## Limitations

- Only one epoch is attacked. Composition over `k` epochs is accounted for by the design
  (`k·ε`, `k·δ`) but not measured as an attack.
- The classifier is the exact optimum for this mechanism and observer. A weaker observer
  cannot do better than the exact optimum, but no weaker observer is measured here.
- The noise must come from a trusted noiser. The current batcher is untrusted in Threat
  Model A, so the mechanism does not hold against it. Envelope headers still carry slots in
  the clear, so the released count is the only thing that may leave the trusted boundary.
- No ingress participation, timing, or downstream traffic is covered.
- The delta bound is checked exactly by integer tests, but not by external review.
