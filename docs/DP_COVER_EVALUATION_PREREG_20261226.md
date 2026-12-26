# DP cover evaluation: preregistration (2026-12-26)

Frozen before any collection. Design: [DP_COVER_DESIGN.md](DP_COVER_DESIGN.md). Mechanism:
`NoisedBatcher` and `DpCoverSampler` in `crates/oblivion-batcher`.

## Question

When the observer sees only the released count of one epoch, how accurately can it
tell two adjacent loads apart, and how does that compare with the exact optimum? Also,
for each mode, how many cover messages are sent per epoch, and at what population does
DP cover become cheaper than fixed-rate cover?

## Boundary

- **Observer.** Sees one released count per epoch. It does not see envelopes, slots,
  individual submissions, timing or ingress.
- **Known to the observer.** The mechanism, its parameters and its exact weights.
  Its best test is the likelihood-ratio rule below, which gives the exact optimum for
  balanced hypotheses.
- **Trusted.** The noiser that adds `X` before release is trusted. The observer never sees the
  real count.
- **Out of scope.** Ingress participation, connection metadata, timing, downstream
  traffic and any multi-epoch transcript.

## Modes

| Mode | Released count for load `n` | Role |
| --- | --- | --- |
| `unpadded` | `n` | Positive control, must reach 1.0 |
| `fixed_rate` | `N` for every load | Zero information, expected 0.5 |
| `dp_eps1` | `n + X`, `eps = 1/1`, shift `s = 15` | Mechanism |
| `dp_eps005` | `n + X`, `eps = 1/20`, shift `s = 337` | Mechanism |
| `dp_eps001` | `n + X`, `eps = 1/100`, shift `s = 1843` | Mechanism |

`N = 1024` is the enrolled population. `X` is drawn with `DpCoverSampler::sample()`
from the operating-system RNG. The released value is `n + X`, as `NoisedBatcher::emit`
computes `public_count`.

## Hypotheses and pairs

Balanced hypotheses with equal priors.

- **Adjacent pairs** `(n, n+1)`, for `n` in `{0, 8, 32, 128}`.
- **Large pairs** `(0, L)`, for `L` in `{64, 1024}`.

For each mode and pair, collect **30 replicates**. Each replicate has **2,000 draws
under each hypothesis**. A draw is one released value.

## Observer and private files

- `observer/<mode>/<pair>/replicate-NN.jsonl` holds `{"id", "released"}`, in a random order.
- `private/<mode>/<pair>/replicate-NN.jsonl` holds `{"id", "hypothesis"}`. Only the
  scorer reads it.
- The example writes observer rows before private rows. Ids are the only link.

## Classifier (fixed, no training)

For an observed value `y`, let `P_h(y)` be the probability of `y` under hypothesis `h`
from the exact integer weights. Decide the higher-hypothesis when `P_{n+1}(y) > P_n(y)`.
Ties go to `n`. Compare with exact integer products.

The classifier uses only the observer file and the declared mechanism parameters.

## Metric

Balanced accuracy per replicate:

    (fraction of H_n draws classified as n + fraction of H_{n+1} draws classified as n+1) / 2

The score for a mode and pair is the unweighted mean over 30 replicates. Its interval is
a two-sided 95% percentile bootstrap over replicates (5,000 resamples, seed 20270980).

**Exact optimum.** For the mechanism, `(1 + TV)/2`, where
`TV = (1/2) sum_y |P_n(y) - P_{n+1}(y)|`. The optimum is exact for unpadded and fixed-rate
(0.5 when both distributions are the same point mass).

**Agreement check.** The simulated accuracy must lie within its 95% interval, or within
0.01 of the exact optimum when the interval is degenerate.

## Cost

Mean messages per epoch for load `n`:

- `unpadded`: `n`.
- `fixed_rate`: `N`.
- `dp_*`: `n + s`, where `s` is the shift. `E[X] = s` exactly.

The crossover population for load `n` is the smallest `N` with `N >= n + s`. This is the
population at which inactive clients exceed mean noise.

## Decision rules

- **Positive control.** The `unpadded` mode must reach exactly 1.0 on every adjacent and large
  pair. If it does not, the study is invalid.
- **Mechanism.** An interval containing the exact optimum is reported as observed. An
  accuracy above 0.5 for a large pair is reported as a detectable change.
- **Claim wording.** This study measures the distinguishability of one released count. It
  does not show that the cover hides load, and it is not a statement about any real
  workload. Use "the released count distinguishes ... with accuracy ...". Never write
  "hides the load" or "no leakage".

## Required tests before collection

1. The Python weights reproduce the Rust values, including `w[0] = 4125291782306` and
   `w[15] = 8524556932045589904` for `eps = 1`, `s = 15`.
2. The exact TV agrees with a brute-force sum over all integer outputs for small shifts.
3. The MAP rule gives exact accuracy 1.0 on disjoint supports and 0.5 on identical ones.
4. Simulated accuracy on synthetic draws from the exact weights falls within its interval
   or within 0.01 of the exact optimum.
5. The unpadded control reaches exactly 1.0.
6. The collector and analyzer refuse an existing output directory.

## Output

`experiments/results/dp-cover-evaluation-20261226/` (must not exist before collection):

    config.json
    observer/<mode>/<pair>/replicate-NN.jsonl
    private/<mode>/<pair>/replicate-NN.jsonl
    analysis/report.json
    analysis/cost.json
    SHA256SUMS

## Known in advance

- `fixed_rate` releases a constant and must score 0.5. This checks the tie rule.
- For `dp_eps1` the adjacent pairs have an exact optimum clearly above 0.5. The weights
  concentrate near the centre of the shift, so one extra message moves much of the mass.
  The analysis reports the exact value, which is not fixed here.
- Large pairs `(0, 64)` at `s = 15` have disjoint support, so the optimum is 1.0.
  Changes this large are detected.
- These expectations are recorded before collection. They are not results.
