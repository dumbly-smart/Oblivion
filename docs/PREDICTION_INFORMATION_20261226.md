# Permutation-corrected information in the operation-type predictions (post-hoc, 2026-12-26)

**Status: post-hoc.** This estimate was computed after the operation-type study
([report](ORAM_OPERATION_TYPE_20261226.md)) from its retained predictions. It is not
the preregistered primary metric.

**Wording (H4):** A permutation-corrected estimate of the information carried by this
classifier's predictions, computed after the original studies. It is not an upper bound
on leakage.

The estimate is not a statement that the system leaks any number of bits.

## Method

- Plug-in mutual information I(Y; Ŷ) in bits, from each trial's 2×2 confusion table,
  over the 1,024 target accesses. Y is the operation (write = 1), Ŷ is the classifier's
  prediction.
- Null: the mean of 200 label permutations within the trial, with the predictions fixed
  (seed 20270950). Permutation keeps the label marginals and breaks dependence.
- Corrected value: raw minus null. Negative values are **not clipped**.
- Summary: unweighted mean over 30 trials, with a two-sided 95% trial-bootstrap percentile
  interval (5,000 resamples, seed 20270951).
- Controls first: an identity channel gives 1 bit; an independent channel corrects to
  about 0; an asymmetric channel with joint counts 0.45, 0.05, 0.30 and 0.20 gives
  0.2140950 bits, matching the formula. These controls are in
  `research/tests/test_prediction_information.py`, which runs 4 tests, all OK.

## Results

Bits per access. Interval in brackets.

| Mode | Raw | Null | Corrected |
| --- | ---: | ---: | ---: |
| `leaky_operation` (positive control) | 0.9994 [0.9991, 0.9996] | 0.0007 [0.0007, 0.0008] | **0.9987** [0.9984, 0.9989] |
| `encrypt_only` | 0.0008 [0.0004, 0.0013] | 0.0007 [0.0007, 0.0008] | **0.0001** [−0.0003, 0.0006] |
| `path_oram` | 0.0008 [0.0005, 0.0011] | 0.0007 [0.0007, 0.0007] | **0.0001** [−0.0003, 0.0004] |

Reading: the positive control carries almost one full bit per access, as expected
from its event counts. In both direct and Path ORAM modes the corrected interval
contains zero, so this classifier's output carries no information about the operation
that this estimator can detect. The lower bounds are negative and are kept as they are.

## Limitations

- The estimate depends on the classifier. Another classifier might carry information
  that this one does not. It is a lower-bound summary of this output, not of what the
  observer could learn in principle.
- Plug-in estimates are biased upward at finite sample size. The permutation null
  corrects for the bias in expectation, and the bias is visible in the raw values.
- The estimate covers one synthetic workload and one observer. It is not a hardware channel
  or multi-host measurement.
- The other retained prediction sets (`oram-isolated-*`, `batch-load-centroid-*`) were
  not analysed in this pass. Their session-to-label alignment was not verified, so
  they are not reported here.

## Artifacts

- Code: `research/analysis/prediction_information.py`, `research/tests/test_prediction_information.py`.
- Output: `experiments/results/prediction-information-20261226/report.json`
  (written exclusively; the directory did not exist before this run).
