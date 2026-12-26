# ORAM operation-type inference: result (2026-12-26)

Preregistration: [ORAM_OPERATION_TYPE_PREREG_20261226.md](ORAM_OPERATION_TYPE_PREREG_20261226.md),
frozen at `657249f7b`. Code and tests: `bf743bd24`. Collection ran from that commit
with tracked files unmodified. Bundle: `experiments/results/oram-operation-type-20261226/`
(818 files, 13 MB). It contains `SHA256SUMS`, `metadata.json` for each phase, and
`independent-verification.json`. Report sha256
`1ab3d57a5a83838e72f07adf4abd218fbeeb8a5a5fd66a40503796b5092aecf9`.

## Question and boundary

From the storage observer's view, can an observer infer whether each logical access
is a read or a write? The observer sees bucket indices, event order, event counts,
and `service_ns` measured in the bucket-handler service process only. It does not see
logical addresses or event times. Keys, nonces and leaf positions come from OS
randomness. This is one observer, one workload and one classifier, and the result
does not extend beyond them.

## Results

30 trials. Each trial has one profile session and one target session per mode. Balanced
accuracy on 1,024 target accesses, write as the positive class. Intervals are
trial-bootstrap percentile intervals (5,000 resamples, seed 20270900).

| Mode | Role | Mean | 95% interval | Range over trials | Outcome |
| --- | --- | ---: | --- | --- | --- |
| `leaky_operation` | positive control | 1.000 | [1.000, 1.000] | 1.000 to 1.000 | Gate passed (lower bound ≥ 0.90) |
| `encrypt_only` | secondary | 0.496 | [0.491, 0.502] | 0.455 to 0.527 | Inconclusive |
| `path_oram` | primary | 0.494 | [0.489, 0.500] | 0.472 to 0.535 | See below |

**`encrypt_only`.** The interval contains 0.5. Inconclusive within this observer,
workload and classifier. This is not evidence of indistinguishability.

**`path_oram`.** The interval runs from 0.4892 to 0.4999, so it lies just below 0.5.
The prereg says results below chance are reported as observed and the score direction
is not reversed, so that is what this report does. The gap is 0.006 below chance over
30 trials, which is within what chance variation would produce, and it is not evidence
of a timing channel. The prereg also expects near-chance scores by construction,
because `PathOram::access_inner` uses one code path for reads and writes. This result
does not show that Path ORAM hides operation types. It shows that this classifier, on
this observer, does not separate them.

## Verification

- The independent verifier (`research/analysis/verify_oram_operation_type_bundle.py`)
  shares no code with the collector or analyzer. It reports `verified` with no failures.
  It checks:
  - recorded hashes of frozen inputs, binaries and all written files;
  - observer schema, event shapes and step coverage for every session;
  - that auxiliary labels match the private truth;
  - that `encrypt_only` and `path_oram` ran the same address and operation sequence in
    every trial and role;
  - that every prediction, score and interval is reproduced exactly;
  - that the evaluated phase exists only because the gate passed.
- `sha256sum -c SHA256SUMS` reports every file OK.
- Synthetic pre-collection tests: `research/tests/test_oram_operation_type.py`, 11 tests,
  OK. They cover truth rejection, missing keys, overwrite refusal, a planted timing
  signal (recovered at ≥ 0.95), shuffled-label chance, the leaky control at exactly 1.0,
  a hand-computed example, and the gate stopping the pipeline.

## Deviations and disclosed choices

- **Superseded first run.** The first collection ran from an uncommitted tree and used
  a layout that did not match the frozen one. Its directory is kept as
  `experiments/results/oram-operation-type-20261226-superseded-run1/`, with a note
  explaining why. Its values (leaky 1.000, encrypt_only 0.497, path_oram 0.498) are
  not the result of record. Service times and ORAM paths differ between runs, so the
  two collections are not replications of each other.
- **Timing bins.** The 20 edges were chosen from unlabelled `service_ns` values of an
  earlier study, before this study's data existed. This is disclosed in the prereg.
  Bin counts are not reported here, so the classifier's sensitivity to timing is not
  measured.
- **Single process for prediction and scoring.** The prereg describes prediction and
  scoring as separate commands. The runner runs them in one process, in this order: all
  predictions and their digests are written for a phase, then scoring reads digests and
  truth. The prediction function never opens the private directory.
- **Tree status.** Untracked output from the superseded run was present at collection.
  Tracked files were unmodified. `metadata.json` records that untracked list.

## Limitations

- The observer sees event order and service time only, not inter-event timing. A
  timing channel between events was not tested.
- Synthetic workload: 32 uniform addresses, operations drawn independently of addresses.
  Real access patterns may differ.
- One classifier (categorical naive Bayes on fixed features). A different classifier could
  find a signal this one misses. Scores measure what this classifier can use, not what an
  observer could infer in principle.
- No hardware channel, no multi-host observer, and no cryptographic claim are tested.
