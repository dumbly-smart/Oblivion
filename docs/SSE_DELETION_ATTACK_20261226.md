# SSE deletion-inference study: result (2026-12-26)

Preregistration: [SSE_DELETION_ATTACK_PREREG_20261226.md](SSE_DELETION_ATTACK_PREREG_20261226.md),
frozen at `590e57453`. Implementation and collection: commit `bd5f73016`.
Bundle: `experiments/results/sse-deletion-attack-20261226/`, with `SHA256SUMS`,
`metadata.json` and `independent-verification.json`. The bundle is 32 MB and 726
files.

## Claim

Follows the basic generic scheme B(Σ) of BMO17 section 4.3 (Algorithm 1),
storing the operation in the index's own encrypted posting. It does not
implement the cleanup variant B′(Σ). Against an honest-but-curious server,
leakage is intended to fall within Type-II (update-pattern) backward privacy,
plus search repetition. This is conditional on HMAC-SHA-256 and HKDF as PRFs,
SHA-256 address derivation modeled as a random oracle, ChaCha20-Poly1305
security, and correct, non-rolled-back client state. There is no simulation
proof or independent review. A search reveals the times and number of all
updates for the keyword, including deletions. It does not directly label
deletions, but document fetches or workload timing may identify them. Nothing
is erased from the server: deleted postings remain stored and decryptable with
the client keys.

## Conditions

- Times were **virtual**: integer milliseconds from the workload schedule, not a
  clock. This tests workload timing only, not processing-time differences.
- The profile session of each trial was labelled, as declared auxiliary knowledge.
- The workload is synthetic: one keyword, 64 adds and 64 deletes in the scored
  window, one fixed lag with no jitter, and two searches per session.

## Results

30 trials, balanced accuracy on 128 scored updates per trial. Intervals are
two-sided 95% trial-bootstrap percentile intervals (5,000 resamples, seed
20261290).

| Mode | Mean | 95% interval | Outcome |
| --- | ---: | --- | --- |
| `leaky_control` (operation bit exposed) | 1.000 | [1.000, 1.000] | Gate passed (lower bound ≥ 0.90) |
| `protected_independent` | 0.494 | [0.478, 0.510] | Inconclusive |
| `protected_fixed_lag` | 1.000 | [1.000, 1.000] | Above chance |

Estimated lag was 30,000 ms in every fixed-lag trial. Estimated lags in the
independent mode were spurious values such as 90 and 4,674 ms. They do not
affect the result, because a classifier that uses them scores at chance.

## Interpretation

- **Control.** The pipeline carries a label signal and scores it correctly.
- **`protected_independent`.** Balanced accuracy was 0.494 [0.478, 0.510]. This is
  inconclusive. Chance-level accuracy is expected from how this workload was
  generated, and it does not prove that deletions are indistinguishable.
- **`protected_fixed_lag`.** When each deletion followed its addition by a fixed
  lag, an observer using only update timing and one labelled profile session
  identified deletions with balanced accuracy 1.000 [1.000, 1.000]. The search
  does not directly label deletions, but workload timing identified them. This
  result is expected from the constructed lag and measures leakage that the
  design document already describes. It does not estimate how common such
  timing is in practice.

## Verification

- The collector checks every search against the expected live identifiers. All
  search checks passed.
- `research/analysis/verify_sse_deletion_bundle.py` shares no code with the
  collector or analyzer. It regenerated all 180 schedules from the seeds and
  matched the stored private schedules. It recomputed every prediction, score
  and interval, and matched the published values.
- `SHA256SUMS` covers every file in the bundle and verifies.

## Deviations

- The truth files use the `.jsonl` suffix. This amendment was recorded in the
  preregistration before any collection.
- `metadata.json` records the commit `bd5f73016`, but the verifier was added
  after collection and is recorded by hash.
- The result report does not replace the preregistration. The protected modes
  were evaluated because the control gate passed.

## Limitations

The study is one classifier, one workload and one lag. Real workloads may leak
more or less. A stronger observer, one with document fetches or more frequent
searches, may do better. Virtual time excludes network delay, batching and
processing-time differences. The study tests no cryptographic property.
