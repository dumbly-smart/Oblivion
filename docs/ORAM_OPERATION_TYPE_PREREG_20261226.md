# ORAM Operation-Type Inference Preregistration

**Written:** 2026-12-26, before implementation of the collector and analyzer
and before collection. The commit that adds this file and its configuration
freezes the protocol.  
**Status:** no observations have been collected for this study and its classifier
has not been run. The timing bins were chosen after looking at unlabelled timing
values from an earlier study; see [Timing bins](#timing-bins).

Configuration:
[`oram-operation-type-20261226.json`](../experiments/configs/oram-operation-type-20261226.json).
If this document and the configuration disagree, stop and amend both before
collection.

## Research question

An observer at the storage boundary sees which buckets are read and written, in
what order, their sizes, and how long the bucket service took. It does not see
logical addresses. Can it decide whether each logical access is a read or a write
better than chance?

This is the "ORAM operation-type inference" item (steps O1 to O3) in
[NEXT_STEPS.md](NEXT_STEPS.md).

## Threat model and observer

The [threat model](THREAT_MODEL.md) and
[security assumptions](SECURITY_ASSUMPTIONS.md) apply. The controller is trusted
and storage is untrusted. The bucket service is a separate process on the same
host. That simulates the boundary; it is not a TEE and not a remote server.

The observer receives the existing isolated-harness event schema and nothing else:

| Key | Meaning |
| --- | --- |
| `step` | Index of the access that caused the event |
| `direction` | Physical bucket operation, `read` or `write` |
| `bucket` | Physical bucket index |
| `bytes` | Bucket size, constant in this study |
| `service_ns` | Time inside the bucket handler |

Three points limit how the result can be read:

- **There are no event timestamps.** The schema has event order and service
  duration only. The study cannot test the delay between events, such as the
  controller's work between the read phase and the write-back.
- **`direction` is not the label.** It is the physical operation. In `encrypt_only`
  and `path_oram`, a logical read and a logical write both cause physical reads and
  physical writes.
- **`step` is supplied by the harness.** The observer is given perfect grouping of
  events into accesses, which is a stronger position than having to infer it.

As declared auxiliary knowledge, the observer also receives the operation label of
every access in the profile session of the same trial and mode. It does not receive
target labels, logical addresses, seeds, stash sizes, client latency, plaintext or
keys.

## Modes

| Mode | Binary | Physical events per access | Role |
| --- | --- | --- | --- |
| `leaky_operation` | `oram-control` | Read: 1. Write: 2. | Positive control. Must pass before the others are collected |
| `encrypt_only` | `oram-control` | 2: read, then write-back | Direct addressing, expected near chance |
| `path_oram` | `oram-measure` with `backend: "isolated_process"` | 12: six reads, then six writes on the same path | The result that matters |

For a given trial and role, all three modes run the same seeded sequence of
addresses, operations and values. Keys, nonces and Path ORAM leaf positions come
from OS randomness.

### Is `path_oram` runnable?

Yes. It runs through the existing isolated observer harness, and no new harness is
needed. This was checked on 2026-12-26 at commit `b2b15b4c2`:

- `crates/oblivion-store/examples/measure.rs` builds
  `PathOram<IsolatedBackend>` when `backend` is `isolated_process`, and calls the
  library's `read` and `write` directly. It uses the same
  `examples/support/isolated.rs` service as the direct controls.
- `experiments/results/oram-isolated-uniform32-replication-20261026/` retains 240
  isolated Path ORAM sessions with this study's geometry. All 61,440 accesses have
  six reads followed by six writes on the same buckets, and the exact five-key
  schema above.
- `research/tests/test_oram_isolated_timing.py` tests that shape and the separate
  service process. It was read, not run, for this document.

A new collector and analyzer are still required.
`research/analysis/oram_isolated_replication.py` cannot be used unchanged: it has no
`leaky_operation` mode, requires eight sessions per trial, labels hot addresses
instead of operations, and rejects accesses with an odd number of events. The new
collector must call the two existing binaries and must not change the Rust sources.

### Known in advance

- `PathOram::access_inner` uses one code path for reads and writes. Each operation
  label is drawn independently of the address and of all other accesses. The bucket
  sequence therefore carries no label information **by construction** in
  `encrypt_only` and `path_oram`. Only service time could differ. A near-chance
  result is expected, and mainly checks for unexpected timing effects and pipeline
  errors.
- `leaky_operation` shows that the pipeline can carry a label through event counts.
  It does not show that the classifier is sensitive to small timing differences.
  The planted-signal test covers that for synthetic data only.
- `isolated-service.json` records `events_per_access: 2` for every direct control.
  That value is wrong for reads in `leaky_operation`. The analyzer must count events
  and must not use that field.

## Trials, sessions and seeds

There are 30 independent trials, numbered 0 to 29. Each has one `profile` session
and one `target` session per mode. Session seeds are:

    profile seed = 20270000 + 2 * trial
    target seed  = 20270000 + 2 * trial + 1

The range is **20270000 to 20270059**. These are integers, not dates. On 2026-12-26
no tracked configuration or result recorded a seed in this range. The nearest
recorded seed below it was 20263935. Earlier isolated ORAM studies used seeds up
to 20261343.

Each trial and mode is one run of the binary with `trials: 2` and `seed` equal to
the profile seed. The binary adds its own trial index, so its session 0 is the
profile and its session 1 is the target. Each session starts a new service process
and a new store with fresh keys. The two sessions of a run share a controller
process.

There are 180 sessions: 3 modes × 30 trials × 2 roles. The classifier is fitted on
the profile session and scored on the target session of the same trial and mode. No
session is split, and no data is shared between trials or modes.

## Workload

| Parameter | Value |
| --- | --- |
| Logical blocks | 32 |
| Block size | 64 bytes |
| Bucket capacity | 4 blocks (316 bytes per stored bucket) |
| Path length | 6 buckets |
| Addresses | `configured_distribution`, uniform over 0 to 31, no persistence |
| Read probability | 0.5 |
| Scored accesses per session | 1,024 |
| Warm-up | 16 reads, not recorded |
| Service CPU affinity | none |

The label is the operation of each logical access: 1 for a write, 0 for a read.

For each access the generator first draws the address, then draws the operation from
a separate Bernoulli draw that does not use the address. The address distribution is
therefore **identical for reads and writes**. Sampled counts will still differ
between the two classes. They are reported and not adjusted.

The harness also requires `hot_addresses`. It is set to 0 to 15 to satisfy the
validator. It does not affect the workload, and this study does not use it.

## Observer records and truth separation

The collector copies each `isolated-observer-<n>.jsonl` without change. The analyzer
must check every observer row and stop on the first failure:

- the keys are exactly `step`, `direction`, `bucket`, `bytes` and `service_ns`, with
  no duplicate, missing or additional key;
- integers are non-negative and not booleans, `direction` is `read` or `write`,
  `bytes` is 316, and `bucket` is below 32 in the direct modes and below 63 in
  `path_oram`;
- steps are non-decreasing in file order and cover 0 to 1,023;
- each access has the event shape of its mode:
  - `leaky_operation`: one read, or one read then one write to the same bucket;
  - `encrypt_only`: one read, then one write to the same bucket;
  - `path_oram`: six reads forming a root-to-leaf path, then six writes to the same
    buckets in the same order.

A truth field such as `logical_address`, `is_write`, `label`, `latency_ns`, `stash`,
`oracle_verified` or `seed` must cause rejection. The analyzer must not drop the
field and continue. A shape failure in `encrypt_only` or `path_oram` may itself
reveal operations, so it must be reported and not only treated as a harness error.

Labels are stored apart from observer files:

- `auxiliary/` holds profile labels as rows with exactly `step` and `label`. The
  classifier may read these.
- `private/` holds the harness's private rows, summaries and run configurations for
  both sessions. Only the scorer and the verifier may read these.

Prediction and scoring are separate commands. The prediction command is not given
the `private/` path or any seed. It writes its predictions and their SHA-256 digests
before the scorer opens any target truth.

## Observer features

Every access gets these five categorical features in every mode. `K` is the fixed
number of categories.

| Feature | Definition | Categories | K |
| --- | --- | --- | --- |
| `event_count` | Number of events in the access | 1, 2, 12 | 3 |
| `terminal_bucket` | Bucket of the last `read` event. In `path_oram`, the leaf bucket | 0 to 62 | 63 |
| `recency` | Current step minus the most recent earlier step in the session with the same `terminal_bucket` | none, 1, 2–3, 4–7, 8–15, 16–31, 32–63, 64 or more | 8 |
| `read_time` | Mean `service_ns` of the `read` events, binned | 21 time bins | 21 |
| `write_time` | Mean `service_ns` of the `write` events, binned | 21 time bins, or `absent` if there are none | 22 |

`recency` uses only the current session and only earlier accesses. `bytes` is
constant and is not a feature.

### Timing bins

There are 20 fixed edges, in nanoseconds:

    20 22 24 26 28 30 33 36 40 44 48 53 58 64 72 80 96 128 192 256

A value equal to an edge goes in the upper bin. Bin 0 is below 20 ns and bin 20 is
256 ns or more. To avoid rounding, compare integers: the mean of `n` events is at or
above edge `e` if and only if their sum is at least `e * n`.

The edges were chosen from the pooled `service_ns` values of the plaintext,
encrypt-only and ORAM observer files in the retained
`oram-isolated-uniform32-replication-20261026` study. Operation labels were not read.
In that data, about 98% of per-access means were between 20 and 130 ns. The edges
must not change after this study's data are seen, even if the host is faster or
slower. Report how many accesses fall in each bin, because a concentration in one or
two bins would make the classifier insensitive.

## Classifier

The classifier is **categorical naive Bayes with add-one smoothing, equal class
priors and the fixed categories above**. It is fitted once per trial and mode, on
that trial's profile session. It has no other parameters, no randomness and no model
selection.

Let `N1` and `N0` be the numbers of profile writes and reads. For feature `f` with
value `v`, let `C1(f, v)` and `C0(f, v)` be the numbers of profile writes and reads
with that value. A target access is predicted to be a write if and only if

    product over f of (C1(f, v_f) + 1) / (N1 + K_f)
      >  product over f of (C0(f, v_f) + 1) / (N0 + K_f)

Compare by cross-multiplying exact integers. A tie is predicted as a read. The
denominators must be kept, because the two classes have different counts.

Nothing is tuned on target sessions. The score direction is fixed and must not be
reversed after results are seen.

## Metric and uncertainty

The only primary metric is balanced accuracy on the 1,024 target accesses, with
write as the positive class:

    (writes predicted as write / writes + reads predicted as read / reads) / 2

The score for a mode is the unweighted mean over its 30 trials. Chance is 0.5.

The interval is a two-sided 95% percentile bootstrap over trials. Draw **5,000**
resamples of 30 trial scores with replacement, using
`numpy.random.default_rng(20270900)` created anew for each mode and
`rng.choice(scores, (5000, 30), replace=True)`, with scores in trial order. Take the
mean of each resample, then `numpy.quantile(means, [0.025, 0.975])` with its default
linear method. "Lower bound" below means the 0.025 quantile.

Also report each trial's score, the class counts, the read and write recall, the four
confusion counts and the time-bin counts. These are descriptive.

For planning: if labels are independent of the features, the standard deviation of one
trial score is at most about 0.016, so the interval half-width should be about 0.006
or less. Smaller effects may be missed.

## Control gate

Collect, predict and score `leaky_operation` first. The gate passes if the
**unrounded lower bound is at least 0.90**.

- **Pass:** collect and evaluate `encrypt_only`, then `path_oram`, with the unchanged
  analyzer.
- **Fail:** stop. Do not collect the other modes or produce predictions or scores for
  them. Report the control result, and report `encrypt_only` and `path_oram` as
  "not evaluated: control gate failed".

Do not change the threshold, features, bins, classifier or seeds in response to the
gate result.

## Decision rules

These rules apply only if the gate passes. Use unrounded interval endpoints.

| Interval | `path_oram` | `encrypt_only` |
| --- | --- | --- |
| Lower bound > 0.5 | Possible signal. Report it and audit | Possible signal. Report it and audit the pipeline |
| Contains 0.5 | Inconclusive within this observer, workload and classifier. This is not evidence of indistinguishability. | Same as `path_oram` |
| Upper bound < 0.5 | Report as observed. Do not reverse the direction | Report as observed. Do not reverse the direction |

An interval endpoint equal to 0.5 counts as containing 0.5.

The audit checks for truth in the observer or prediction inputs, errors in joining
labels to steps, unequal schedules between modes, and which feature carries the
signal. It is descriptive. It cannot change the reported primary result. Without any
real signal, an interval is wholly above 0.5 in roughly 2.5% of studies.

If `encrypt_only` is also above 0.5, the `path_oram` result is still reported, but it
must not be attributed to Path ORAM, because the shared harness or host may be the
cause.

`path_oram` is the primary mode. Each mode has its own interval. There is no
multiplicity correction, no pooled score and no test of the difference between modes.

## Exclusions and failures

No trial, session or access may be excluded, and no seed may be replaced. Timing
outliers stay in the data.

A phase fails as a whole if a binary returns an error, a read does not match the
harness oracle, a file fails a schema or shape check, a session does not have 1,024
accesses, or a session has no reads or no writes. Keep the partial output, record the
error and stop.

- **Failure before any target score exists in that phase:** fix the cause, record a
  dated amendment to this file, and run again in a new root named
  `oram-operation-type-20261226-attempt2` (then `-attempt3`, and so on), with the same
  configuration and seeds. The report must list every attempt.
- **Defect found after a target score exists:** keep the original output. Publish any
  corrected analysis in a new directory, labelled as a post-hoc correction, next to
  the original result.

Any other departure from this protocol is reported as a deviation. A repeat run with
the same seeds repeats the workload but not the service times or ORAM paths. It is
not an independent replication.

## Output layout

The root is `experiments/results/oram-operation-type-20261226/`. It must not exist
before collection.

    config.json                         byte copy of the configuration
    control/
      metadata.json
      observer/leaky_operation/trial-00/{profile,target}.jsonl.gz
      auxiliary/leaky_operation/trial-00/profile-labels.jsonl
      private/leaky_operation/trial-00/{profile,target}.jsonl.gz
      private/leaky_operation/trial-00/{run-config,service}.json
      private/leaky_operation/trial-00/summary.jsonl
    control-analysis/
      predictions/leaky_operation/trial-00.json
      predictions-sha256.json
      gate.json
    evaluated/                          only if the gate passes
      (same structure as control/, for encrypt_only and path_oram)
    evaluated-analysis/                 only if the gate passes
      predictions/<mode>/trial-00.json
      predictions-sha256.json
      metrics.json
    report.json
    independent-verification.json
    SHA256SUMS

Gzip files are written with a zero modification time. The collector creates the
root. Every command creates its own phase directory or file with an exclusive create,
and exits with an error if it already exists. There is no overwrite, resume or force
option. The analyzer must refuse to write to an existing output directory even if it
is empty.

## Provenance and hashing

Each `metadata.json` records the start and end time in UTC; completion status; the
commands; the git commit and whether the tree is clean; the Rust, Python and NumPy
versions; and the operating system, CPU model, allowed CPUs and load average. It also
records the SHA-256 of:

- this document and the configuration;
- `Cargo.lock` and `research/requirements.lock`;
- every `.rs` file and `Cargo.toml` in `crates/oblivion-store`;
- the Python collection, prediction, scoring and verification sources;
- both release binaries, hashed before the first run;
- every file the phase wrote, except `metadata.json` itself.

Collection uses binaries rebuilt with
`cargo build --locked --release -p oblivion-store --examples`, from a clean commit
that contains this preregistration. The analyzer checks the recorded hash of every
input before reading it. `SHA256SUMS` is written last and covers every other file in
the root.

An independent verifier that shares no code with the collector or analyzer must:

1. check all hashes, schemas and event shapes;
2. confirm that the auxiliary labels match the private truth, and that all evaluated
   modes ran the same address and operation sequence for each trial and role;
3. recompute features, predictions, scores and intervals, and compare them with the
   published values;
4. confirm that no `encrypt_only` or `path_oram` output exists if the gate failed.

## Required tests before collection

All of these must pass, and the report must give the command and its exit code.

1. **Rejects truth.** The classifier's input reader rejects observer rows that contain
   any truth field listed above, and rows with a missing or duplicate key.
2. **Refuses overwrite.** The collector and the analyzer each refuse an existing
   output directory, including an empty one.
3. **Recovers a planted signal.** On synthetic 12-event accesses that differ only in
   write service time (means in bins 7 and 12 for the two classes), balanced accuracy
   is at least 0.95. This shows that the classifier can use timing without a
   difference in event count.
4. **Gives chance on shuffled labels.** Using the same synthetic data and a fixed test
   seed, permute the labels of the profile and target sessions independently. The mean
   balanced accuracy over 30 synthetic trials is between 0.48 and 0.52. Both sessions
   must be permuted. Permuting only the profile labels leaves the target labels tied to
   the planted feature, so single-trial scores can swing towards 0 or 1.
5. **Leaky control reaches 1.0.** With the real `leaky_operation` binary and non-study
   seeds, balanced accuracy is exactly 1.0.
6. **Hand-computed example.** A small example fixes the features, bin edges, unequal
   class denominators, tie rule and label direction.
7. **Gate stops the pipeline.** A failing control prevents collection of the other
   modes.

Tests must not use seeds 20270000 to 20270059. They must not report classifier scores
for data from the real `encrypt_only` or `path_oram` modes.

## Reporting wording

For a near-chance result, meaning an interval that contains 0.5, the claim must use
exactly this wording:

> Inconclusive within this observer, workload and classifier. This is not evidence of indistinguishability.

The report must not state or imply that Path ORAM conceals operation types, that
leakage is absent, or that this study proves any security property. Use the matching
sentence for each other outcome, with the measured values filled in:

- **Gate failed:** "The leaky control had balanced accuracy X [lo, hi], below the
  preregistered lower-bound gate of 0.90. The other modes were not evaluated."
- **Above chance:** "Balanced accuracy was X [lo, hi], above 0.5. This is a possible
  signal of operation type within this observer, workload and classifier." Follow it
  with the audit result.
- **Below chance:** "Balanced accuracy was X [lo, hi], below 0.5. This is reported as
  observed. The score direction was not reversed."

State in every summary that the profile session was labelled, that timing was measured
inside a bucket-service process on the same host, and that event timestamps were not
available.

## Limitations

- The observer has no event timestamps. Delays between events, including controller
  processing time, are untested and may differ between reads and writes.
- Service time covers only the in-memory bucket handler. It excludes pipe waiting,
  network delay and disk access.
- The workload is synthetic: 32 addresses, uniform access, and operations independent
  of address and history. Real workloads often link operations to addresses or to
  each other, and that could give an observer more to use.
- One geometry, one host and one simple classifier are tested. Naive Bayes ignores
  interactions between features and does not use timing from neighbouring accesses or
  individual path levels. A stronger observer may do better.
- Fixed timing bins cannot detect a shift that stays inside one bin.
- Without labelled profile data, this classifier cannot run. The study does not
  measure an observer without such data.
- The study tests no cryptographic property and is not a security proof.
