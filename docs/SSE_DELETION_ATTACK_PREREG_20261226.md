# SSE Deletion-Inference Attack Preregistration

**Written:** 2026-12-26, before implementation of the collector and analyzer
and before collection. The commit that adds this file and its configuration
freezes the protocol.  
**Status:** no observations have been collected and no classifier has been run
on any schedule. The author computed only the four schedule digests in
[Test vectors](#test-vectors), for a seed that the study does not use.

Configuration:
[`sse-deletion-attack-20261226.json`](../experiments/configs/sse-deletion-attack-20261226.json).
If this document and the configuration disagree, stop and amend both before
collection.

## Research question

A search on a `DeletableClient` index reveals to the server the times and number
of all updates for that keyword, and which stored postings match. It does not
directly label the deletions. Can an observer that uses only that update timing
decide which updates are deletions better than chance?

This is step S4 in [NEXT_STEPS.md](NEXT_STEPS.md). The construction and its
stated leakage are in [SSE_DELETION_DESIGN.md](SSE_DELETION_DESIGN.md).

## Threat model and observer

The [threat model](THREAT_MODEL.md) and
[security assumptions](SECURITY_ASSUMPTIONS.md) apply. The client is trusted.
The observer is an honest-but-curious SSE server that records everything it
receives. The study runs in one local process, which simulates that boundary.

The observer receives:

- each update's arrival time, stored address, ciphertext and wire version;
- each search's time, search tag and matching addresses, in counter order;
- in the leaky control only, an added plaintext operation bit on each update.

As declared auxiliary knowledge, it also receives the operation labels for the
profile session of the same trial. This models an observer who once learned the
workload's behaviour, for example from document fetches.

The observer does not receive target labels, document identifiers, keywords,
seeds, schedules, client state or client keys. No documents are fetched. The
classifier uses addresses only to match updates to searches. It does not use the
ciphertext, the tag or the version.

Times are **virtual**: integer milliseconds taken from the workload schedule, not
from a clock. The study therefore tests workload timing only. It does not test
whether the client or server takes measurably different time to process an add
and a delete.

## Modes

All modes use the real `DeletableClient` and `Server` with default `Limits`.
Adds and deletes have the same request shape in every mode.

| Mode | Schedule | Operation bit exposed | Purpose |
| --- | --- | --- | --- |
| `leaky_control` | `independent` | yes | Validates labels, joins and scoring |
| `protected_independent` | `independent` | no | Deletion timing is independent of additions |
| `protected_fixed_lag` | `fixed-lag` | no | Each deletion follows its document's addition by exactly 30,000 ms |

`leaky_control` and `protected_independent` use the same schedule for a given
trial and role, with separate clients and keys. The exposed bit is the only
intended difference between them. The control bit is added to the observer record
by the harness; the library does not send it.

Three consequences of this design are known in advance:

- In the `independent` schedule the labels are a uniformly random assignment over
  the update times. A timing-only rule therefore has expected balanced accuracy
  of 0.5 **by construction**. This mode checks for pipeline leakage and false
  positives. It is not evidence that the library hides deletions.
- In the `fixed-lag` schedule an exact lag is present and the profile session can
  reveal it. Accuracy well above chance is expected.
- The control shows that the pipeline can carry a label signal. It does not show
  that the classifier is sensitive to timing. Only `protected_fixed_lag` can
  show that.

## Trials, split and seeds

There are 30 independent trials, numbered 0 to 29. The trial seed is
`20261226 + trial`:

    20261226 20261227 20261228 20261229 20261230 20261231
    20261232 20261233 20261234 20261235 20261236 20261237
    20261238 20261239 20261240 20261241 20261242 20261243
    20261244 20261245 20261246 20261247 20261248 20261249
    20261250 20261251 20261252 20261253 20261254 20261255

These are integer seeds, not dates. Each trial has one `profile` session and one
`target` session per mode. The role name is part of the random derivation, so
the two sessions have separate random streams. Each session creates a new client,
server and index with fresh keys. The classifier is fitted on the profile session
and scored on the target session. No session is split, and no data is shared
between trials.

There are 180 sessions: 3 modes × 30 trials × 2 roles. Keys, addresses, tags and
ciphertexts come from OS randomness and are not reproducible. Schedules and
classifier features are reproducible.

## Workload generator

### Random draws

For a trial seed, schedule, role and stream name, draw `k` (starting at 0) is the
first 8 bytes, read as a big-endian unsigned integer, of the SHA-256 digest of
this ASCII string, with numbers in decimal and no trailing newline:

    oblivion/sse-deletion-attack/v1|<trial_seed>|<schedule>|<role>|<stream>|<k>

`below(stream, n)` takes draws from the stream until one is less than
`2^64 - (2^64 mod n)`, and returns that draw modulo `n`. Every draw advances `k`,
including rejected ones.

### Session timeline

| Time (ms) | Events |
| --- | --- |
| 0 to 63 | 64 preload adds to `target`, identifiers 1 to 64, one per ms |
| 999 | Baseline search for `target` |
| 1,000 to 600,999 | 128 `target` updates (64 adds, 64 deletes) and 128 background adds |
| 601,000 | Final search for `target` |

Keywords are the byte strings `target` and `background-0` to `background-3`. The
preload gives the independent deletions live documents to remove, so that the
first scored update does not have to be an add. Only the 128 `target` updates
between the two searches are scored.

### Scored updates

Offsets are relative to 1,000 ms. Keep a set `used` of taken offsets, initially
empty.

- **`independent`:** draw `u = below(target-times, 600000)`. Skip `u` if it is in
  `used`; otherwise add it. Continue until 128 offsets are accepted. The first 64
  accepted are adds and the next 64 are deletes.
- **`fixed-lag`:** draw `u = below(target-times, 570000)`. Skip `u` if `u` or
  `u + 30000` is in `used`; otherwise add both. The add is at `u` and its delete
  is at `u + 30000`. Continue until 64 pairs are accepted.

Sort the adds by time and give them identifiers 65 to 128. In `independent`, sort
the deletes by time and give them identifiers 1 to 64. In `fixed-lag`, each
delete uses the identifier of its own add.

### Background updates

After the scored updates, draw `u = below(background-times, 600000)`, skipping
any offset in `used` and adding each accepted one, until 128 are accepted.
Accepted offset `i` (starting at 0) is an add to `background-<i mod 4>` with
identifier `1000 + i`.

No two events share a time. Execute events in time order, and complete each update
before the next event starts. The final search must return exactly identifiers 65
to 128 in `independent` and 1 to 64 in `fixed-lag`.

### Test vectors

For non-study trial seed 1, write the 320 updates in time order, one per line, as
`<t_ms>|<keyword>|<add or delete>|<identifier>` with a newline after every line,
including the last. The SHA-256 digests are:

| Schedule | Role | SHA-256 |
| --- | --- | --- |
| `independent` | `profile` | `e6058844342f183119a7ce53faa4deda2e24d7f9b06595e3e22d92cd72972222` |
| `independent` | `target` | `47c677be84ff97d2ce18ee0fa5e291e053e261c4e732bc1433e3ced1e99d72d0` |
| `fixed-lag` | `profile` | `21ead0fc4cf11306bfa2058b7bcd736d12aa13df7a4a376e03e58985f89be6d3` |
| `fixed-lag` | `target` | `0c498c1356fd0da12bc286dda201f4f276438da0cb6f3f2f1e3cfa8735f4870b` |

The collector must reproduce all four before collection.

## Observer records and truth separation

Each session has one observer file of 322 JSON lines (320 updates and two
searches) in time order. The allowed keys are exact:

- update: `event` (`"update"`), `seq`, `t_ms`, `address`, `ciphertext`,
  `version`, and in `leaky_control` only, `operation` (0 = add, 1 = delete);
- search: `event` (`"search"`), `seq`, `t_ms`, `tag`, `addresses`.

`seq` runs from 0 to 321. Byte values are lowercase hexadecimal.

The analyzer must reject a file, and stop, if a row has a missing, additional or
duplicate key. This covers every truth field, such as `label`, `truth`,
`is_delete`, `document_id`, `keyword`, `seed` or `schedule`, and `operation` in a
protected mode. It must not drop the field and continue.

Labels are stored apart from observer files:

- `auxiliary/` holds profile labels, keyed by address, for the 128 scored
  updates. The classifier may read these.
- `private/` holds truth for both sessions, including identifiers, keywords and
  seeds. Only the scorer and the verifier may read these.

Prediction and scoring are separate commands. The prediction command is not given
the `private/` path. It writes its predictions and their SHA-256 digests before
the scorer opens any target truth.

## Observer features

The scored set `W` is every address in the final search that is not in the
baseline search. Let `n` be its size, `t_base` and `t_final` the two search times,
and `D = t_final - t_base`. Take the updates of `W` in time order. For update `i`:

1. `gap_before`: `n * (t_i - previous) / D`, where `previous` is the time of the
   preceding update in `W`, or `t_base` for the first.
2. `gap_after`: `n * (next - t_i) / D`, where `next` is the time of the following
   update in `W`, or `t_final` for the last.
3. `lag_before`: 1 if some update in `W` has time exactly `t_i - L`, otherwise 0.
4. `lag_after`: 1 if some update in `W` has time exactly `t_i + L`, otherwise 0.
5. `operation`: the exposed bit. This feature exists in `leaky_control` only.

The count of updates in the search window enters through `n`, which scales the
gaps to a mean near 1. The count is the same in every session, so it carries no
label information by itself.

Each gap is computed in 64-bit floating point and placed in one of four bins, with
edges `ln(4/3)`, `ln 2` and `ln 4`. A value equal to an edge goes in the upper bin.
These are the quartiles of a unit-mean exponential distribution. They were chosen
from theory, not from data.

`L` is the observer's own estimate, made from the profile session. Over all pairs
of a profile add and a later profile delete in `W`, `L` is the most frequent time
difference. Ties go to the smallest difference. The classifier is not told the
configured lag. The same estimation runs in every mode, including those with no
lag.

## Classifier

The classifier is a categorical naive Bayes rule with add-one smoothing and equal
priors. It is fitted once per trial and mode, on that trial's profile session. It
has no other parameters, no randomness and no model selection.

For feature `f` with value `v`, let `A(f, v)` and `R(f, v)` be the numbers of
profile adds and profile deletes with that value. A target update is predicted to
be a delete if and only if

    product over f of (R(f, v_f) + 1)  >  product over f of (A(f, v_f) + 1)

The products use exact integers. A tie is predicted as an add. The usual
denominators cancel because each profile session has 64 adds and 64 deletes.

Nothing is tuned on target sessions. The score direction is fixed and must not be
reversed after results are seen.

## Metric and uncertainty

The only primary metric is balanced accuracy on the 128 target updates, with
delete as the positive class:

    (deletes predicted as delete / 64 + adds predicted as add / 64) / 2

The score for a mode is the unweighted mean over its 30 trials. Chance is 0.5, and
always predicting one class also scores 0.5.

The interval is a two-sided 95% percentile bootstrap over trials. Draw 5,000
resamples of 30 trial scores with replacement, using
`numpy.random.default_rng(20261290)` created anew for each mode and
`rng.choice(scores, (5000, 30), replace=True)`, with scores in trial order. Take
the mean of each resample, then `numpy.quantile(means, [0.025, 0.975])` with its
default linear method. "Lower bound" below means the 0.025 quantile.

Also report each trial's score, the add and delete recall, the four confusion
counts and the estimated `L`. These are descriptive.

For planning: in `protected_independent` the standard deviation of one trial score
is at most about 0.044, so the interval half-width should be about 0.016 or less.
Effects smaller than that may be missed.

## Control gate

Collect, predict and score `leaky_control` first. The gate passes if the
**unrounded lower bound is at least 0.90**.

- **Pass:** collect and evaluate both protected modes with the unchanged analyzer.
- **Fail:** stop. Do not collect the protected modes or produce predictions or
  scores for them. Report the control result, and report both protected modes as
  "not evaluated: control gate failed".

Do not change the threshold, features, classifier or seeds in response to the gate
result.

## Decision rules

These rules apply only if the gate passes. Use unrounded interval endpoints.

| Interval | `protected_independent` | `protected_fixed_lag` |
| --- | --- | --- |
| Lower bound > 0.5 | Above chance. This contradicts the null construction: report it, and audit the pipeline for a leak. An excursion of this kind has a probability of roughly 2.5% without any leak. | Above chance. A valid result: timing identified deletions in this workload. |
| Contains 0.5 | Inconclusive. Not proof of indistinguishability. | Inconclusive. The study has also not shown that the classifier can detect timing. |
| Upper bound < 0.5 | Below chance. Report as observed and audit. Do not reverse the direction. | Below chance. Report as observed and audit. Do not reverse the direction. |

An above-chance result in `protected_fixed_lag` is not a failure of the study or a
defect in the implementation. It measures leakage that the design document already
describes.

Each protected mode has its own interval. There is no multiplicity correction, no
pooled score and no test of the difference between modes.

## Exclusions and failures

No trial, session or update may be excluded, and no seed may be replaced.

A phase fails as a whole if a library call returns an error, a search result
differs from the expected identifiers, a file fails the schema check, or a session
does not have 322 rows and 128 scored updates with 64 of each operation. Keep the
partial output, record the error and stop.

- **Failure before any target score exists in that phase:** fix the cause, record
  a dated amendment to this file, and run again in a new root named
  `sse-deletion-attack-20261226-attempt2` (then `-attempt3`, and so on), with the
  same configuration and seeds. The report must list every attempt.
- **Defect found after a target score exists:** keep the original output. Publish
  any corrected analysis in a new directory, labelled as a post-hoc correction,
  next to the original result.

Any other departure from this protocol is reported as a deviation. Because
schedules are deterministic, a repeat run with the same seeds gives the same
features and scores. It is not an independent replication.

## Output layout

The root is `experiments/results/sse-deletion-attack-20261226/`. It must not exist
before collection.

    config.json                         byte copy of the configuration
    (Amendment 2026-12-26, before collection: truth files use the `.jsonl`
    suffix because the collector writes JSON Lines. Content is unchanged.)
    control/
      metadata.json
      observer/leaky_control/trial-00/{profile,target}.jsonl
      auxiliary/leaky_control/trial-00/profile-labels.json
      private/leaky_control/trial-00/{profile,target}-truth.jsonl
    control-analysis/
      predictions/leaky_control/trial-00.json
      predictions-sha256.json
      gate.json
    protected/                          only if the gate passes
      (same structure as control/, for both protected modes)
    protected-analysis/                 only if the gate passes
      predictions/<mode>/trial-00.json
      predictions-sha256.json
      metrics.json
    report.json
    independent-verification.json
    SHA256SUMS

The collector creates the root. Every command creates its own phase directory or
file with an exclusive create, and exits with an error if it already exists. There
is no overwrite, resume or force option. The analyzer must refuse to write to an
existing output directory even if it is empty.

## Provenance and hashing

Each `metadata.json` records the start and end time in UTC; completion status; the
command; the git commit and whether the tree is clean; the Rust, Python and NumPy
versions; and the operating system and CPU. It also records the SHA-256 of:

- this document and the configuration;
- `Cargo.lock` and `research/requirements.lock`;
- every `.rs` file and `Cargo.toml` in `crates/oblivion-sse`;
- the Python prediction, scoring and verification sources;
- the release binary, hashed before launch;
- every file the phase wrote, except `metadata.json` itself.

Collection uses a release build with `--locked`, from a clean commit that contains
this preregistration. The analyzer checks the recorded hash of every input before
reading it. `SHA256SUMS` is written last and covers every other file in the root.

An independent verifier that shares no code with the collector or analyzer must:

1. check all hashes and schemas;
2. regenerate every schedule from the seeds and compare it with the private truth
   and the observer times;
3. recompute features, predictions, scores and intervals, and compare them with
   the published values;
4. confirm that no protected output exists if the gate failed.

## Required tests before collection

- The four test vectors match.
- Observer input with an extra truth field, or with `operation` in a protected
  mode, is rejected.
- The collector and the analyzer each refuse an existing output directory.
- A small hand-computed example fixes the features, tie rules and label direction.
- A failing control stops the pipeline before protected collection.

Tests must not use study seeds, and must not report classifier scores for generated
protected schedules.

## Reporting wording

The result report must include this claim from
[SSE_DELETION_DESIGN.md](SSE_DELETION_DESIGN.md#wording), unchanged, and must not
make a stronger one:

> Follows the basic generic scheme B(Σ) of BMO17 section 4.3 (Algorithm 1),
> storing the operation in the index's own encrypted posting. It does not
> implement the cleanup variant B′(Σ). Against an honest-but-curious server,
> leakage is intended to fall within Type-II (update-pattern) backward privacy,
> plus search repetition. This is conditional on HMAC-SHA-256 and HKDF as PRFs,
> SHA-256 address derivation modeled as a random oracle, ChaCha20-Poly1305
> security, and correct, non-rolled-back client state. There is no simulation
> proof or independent review. A search reveals the times and number of all
> updates for the keyword, including deletions. It does not directly label
> deletions, but document fetches or workload timing may identify them. Nothing
> is erased from the server: deleted postings remain stored and decryptable with
> the client keys.

The phrases that the design document prohibits are prohibited in the report too.
No outcome of this study permits a stronger privacy label for the index.

Use the matching sentence for each result, with the measured values filled in:

- **Gate failed:** "The leaky control had balanced accuracy X [lo, hi], below the
  preregistered lower-bound gate of 0.90. The protected modes were not evaluated."
- **`protected_independent`, contains 0.5:** "With deletion timing independent of
  additions, balanced accuracy was X [lo, hi]. This is inconclusive. Chance-level
  accuracy is expected from how this workload was generated, and it does not prove
  that deletions are indistinguishable."
- **`protected_fixed_lag`, above chance:** "When each deletion followed its
  addition by a fixed lag, an observer using only update timing and one labelled
  profile session identified deletions with balanced accuracy X [lo, hi]. The
  search does not directly label deletions, but workload timing identified them."
- **`protected_fixed_lag`, contains 0.5:** "Balanced accuracy was X [lo, hi]. This
  is inconclusive for this classifier and workload, and the study did not
  demonstrate sensitivity to timing."
- **Any other outcome:** state the value and interval, the row of the decision
  table that applies, and the audit result.

State in every summary that times were virtual and that the profile session was
labelled.

## Limitations

- The workload is synthetic: one searched keyword, equal numbers of adds and
  deletes, one lag with no jitter, and two searches per session. Real workloads
  may leak more or less.
- One simple classifier is tested. A stronger or better-informed observer may do
  better, including one that uses document fetches or more frequent searches.
- Virtual time excludes network delay, batching and processing-time differences.
- The lag features match the leakage built into `protected_fixed_lag`. The result
  shows that this leakage can be exploited. It does not estimate how common it is.
- Without labelled profile data, this classifier cannot run. The study does not
  measure an observer without such data.
- The study tests no cryptographic property and is not a security proof.
