# Oracle observations, 2026-12-27

This record covers two limits that earlier notes described without a recorded
measurement. The tests in
[`crates/oblivion-store/tests/observations.rs`](../crates/oblivion-store/tests/observations.rs)
measure the current behaviour at a stated boundary and assert only what they
measured. They change no production source. They do not establish a security
property, and none of the observations below is a proof, an attack result, or a
privacy measure.

The limits are described in
[`STORAGE_RECOVERY.md`](STORAGE_RECOVERY.md) (leaf reuse after restore),
[`SECURITY_ASSUMPTIONS.md`](SECURITY_ASSUMPTIONS.md) (leaf reuse at a restore
boundary) and
[`RECURSIVE_ORAM_CHECKPOINT_DESIGN_20261227.md`](RECURSIVE_ORAM_CHECKPOINT_DESIGN_20261227.md)
(unchanged limits, section 2).

## Environment

- Source: commit `ac693041a` on `codex/oblivion-research-platform`. The test file
  was not yet committed when these runs were made.
- Toolchain: `cargo 1.100.1 (3acc79c0c)`, `rustc 1.100.1 (20ddd0171)`, Arch Linux.
- Kernel: Linux 6.18.68-1-lts. CPU: Intel Core i7-14650HX, 24 logical CPUs.
- Profile: `cargo test` default `test` profile (unoptimized, debug assertions on).
  The original observations target took about 6.8 s wall time for its three
  measurements; separate unit tests now cover deterministic production fixtures.
- Randomness: ORAM leaves, bucket keys and snapshot keys come from OS randomness
  and are not seeded. Exact counts therefore differ between runs. Each PathOram
  checkpoint is checked against the formula using its observed stash count; the
  cross-occupancy comparison runs only if the random workload produces distinct
  counts. The production checkpoint tests also construct controlled stash states:
  [`checkpoint_length_tracks_controlled_stash_occupancy`](../crates/oblivion-store/src/oram/recovery.rs)
  verifies PathOram snapshots with 0, 1 and 2 stash entries against the actual
  serialized lengths and restores. The recursive production fixture,
  [`checkpoint_length_is_independent_of_stash`](../crates/oblivion-store/src/recursive/checkpoint.rs),
  checks snapshot lengths and decoded slots for counts 0, 1, 2 and 8. The recursive
  observation test checks equal file lengths without requiring distinct
  high-water marks. Random observation runs do not guarantee different stash
  occupancies.
  Workload addresses for tests 2 and 3 use ChaCha20 seeds
  `0x5354_4153_4801 + trial`.
- Storage: an in-process `Backend` implementation in the test file. Each bucket
  access is recorded through the public `Backend` trait. No network, process
  boundary, or timing model is involved.

## Observation 1: PathOram restore keeps block leaves

Test: `pathoram_restore_retains_observed_leaves`.

Boundary: `Config::new(64, 32)` (Z = 4, stash limit 128, 64 leaves, height 6).
Four independent trials. In each trial, a live store writes all 64 addresses,
checkpoints, and restores into a new controller over a copy of the storage as it
stood at the checkpoint. Then, for each address in order, the live session reads
it (the first access to that address after the checkpoint in that session) and
the restored session reads it (its first access).

Measured, per run (three runs, no run excluded):

- Comparisons: 256 (4 trials x 64 addresses) in every run.
- Identical bucket-index read sequences between the two sessions: 256 of 256 in
  every run.
- Distinct inferred leaves across the 256 comparisons: 63, 62 and 63.
- All reads matched the root-to-leaf heap path of the inferred leaf, and the test
  asserts this.

Leaf observability through the public API: the position map is private and no
public function returns a block's leaf. The leaf is observable only at the
`Backend` boundary, as the bucket indices of the path an access reads. The leaf is
the last read bucket minus `leaves - 1`, using the heap numbering in
`Config::node`. The test checks that the read sequence matches that numbering.
If the layout changes, the test fails rather than mislabelling the leaf.

Not claimed for this observation: that the leaf reuse links sessions for any
adversary; that it occurs at N = 1,024 (the planner's 200 of 200 probe is not
reproduced here); that `RecursiveOram` behaves the same way; or any effect on
data confidentiality. No linking experiment and no control gate was run.

## Observation 2: PathOram snapshot length tracks the stash

Test: `pathoram_snapshot_length_tracks_stash`.

Boundary: `Config::with_parameters(64, 32, z = 2, stash_limit = 64)`. Z = 2 was
chosen so that the stash became non-empty within 400 writes. Z = 4 was not run for
this test. Four independent trials, each with 400 writes at a fixed address
sequence and a checkpoint every 20 writes (21 checkpoints per trial, 84 per run).
The stash occupancy at each checkpoint is read through
`PrivateStats::stash_blocks`, which is public API but documented as private
instrumentation.

Measured, per run (three runs):

- Checkpoints: 84 in every run. Each file length matched the formula below at
  every checkpoint (asserted).
- Distinct stash occupancies observed: {0, 1, 2, 4}, {0, 1, 2, 3, 7} and
  {0, 1, 2, 3, 6}. Highest stash occupancy seen: 6, 8 and 7 (`max_stash_blocks`).
- Length increment per stash block: 40 bytes (8 + 32).
- Base length (stash empty): 15,380 bytes.
- Example pair of states, run 1: step 0, stash 0, length 15,380; step 60, stash 1,
  length 15,420. Run 2: step 80, stash 1, length 15,420. Run 3: step 60, stash 2,
  length 15,460.

Formula checked at every checkpoint (from `encode_checkpoint` and `seal_snapshot`
in `crates/oblivion-store/src/oram/recovery.rs`):

    file length = 136 + 8 * blocks + 8 * bucket_count + storage_bytes
                  + stash_blocks * (8 + block_bytes)

where 136 = 32-byte header + 16-byte tag + 88 bytes of fixed plaintext (four
configuration words, a 32-byte bucket key, nonce, high-water mark and stash count).
The same formula with N = 8, B = 64, Z = 4 gives 5,060, 5,132 and 5,204 for stash
sizes 0, 1 and 2. That is arithmetic only; that configuration was not run here.

Not claimed for this observation: that an observer of the snapshot file learns the
stash size in any deployment (that depends on who can see the file length); how
many bits such a leak would carry; that the padding in the recursive store is
complete; or anything about Z = 4.

## Observation 3: recursive snapshot length does not change across measured states

Test: `recursive_snapshot_length_does_not_track_stash`.

Boundary: `RecursiveOram::new(64, 32, stash_limit = 64)`, fixed Z = 4 in the
crate. Four independent trials, same workload shape as Observation 2 (400 writes,
checkpoint every 20 writes, 84 checkpoints per run).

Measured, per run (three runs):

- Checkpoints: 84 per run. File length was 28,860 bytes at every checkpoint in
  every run (asserted equal).
- Distinct high-water marks (`RecursiveStats::max_stash_blocks`) across
  checkpoints in the three recorded runs: 3, 2 and 3. The current test reports
  these marks without requiring that a future random run produce distinct values.

Limit of this measurement: the public API exposes only the high-water mark, not
the current stash occupancy of a checkpoint. The test therefore compares lengths
across states that differed in high-water mark in the recorded runs, not in
current occupancy. The current test does not require such a difference. The
constant length is consistent with the padding described in
`crates/oblivion-store/src/recursive/checkpoint.rs`, but this test does not verify
that padding directly.

Not claimed for this observation: that the length is constant for other
configurations; that the padding is correct for every stash size up to the limit;
or any rollback or freshness property.

## Superseded runs

- A first version of the recursive test used one store per run. It failed once
  (the stash high-water mark stayed at 0 over 400 writes, which OS randomness
  allows). The four-trial version avoided that failure in the recorded runs, but
  distinct high-water marks were not a reliable precondition. The current test
  reports the marks and asserts equal checkpoint lengths without requiring a
  difference. No result from the one-store version is reported.
- The PathOram length test was first written with one store. It passed in the runs
  made, but it has the same failure mode (no stash growth in some runs). The current
  test checks each measured checkpoint and applies its cross-occupancy comparison
  only when the workload produces different counts. The deterministic production
  fixture is described above. The one-store results are not reported.

## Not done

- The planner's N = 1,024 probe (200 of 200 leaves) is not reproduced here.
- The deterministic PathOram production checkpoint fixture covers stash sizes
  0, 1, and 2. It does not establish that random workloads will produce different
  occupancies.
- No linking or distinguishing experiment was run. No control gate applies,
  because no attacker was run.
