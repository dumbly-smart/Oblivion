# Recursive position-map ORAM library: implementation and measurements (2026-12-26)

Status: **library component, implemented and tested, with checkpoint and restore.
The worker can select it (opt-in, not the default).** Designs:
[RECURSIVE_ORAM_DESIGN.md](RECURSIVE_ORAM_DESIGN.md) and, for checkpoints,
[RECURSIVE_ORAM_CHECKPOINT_DESIGN_20261227.md](RECURSIVE_ORAM_CHECKPOINT_DESIGN_20261227.md).
Checkpoint text was added on 2026-12-27.

> Reduces trusted controller metadata in a library component. The runtime worker
> and its checkpoint recovery use `PathOram` by default. This store is opt-in
> there, and it does not make the controller oblivious.

A library caller opts in by constructing the store and calling its checkpoint
functions. A worker opts in with `OBLIVION_ORAM_STORE=recursive` (`f179f6aec`);
unset or `path` selects `PathOram`. The measurements below cover the library, not
the worker mode.

## What is implemented

- `crates/oblivion-store/src/recursive.rs`: `RecursiveOram<B: Backend>`.
  - Each data and map block carries its own leaf, so eviction reads only the
    opened buckets and the stash.
  - Each bucket stores the versions of its two children. Only the root version is
    held by the controller. A replayed, swapped or truncated bucket fails
    authentication or the header check.
  - Map levels pack eight `u32` leaves per block. The top map has at most 64
    entries in controller memory.
  - Every access reads and writes one path on every level, top map first, in the
    same order each time.
  - Each level has its own HKDF-derived key, its own nonce counter, and a 53-byte
    associated-data string. The layout follows the design document.
  - Any error after an access starts poisons the controller. Setup returns no
    controller if any bucket write fails.
- `crates/oblivion-store/tests/recursive.rs`: 15 tests (14 run by default, 1
  long-tier test marked `#[ignore]`).
- `crates/oblivion-store/src/recursive/checkpoint.rs` (2026-12-27):
  `checkpoint` (`738631163`), `restore` (`c39b46878`) and `checkpoint_anchored`
  (`ced77d480`). Snapshots use their own header tag, `OBLRSNP1`. The complete
  file is limited to 256 MiB.
- `crates/oblivion-store/tests/recursive_recovery.rs` (21 tests) and
  `crates/oblivion-store/tests/recursive_anchored.rs` (6 tests).
- `crates/oblivion-store/examples/recursive_measure.rs`: measurement tool used
  for the tables below. It refuses to overwrite its output file.
- `PathOram` keeps its snapshot format, which `path_snapshot_layout_is_pinned`
  (`845ff1c3b`) checks. It now shares the snapshot sealing helpers (`757001661`)
  and the anchor publication rules (`ced77d480`) with this store.

## Tests

Command, run in debug mode with serial test execution:

    cargo test --locked -p oblivion-store --test recursive -- --test-threads=1

Result: 14 passed, 0 failed, 1 ignored.

Long tier, release mode, 100,000 random operations checked against a plain
in-memory model:

    cargo test --locked --release -p oblivion-store --test recursive -- --ignored --exact oracle_one_hundred_thousand_operations_release_tier --test-threads=1

Result: 1 passed (5.09 s).

What the tests cover:

- Round trips against a model, with one, two and three levels of map.
- Old-child replay, sibling swap, root replay and truncation are each rejected.
- Off-path child versions are preserved over 1,500 random operations, and
  `check_invariants` authenticates every bucket of every level from the root.
- Reads and writes have the same number of events and the same bytes per
  operation, independent of address and operation kind.
- An injected backend write failure poisons the controller, and later calls
  return `Poisoned`.
- Address and block-size errors are typed and do not poison the controller.

### Checkpoint and restore tests (2026-12-27)

    cargo test --locked -p oblivion-store -- --test-threads=1

- **Audit** (`56b9a0db0`). `check_invariants` now also checks the stash, the map
  entries and the parent-version sums. The same audit runs before a checkpoint is
  sealed and before a restore writes anything. Thirteen unit tests named
  `audit_*` accept a valid state and reject each class of bad state.
- **Checkpoint** (`738631163`). `checkpoint_lengths_match_design` checks the file
  length at N = 8 and N = 1,024, and that each bucket is read once and none is
  written. `checkpoint_length_is_independent_of_stash` checks that the length
  does not depend on stash occupancy.
- **Restore** (`c39b46878`). `restore_round_trip_preserves_state` checks that
  contents, versions, top map and stash are kept and that every level key is new.
  `restore_oracle_across_levels` compares three checkpoint and restore cycles
  with a plain model, with zero, one and two map levels.
- **Malformed snapshots** (`a0595e8e8`). The 21 tests in `recursive_recovery.rs`
  include altered handles and files, 13 re-sealed malformed cases, and
  each store type's snapshot given to the other. Every rejected restore wrote no
  bucket. The re-sealed cases use N = 8, which has no map level.
- **Anchored publication** (`ced77d480`). The six tests in
  `recursive_anchored.rs` cover first publication, invalid snapshot IDs, stale
  writers, a definite refusal with retry, an indeterminate commit, and restore
  from the anchored handle. They use an in-memory anchor only.

### Runtime selection tests (2026-12-27)

- **Executor** (`c8ee5187c`). `recursive_store_matches_path_store` compares a
  stateful guest's results on both stores.
  `recursive_invocation_schedule_is_input_independent` checks that real and dummy
  inputs give the same direction and byte count for each storage event. It does
  not check bucket indices or timing.
- **Anchor service** (`dcd6ead3c`). `recursive_anchor_restart_restores_state`
  restarts the local SQLite anchor service and restores the store, with
  `MemoryBackend`.
- **Setting** (`f179f6aec`). `oram_store_setting_parses` checks the accepted and
  rejected values. `snapshots_restore_only_as_the_store_kind_that_wrote_them`
  checks both mismatch directions.
- **Worker processes** (`b11b22cbf`). `recursive_durable_worker_survives_restart`
  invokes, restarts, replays and invokes again, with counters 1, 1 and 2.
  `invalid_oram_store_fails_before_readiness`,
  `mode_mismatch_path_snapshot_refuses_recursive` and
  `mode_mismatch_recursive_snapshot_refuses_path` check that a wrong setting stops
  the worker before readiness.
- **Metadata** (`a53a61e1e`). `demo_metadata_reports_oram_store` checks that
  `"oram_store":"recursive"` appears only when that store is selected.

Not tested for this store: a backend write failure part way through a restore,
and use with the mTLS anchor.

## Measurements

These figures were recorded with `309d741bb`, before the checkpoint commits.
This report has no rerun after them, and checkpoint and restore time and memory
have not been measured.

Command (release mode, fixed seeded workload of 5,000 operations per size,
64-byte blocks, stash limit 128):

    cargo run --locked --release -p oblivion-store --example recursive-measure -- experiments/results/recursive-oram-20261226/measure.json 5000

Raw output: `experiments/results/recursive-oram-20261226/measure.json`. A first
run with an inconsistent trusted-byte accounting was kept, unpublished, at
`experiments/results/recursive-oram-20261226/superseded-accounting-run1/`
with a note.

Trusted bytes are computed by each controller's accounting, not read from
process memory. Both sides use the rule from the design document: stash counted
as the configured maximum `min(S, blocks) x (8 + payload)` per level, including
the 8-byte headers, and a 32-byte key plus 8-byte counter per level. The
recursive figure includes the top map.

| N | Path ORAM trusted bytes | Recursive trusted bytes | Path bytes per access | Recursive bytes per access | Bandwidth increase |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 2^10 | 33,824 | 15,184 | 6,952 | 12,608 | 1.81x |
| 2^14 | 402,464 | 21,056 | 9,480 | 20,976 | 2.21x |
| 2^18 | 6,300,704 | 27,632 | 12,008 | 31,384 | 2.61x |

Bytes per access come from the untrusted backend trace: the sum of bytes read
and written by one operation, averaged over 5,000 operations. They include one
read and one write of every bucket on each path.

Latency, in-process `MemoryBackend`, trace disabled, release mode, 5,000
operations per size. These are not network or disk measurements.

| N | Path ORAM p50 / mean (µs) | Recursive p50 / mean (µs) | Ratio of means |
| ---: | --- | --- | ---: |
| 2^10 | 39.0 / 39.2 | 82.6 / 83.4 | 2.1x |
| 2^14 | 53.2 / 53.5 | 144.7 / 144.9 | 2.7x |
| 2^18 | 68.8 / 70.2 | 226.5 / 226.8 | 3.2x |

Storage at N = 2^18 with 64-byte blocks: recursive about 189.3 MB (180.6 MiB),
which fits under the 256 MiB limit in the design. Path ORAM at the same size:
about 165.7 MB (158.0 MiB).

## What the numbers mean

- At N = 2^18 the recursive store keeps about 228 times less trusted metadata
  than Path ORAM in this accounting (27,632 vs 6,300,704 bytes). It moves 2.6
  times as many bytes per access and takes about 3.2 times as long per access in
  memory. At N = 2^10 the trusted-byte gain is about 2.2 times, and the cost is
  1.8 times the bytes, so recursion gains little at that size.
- The trusted-byte figures are a count from the code's accounting, not a measured
  allocation. Allocator overhead, container overhead and process memory are
  excluded. So are the second copy of each level key that checkpoints need
  (`738631163`), the checkpoint generation and all buffers.
- Those figures do not cover a checkpoint. Checkpoint and restore hold the whole
  image in controller memory (`encode_checkpoint` and `restore` in
  `src/recursive/checkpoint.rs`). At N = 2^18 with 64-byte blocks the snapshot is
  189,365,772 bytes, calculated from the format and not measured. A caller that
  checkpoints does not keep its peak memory near 27,632 bytes.
- The stash term is a configured maximum, not a measured peak. The code rejects
  any access that would leave more than 128 blocks in a stash with `StashOverflow`.
  This is an enforced limit. It is not a proof that the limit is never reached
  (see open points).

## Trust and leakage (not a claim of obliviousness)

- The storage observer sees each bucket read and written, with its byte size.
  Per-operation counts and sizes are the same for reads and writes, and the test
  above checks this in the bucket-level trace. That is an observed property,
  not a proof.
- Stash search, eviction and map-entry access depend on private data. They are
  not constant-time. The trusted controller's memory access is outside the
  storage observer's view by assumption, as in the design.
- Storage replay is detected within one controller's session, because the root
  version and the keys are held in controller memory. A controller that exits
  without a checkpoint loses them.
- A restore accepts only a snapshot that matches the trusted handle it is given
  (`snapshot_with_one_changed_byte_is_rejected`,
  `snapshot_of_wrong_length_is_rejected`, `a0595e8e8`). The caller must keep the
  latest handle in independent trusted storage. Rolling back both the handle and
  the snapshot is not detected, so nothing here provides rollback resistance
  across restarts.
- Restore keeps each block's leaf (`restore_round_trip_preserves_state`,
  `c39b46878`). If the old controller accessed a block after the checkpoint and
  the restored one accesses it again, a storage observer of both sessions can
  link the two accesses. `PathOram` has the same limit; see
  [STORAGE_RECOVERY.md](STORAGE_RECOVERY.md#bounds-overhead-and-leakage).
- The snapshot handle is secret. Its holder can decrypt the snapshot and, with
  the bucket keys inside it, buckets that the same controller seals later.

## Open points

- **Stash bound.** The limit of 128 blocks per level is enforced but has no
  overflow bound proven here. The design's extrapolation for a 2^-128 target is
  not a proof.
- **No independent review.** The checkpoint format and code (`738631163`,
  `c39b46878`, `ced77d480`) and the worker mode have had none. Leaves are not
  replaced on restore, and snapshots are not streamed.
- **Opt-in in the runtime, not the default.** The worker and its checkpoint
  recovery use `PathOram` unless `OBLIVION_ORAM_STORE=recursive` is set
  (`f179f6aec`). Steps 9 to 13 of the
  [checkpoint plan](RECURSIVE_ORAM_CHECKPOINT_DESIGN_20261227.md#4-ordered-steps)
  are done. The setting is trusted deployment configuration, and changing it is
  not a migration. The matrix row for the recursive map stays open.
- **No measured benefit in the worker.** Its store has N = 8 and 64-byte blocks, so
  there is no map level. Accounted trusted bytes are 656, against 800 for
  `PathOram`, by the rule used in the table above. This is a calculation, not
  measured process memory, and the worker mode has not been measured at any size.
- **Setup cost.** Setup writes every bucket of every level, which is O(N) work
  and storage. It does not need trusted O(N) memory.
- **Single-threaded, single-owner controller.** No concurrency or multi-controller
  protocol.
